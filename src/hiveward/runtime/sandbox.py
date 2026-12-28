"""Generic 5-Primitive clone-only SandboxRunner with Auto-Derived Availability Gate."""

from __future__ import annotations

import difflib
import hashlib
import io
import posixpath
import tarfile
import time
import uuid
from typing import TYPE_CHECKING, Any

import structlog
from docker.errors import APIError, DockerException, NotFound
from pydantic import BaseModel, ConfigDict, Field

from hiveward.contracts.remediation import (
    ConfigReplaceAction,
    FilePermissionsAction,
    PackageUpgradeAction,
    PatchProposal,
    SandboxProof,
    ServiceReloadAction,
    SysctlSetAction,
)
from hiveward.policy.gatekeeper import Gatekeeper
from hiveward.runtime.inspector import parse_proc_net_tcp_listening_ports
from hiveward.runtime.trivy import TrivyScanError, TrivyScanner, diff_cve_scans

if TYPE_CHECKING:
    from hiveward.contracts.target import TargetProfile
    from hiveward.runtime.docker_hygiene import ZeroResidueDockerContext

logger = structlog.get_logger(__name__)

DEFAULT_LAB_NETWORK = "hiveward_lab_internal"
DEFAULT_KEYS_VOLUME = "hiveward_lab_keys"


class SandboxConfig(BaseModel):
    """Configuration for an isolated, ephemeral verification sandbox."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    network_name: str = Field(default=DEFAULT_LAB_NETWORK, min_length=1, max_length=128)
    keys_volume: str = Field(default=DEFAULT_KEYS_VOLUME, min_length=1, max_length=128)
    memory_limit: str = Field(default="256m", min_length=2, max_length=16)
    cpu_quota: int = Field(default=50_000, gt=0)
    timeout_seconds: int = Field(default=120, gt=0, le=900)


def compute_unified_diff(before: str, after: str, *, path: str) -> str:
    """Compute a unified diff between original and patched configuration text."""
    return "".join(
        difflib.unified_diff(
            before.splitlines(keepends=True),
            after.splitlines(keepends=True),
            fromfile=f"a{path}",
            tofile=f"b{path}",
        )
    )


def apply_config_replace(
    original: str,
    *,
    search_block: str,
    replace_block: str,
    path: str,
) -> tuple[str, str]:
    """Replace ``search_block`` with ``replace_block`` and return (updated, unified_diff)."""
    if search_block not in original:
        raise ValueError(f"search_block not found in '{path}'.")
    updated = original.replace(search_block, replace_block, 1)
    diff = compute_unified_diff(original, updated, path=path)
    return updated, diff


def _read_file_from_container(container: Any, path: str) -> str:
    stream, _stat = container.get_archive(path)
    buf = io.BytesIO()
    for chunk in stream:
        buf.write(chunk)
    buf.seek(0)
    with tarfile.open(fileobj=buf, mode="r:*") as tar:
        member = next(m for m in tar.getmembers() if m.isfile())
        extracted = tar.extractfile(member)
        if extracted is None:
            raise RuntimeError(f"Failed to extract '{path}' from sandbox clone.")
        return extracted.read().decode("utf-8", errors="replace")


def _write_file_to_container(container: Any, path: str, content: str) -> None:
    encoded = content.encode("utf-8")
    directory = posixpath.dirname(path) or "/"
    filename = posixpath.basename(path)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        info = tarfile.TarInfo(name=filename)
        info.size = len(encoded)
        info.mode = 0o644
        tar.addfile(info, io.BytesIO(encoded))
    buf.seek(0)
    container.put_archive(directory, buf.getvalue())


def _validator_argv(validator: str) -> list[str] | None:
    if validator == "sshd":
        return ["sshd", "-t"]
    if validator == "httpd":
        return ["httpd", "-t"]
    if validator == "nginx":
        return ["nginx", "-t"]
    return None


def _exec_package_upgrade(container: Any, action: PackageUpgradeAction) -> None:
    if action.manager == "apk":
        argv = ["apk", "upgrade", "--no-cache", *action.packages]
    elif action.manager == "apt":
        argv = ["apt-get", "install", "--only-upgrade", "-y", *action.packages]
    else:
        argv = ["dnf", "upgrade", "-y", *action.packages]
    res = container.exec_run(argv)
    if res.exit_code != 0:
        raise RuntimeError(f"package_upgrade failed (rc={res.exit_code}): {res.output!r}")


def _exec_package_upgrade_with_egress(
    client: Any,
    container: Any,
    action: PackageUpgradeAction,
) -> None:
    """Temporarily attach disposable clone to default bridge for OS package repo updates."""
    bridge_net: Any = None
    connected = False
    try:
        try:
            bridge_net = client.networks.get("bridge")
            bridge_net.connect(container)
            connected = True
        except (NotFound, APIError, DockerException) as exc:
            logger.warning("sandbox_bridge_attach_skipped", error=str(exc))
        _exec_package_upgrade(container, action)
    finally:
        if connected and bridge_net is not None:
            try:
                bridge_net.disconnect(container, force=True)
            except (NotFound, APIError, DockerException) as exc:
                logger.warning("sandbox_bridge_detach_failed", error=str(exc))


def _exec_file_permissions(container: Any, action: FilePermissionsAction) -> None:
    res = container.exec_run(["chmod", action.mode, action.path])
    if res.exit_code != 0:
        raise RuntimeError(f"chmod failed (rc={res.exit_code}): {res.output!r}")
    if action.owner:
        own_res = container.exec_run(["chown", action.owner, action.path])
        if own_res.exit_code != 0:
            raise RuntimeError(f"chown failed (rc={own_res.exit_code}): {own_res.output!r}")


def _exec_sysctl(container: Any, action: SysctlSetAction) -> None:
    res = container.exec_run(["sysctl", "-w", f"{action.key}={action.value}"])
    if res.exit_code != 0:
        raise RuntimeError(f"sysctl failed (rc={res.exit_code}): {res.output!r}")


def _exec_service_reload(container: Any, action: ServiceReloadAction) -> None:
    deadline = time.monotonic() + 10.0
    if action.service == "sshd":
        while time.monotonic() < deadline:
            pid_res = container.exec_run(["pidof", "sshd"])
            pids = pid_res.output.decode("utf-8", errors="replace").split()
            if pid_res.exit_code == 0 and pids:
                sig = "-HUP" if action.strategy != "restart" else "-TERM"
                res = container.exec_run(["kill", sig, pids[0]])
                if res.exit_code == 0:
                    return
            time.sleep(0.3)
        raise RuntimeError("sshd reload failed: process not ready in clone.")
    if action.service == "httpd":
        flag = "restart" if action.strategy == "restart" else "graceful"
        res = container.exec_run(["apachectl", "-k", flag])
        if res.exit_code != 0:
            raise RuntimeError(f"httpd reload failed (rc={res.exit_code}): {res.output!r}")
        return
    if action.service == "nginx":
        res = container.exec_run(["nginx", "-s", "reload"])
        if res.exit_code != 0:
            raise RuntimeError(f"nginx reload failed (rc={res.exit_code}): {res.output!r}")
        return
    raise RuntimeError(f"Unsupported reload service '{action.service}'.")


def _check_auto_availability(container: Any, profile: TargetProfile) -> tuple[bool, str]:
    """Auto-derived availability gate: container running + healthcheck + listening ports."""
    details: list[str] = []

    container.reload()
    if getattr(container, "status", "") != "running":
        return False, f"Clone status is '{getattr(container, 'status', 'unknown')}', not running."
    details.append("status=running")

    if profile.healthcheck_cmd:
        hc = container.exec_run(profile.healthcheck_cmd)
        if hc.exit_code != 0:
            return False, f"Healthcheck failed (rc={hc.exit_code})."
        details.append("healthcheck=ok")

    if profile.listening_tcp_ports:
        deadline = time.monotonic() + 8.0
        missing: list[int] = []
        while time.monotonic() < deadline:
            post_ports: set[int] = set()
            for proc_path in ("/proc/net/tcp", "/proc/net/tcp6"):
                res = container.exec_run(["cat", proc_path])
                if res.exit_code == 0:
                    post_ports.update(
                        parse_proc_net_tcp_listening_ports(
                            res.output.decode("utf-8", errors="replace")
                        )
                    )
            missing = [p for p in profile.listening_tcp_ports if p not in post_ports]
            if not missing:
                break
            time.sleep(0.3)
        if missing:
            return False, f"Listening TCP port(s) lost after reload: {missing}."
        details.append(f"ports={profile.listening_tcp_ports}")

    return True, ", ".join(details)


class SandboxRunner:
    """Executes any Gatekeeper-approved 5-Primitive plan inside a disposable target clone."""

    def __init__(
        self,
        *,
        gatekeeper: Gatekeeper | None = None,
        config: SandboxConfig | None = None,
        trivy_scanner: TrivyScanner | None = None,
    ) -> None:
        self._gatekeeper = gatekeeper or Gatekeeper()
        self._config = config or SandboxConfig()
        self._trivy_scanner = trivy_scanner

    def verify_proposal(
        self,
        proposal: PatchProposal,
        profile: TargetProfile,
        hygiene: ZeroResidueDockerContext,
    ) -> SandboxProof:
        """Clone live target read-only, apply primitives, and run security + availability gates."""
        decision = self._gatekeeper.validate_patch_proposal(proposal)
        if not decision.allowed:
            raise PermissionError(
                f"Gatekeeper denied proposal {proposal.proposal_id}: {decision.reasons}"
            )

        client = hygiene.docker_client
        short_id = uuid.uuid4().hex[:8]
        snap_repo = "hiveward-sandbox-snap"
        snap_tag = f"{hygiene.run_id[:12]}-{short_id}"
        post_repo = "hiveward-sandbox-post"
        post_tag = f"{hygiene.run_id[:12]}-{short_id}"
        clone_name = f"hiveward-sandbox-{short_id}"

        snapshot_image_id = ""
        post_image_id = ""
        clone_container: Any = None
        diffs: list[str] = []
        sec_passed = False
        avail_passed = False
        sec_detail = "Verification did not complete."
        avail_detail = "Verification did not complete."
        sandbox_cleaned = False
        cleanup_errors: list[str] = []
        validated_syntax: list[str] = []
        replaced_checks_ok = True
        checks_run: list[str] = ["generic_security_gate", "auto_availability_gate"]
        before_cve_ids = sorted({cve.cve_id for cve in profile.cves})
        after_cve_ids: list[str] = []
        fixed_cve_ids: list[str] = []
        introduced_cve_ids: list[str] = []

        try:
            # 1. Read-only snapshot commit of live target (NEVER mutates live container).
            live_target = client.containers.get(proposal.target_name)
            snapshot_img = live_target.commit(repository=snap_repo, tag=snap_tag)
            snapshot_image_id = str(snapshot_img.id or f"{snap_repo}:{snap_tag}")
            hygiene.register_image_id(snapshot_image_id)

            # 2. Launch isolated clone on internal network (read-only mount of shared key volume
            #    when present on the live target so clone keeps identical runtime state).
            clone_volumes: dict[str, dict[str, str]] | None = None
            live_mounts = (getattr(live_target, "attrs", None) or {}).get("Mounts") or []
            for mnt in live_mounts:
                if (
                    isinstance(mnt, dict)
                    and mnt.get("Type") == "volume"
                    and mnt.get("Name") == self._config.keys_volume
                ):
                    clone_volumes = {
                        self._config.keys_volume: {
                            "bind": str(mnt.get("Destination", "/run/hiveward-keys")),
                            "mode": "ro",
                        }
                    }
                    break

            clone_container = client.containers.run(
                snapshot_image_id,
                detach=True,
                name=clone_name,
                hostname=clone_name,
                network=self._config.network_name,
                volumes=clone_volumes,
                mem_limit=self._config.memory_limit,
                labels=hygiene.labels({"hiveward.component": "sandbox"}),
            )

            # 3. Execute primitives in sequence strictly inside the clone.
            for action in proposal.actions:
                if isinstance(action, ConfigReplaceAction):
                    before = _read_file_from_container(clone_container, action.path)
                    after, diff = apply_config_replace(
                        before,
                        search_block=action.search_block,
                        replace_block=action.replace_block,
                        path=action.path,
                    )
                    _write_file_to_container(clone_container, action.path, after)
                    if diff:
                        diffs.append(diff)
                    val_argv = _validator_argv(action.validator)
                    if val_argv is not None:
                        val_res = clone_container.exec_run(val_argv)
                        if val_res.exit_code != 0:
                            raise RuntimeError(
                                f"Validator {action.validator} failed: {val_res.output!r}"
                            )
                        validated_syntax.append(action.validator)
                    verify_text = _read_file_from_container(clone_container, action.path)
                    if action.replace_block not in verify_text:
                        replaced_checks_ok = False
                elif isinstance(action, PackageUpgradeAction):
                    _exec_package_upgrade_with_egress(client, clone_container, action)
                elif isinstance(action, FilePermissionsAction):
                    _exec_file_permissions(clone_container, action)
                elif isinstance(action, SysctlSetAction):
                    _exec_sysctl(clone_container, action)
                elif isinstance(action, ServiceReloadAction):
                    _exec_service_reload(clone_container, action)

            # 4. Generic Security Gate (syntax + non-empty diff + verified write).
            config_diff_combined = "".join(diffs)
            has_config_actions = any(isinstance(a, ConfigReplaceAction) for a in proposal.actions)
            has_pkg_upgrade = any(isinstance(a, PackageUpgradeAction) for a in proposal.actions)
            if has_config_actions:
                sec_passed = bool(config_diff_combined) and replaced_checks_ok
                val_note = f", syntax={validated_syntax}" if validated_syntax else ""
                sec_detail = (
                    f"Config diff verified in clone{val_note}."
                    if sec_passed
                    else "Config replacement verification failed in clone."
                )
            else:
                sec_passed = True
                sec_detail = "All non-config primitives executed cleanly in clone."

            # 4b. Universal CVE Security Gate (when Trivy scanner is provided and active).
            if self._trivy_scanner is not None and (profile.trivy_scanned or has_pkg_upgrade):
                checks_run.append("trivy_cve_gate")
                post_img = clone_container.commit(repository=post_repo, tag=post_tag)
                post_image_id = str(post_img.id or f"{post_repo}:{post_tag}")
                hygiene.register_image_id(post_image_id)
                try:
                    after_cves = self._trivy_scanner.scan_image(post_image_id, hygiene)
                except TrivyScanError as exc:
                    sec_passed = False
                    sec_detail = f"Trivy post-patch scan failed: {exc}"[:2_048]
                else:
                    after_cve_ids = sorted({cve.cve_id for cve in after_cves})
                    fixed_cve_ids, introduced_cve_ids = diff_cve_scans(profile.cves, after_cves)
                    if introduced_cve_ids:
                        sec_passed = False
                        sec_detail = (f"CVE regression detected: introduced {introduced_cve_ids}.")[
                            :2_048
                        ]
                    elif has_pkg_upgrade and not fixed_cve_ids:
                        sec_passed = False
                        sec_detail = "Package upgrade completed but zero CVEs were resolved."
                    elif fixed_cve_ids:
                        sec_detail = (
                            f"{sec_detail} Trivy gate passed: fixed {len(fixed_cve_ids)} CVE(s), "
                            "0 regressions."
                        )[:2_048]
                    else:
                        sec_detail = f"{sec_detail} Trivy gate passed: 0 regressions."[:2_048]

            # 5. Auto-Derived Availability Gate (running + HEALTHCHECK + listening TCP ports).
            avail_passed, avail_detail = _check_auto_availability(clone_container, profile)
        except Exception as exc:
            sec_detail = f"Sandbox verification error: {exc}"[:2_048]
            avail_detail = f"Sandbox verification aborted: {type(exc).__name__}"
            logger.warning(
                "sandbox_verification_failed",
                proposal_id=proposal.proposal_id,
                error=str(exc),
            )
        finally:
            if clone_container is not None:
                try:
                    clone_container.remove(force=True, v=True)
                except (NotFound, APIError, DockerException) as exc:
                    cleanup_errors.append(f"clone:{exc}")
            if post_image_id:
                try:
                    client.images.remove(image=post_image_id, force=True, noprune=False)
                except NotFound:
                    pass
                except (APIError, DockerException) as exc:
                    cleanup_errors.append(f"post_image:{exc}")
            if snapshot_image_id:
                try:
                    client.images.remove(image=snapshot_image_id, force=True, noprune=False)
                except NotFound:
                    pass
                except (APIError, DockerException) as exc:
                    cleanup_errors.append(f"snapshot:{exc}")
            sandbox_cleaned = len(cleanup_errors) == 0

        config_diff = "".join(diffs)
        verified = sec_passed and avail_passed
        diff_sha = hashlib.sha256(config_diff.encode("utf-8")).hexdigest()
        return SandboxProof(
            proof_id=f"proof-{uuid.uuid4().hex[:12]}",
            proposal_id=proposal.proposal_id,
            run_id=hygiene.run_id,
            passed=verified,
            verified=verified,
            checks_run=checks_run,
            diff_sha256=diff_sha,
            stdout_excerpt=f"security={sec_detail} | availability={avail_detail}"[:4_096],
            snapshot_image_id=snapshot_image_id,
            clone_container_name=clone_name,
            security_check_passed=sec_passed,
            security_check_detail=sec_detail,
            availability_check_passed=avail_passed,
            availability_check_detail=avail_detail,
            sandbox_cleaned=sandbox_cleaned,
            config_diff=config_diff,
            before_cve_ids=before_cve_ids,
            after_cve_ids=after_cve_ids,
            fixed_cve_ids=fixed_cve_ids,
            introduced_cve_ids=introduced_cve_ids,
        )
