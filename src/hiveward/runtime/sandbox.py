"""Deterministic clone-only sandbox verification runner with Dual Verification Gate."""

from __future__ import annotations

import difflib
import hashlib
import io
import json
import posixpath
import re
import tarfile
import time
import uuid
from typing import TYPE_CHECKING, Any

import structlog
from docker.errors import APIError, DockerException, NotFound
from pydantic import BaseModel, ConfigDict, Field

from hiveward.contracts.remediation import PatchProposal, SandboxProof
from hiveward.policy.gatekeeper import Gatekeeper

if TYPE_CHECKING:
    from hiveward.runtime.docker_hygiene import ZeroResidueDockerContext

logger = structlog.get_logger(__name__)

DEFAULT_LAB_NETWORK = "hiveward_lab_internal"
DEFAULT_KEYS_VOLUME = "hiveward_lab_keys"
DEFAULT_PROBE_IMAGE = "hiveward-lab-hiveward-redteam-runner:latest"


class SandboxConfig(BaseModel):
    """Configuration for an isolated, ephemeral verification sandbox."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    network_name: str = Field(default=DEFAULT_LAB_NETWORK, min_length=1, max_length=128)
    keys_volume: str = Field(default=DEFAULT_KEYS_VOLUME, min_length=1, max_length=128)
    probe_image: str = Field(default=DEFAULT_PROBE_IMAGE, min_length=1, max_length=256)
    memory_limit: str = Field(default="256m", min_length=2, max_length=16)
    cpu_quota: int = Field(default=50_000, gt=0)
    timeout_seconds: int = Field(default=120, gt=0, le=900)
    network_disabled: bool = False
    read_only_root_fs: bool = False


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


def apply_sshd_hardening(original: str, directives: dict[str, str]) -> tuple[str, str]:
    """Deterministically apply OpenSSH hardening directives and return (updated, diff)."""
    lines = original.splitlines()
    seen: set[str] = set()
    updated_lines: list[str] = []

    for line in lines:
        stripped = line.strip()
        replaced = False
        for key, value in directives.items():
            if re.match(rf"^#?\s*{re.escape(key)}\b", stripped):
                if key not in seen:
                    updated_lines.append(f"{key} {value}")
                    seen.add(key)
                replaced = True
                break
        if not replaced:
            updated_lines.append(line)

    for key, value in directives.items():
        if key not in seen:
            updated_lines.append(f"{key} {value}")

    updated = "\n".join(updated_lines) + "\n"
    diff = compute_unified_diff(original, updated, path="/etc/ssh/sshd_config")
    return updated, diff


def apply_apache_root_restriction(original: str) -> tuple[str, str]:
    """Restore ``Require all denied`` inside Apache's ``<Directory />`` block."""
    block_re = re.compile(
        r"(<Directory\s+/\s*>)(.*?)(</Directory>)",
        re.IGNORECASE | re.DOTALL,
    )

    def _replace(match: re.Match[str]) -> str:
        opening, body, closing = match.group(1), match.group(2), match.group(3)
        if re.search(r"Require\s+all\s+granted", body, flags=re.IGNORECASE):
            new_body = re.sub(
                r"Require\s+all\s+granted",
                "Require all denied",
                body,
                flags=re.IGNORECASE,
            )
        elif re.search(r"Require\s+all\s+denied", body, flags=re.IGNORECASE):
            new_body = body
        else:
            new_body = body.rstrip() + "\n    Require all denied\n"
        return f"{opening}{new_body}{closing}"

    updated, count = block_re.subn(_replace, original)
    if count == 0:
        updated = (
            original.rstrip()
            + "\n\n<Directory />\n    AllowOverride none\n    Require all denied\n</Directory>\n"
        )
    diff = compute_unified_diff(original, updated, path="/usr/local/apache2/conf/httpd.conf")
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


def _parse_probe_json(raw_output: str) -> dict[str, Any]:
    start = raw_output.find("{")
    end = raw_output.rfind("}")
    if start == -1 or end == -1 or end < start:
        return {
            "security_check_passed": False,
            "availability_check_passed": False,
            "security_detail": f"Probe emitted no JSON: {raw_output[:200]}",
            "availability_detail": "Probe emitted no JSON.",
        }
    parsed: Any = json.loads(raw_output[start : end + 1])
    if not isinstance(parsed, dict):
        raise ValueError("Probe output JSON must be an object.")
    return parsed


class SandboxRunner:
    """Clones a live target read-only, applies an allowlisted fix, and runs dual verification."""

    def __init__(
        self,
        *,
        gatekeeper: Gatekeeper | None = None,
        config: SandboxConfig | None = None,
    ) -> None:
        self._gatekeeper = gatekeeper or Gatekeeper()
        self._config = config or SandboxConfig()

    def verify_proposal(
        self,
        proposal: PatchProposal,
        hygiene: ZeroResidueDockerContext,
    ) -> SandboxProof:
        """Execute clone-only patch application and Dual Verification Gate."""
        decision = self._gatekeeper.validate_patch_proposal(proposal)
        if not decision.allowed:
            raise PermissionError(
                f"Gatekeeper denied proposal {proposal.proposal_id}: {decision.reasons}"
            )

        client = hygiene.docker_client
        short_id = uuid.uuid4().hex[:8]
        snap_repo = "hiveward-sandbox-snap"
        snap_tag = f"{hygiene.run_id[:12]}-{short_id}"
        clone_name = f"hiveward-sandbox-{short_id}"
        probe_name = f"hiveward-probe-{short_id}"

        snapshot_image_id = ""
        clone_container: Any = None
        probe_container: Any = None
        config_diff = ""
        sec_passed = False
        avail_passed = False
        sec_detail = "Verification did not complete."
        avail_detail = "Verification did not complete."
        sandbox_cleaned = False
        cleanup_errors: list[str] = []

        try:
            # 1. Read-only inspection + snapshot commit of the live target (NEVER mutates live).
            live_target = client.containers.get(proposal.target_name)
            snapshot_img = live_target.commit(repository=snap_repo, tag=snap_tag)
            snapshot_image_id = str(snapshot_img.id or f"{snap_repo}:{snap_tag}")
            hygiene.register_image_id(snapshot_image_id)

            # 2. Launch isolated clone on the internal lab network.
            action = proposal.actions[0]
            clone_volumes: dict[str, dict[str, str]] | None = None
            if action.kind == "sshd_harden_config":
                # Mount shared lab keypair read-only so clone keeps the exact same
                # authorized_keys for availability verification without mutating the volume.
                clone_volumes = {
                    self._config.keys_volume: {"bind": "/run/hiveward-keys", "mode": "ro"}
                }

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

            # 3. Apply allowlisted config transform inside the clone only.
            original = _read_file_from_container(clone_container, action.target_path)
            if action.kind == "sshd_harden_config":
                directives = action.parameters or {
                    "PermitRootLogin": "no",
                    "PasswordAuthentication": "no",
                    "MaxAuthTries": "3",
                    "PerSourcePenalties": "yes",
                }
                updated, config_diff = apply_sshd_hardening(original, directives)
                _write_file_to_container(clone_container, action.target_path, updated)
                syntax = clone_container.exec_run(["sshd", "-t"])
                if syntax.exit_code != 0:
                    raise RuntimeError(f"sshd -t failed: {syntax.output!r}")
                reloaded = False
                deadline = time.monotonic() + 10.0
                while time.monotonic() < deadline:
                    pid_res = clone_container.exec_run(["pidof", "sshd"])
                    pids = pid_res.output.decode("utf-8", errors="replace").split()
                    if pid_res.exit_code == 0 and pids:
                        reload_res = clone_container.exec_run(["kill", "-HUP", pids[0]])
                        if reload_res.exit_code == 0:
                            reloaded = True
                            break
                    time.sleep(0.3)
                if not reloaded:
                    raise RuntimeError("sshd reload failed: sshd process not ready in clone")
                probe_mode = "verify-ssh"
            elif action.kind == "apache_restrict_root_directory":
                updated, config_diff = apply_apache_root_restriction(original)
                _write_file_to_container(clone_container, action.target_path, updated)
                syntax = clone_container.exec_run(["httpd", "-t"])
                if syntax.exit_code != 0:
                    raise RuntimeError(f"httpd -t failed: {syntax.output!r}")
                reload_res = clone_container.exec_run(["apachectl", "-k", "graceful"])
                if reload_res.exit_code != 0:
                    raise RuntimeError(f"apachectl graceful failed: {reload_res.output!r}")
                probe_mode = "verify-web"
            else:
                raise PermissionError(
                    f"SandboxRunner does not support action kind '{action.kind}'."
                )

            # 4. Run Dual Verification Gate from ephemeral probe container on internal network.
            volumes: dict[str, dict[str, str]] = {}
            if probe_mode == "verify-ssh":
                volumes[self._config.keys_volume] = {"bind": "/run/hiveward-keys", "mode": "ro"}

            probe_container = client.containers.create(
                self._config.probe_image,
                command=["--mode", probe_mode, "--host", clone_name],
                name=probe_name,
                network=self._config.network_name,
                volumes=volumes or None,
                mem_limit=self._config.memory_limit,
                labels=hygiene.labels({"hiveward.component": "sandbox-probe"}),
            )
            probe_container.start()
            probe_container.wait(timeout=self._config.timeout_seconds)
            raw_logs = probe_container.logs(stdout=True, stderr=True).decode(
                "utf-8", errors="replace"
            )
            parsed = _parse_probe_json(raw_logs)
            sec_passed = bool(parsed.get("security_check_passed", False))
            avail_passed = bool(parsed.get("availability_check_passed", False))
            sec_detail = str(parsed.get("security_detail", ""))[:2_048]
            avail_detail = str(parsed.get("availability_detail", ""))[:2_048]
        except Exception as exc:
            sec_detail = f"Sandbox verification error: {exc}"[:2_048]
            avail_detail = f"Sandbox verification aborted: {type(exc).__name__}"
            logger.warning(
                "sandbox_verification_failed",
                proposal_id=proposal.proposal_id,
                error=str(exc),
            )
        finally:
            if probe_container is not None:
                try:
                    probe_container.remove(force=True, v=True)
                except (NotFound, APIError, DockerException) as exc:
                    cleanup_errors.append(f"probe:{exc}")
            if clone_container is not None:
                try:
                    clone_container.remove(force=True, v=True)
                except (NotFound, APIError, DockerException) as exc:
                    cleanup_errors.append(f"clone:{exc}")
            if snapshot_image_id:
                try:
                    client.images.remove(image=snapshot_image_id, force=True, noprune=False)
                except (NotFound, APIError, DockerException) as exc:
                    cleanup_errors.append(f"snapshot:{exc}")
            sandbox_cleaned = len(cleanup_errors) == 0

        verified = sec_passed and avail_passed
        diff_sha = hashlib.sha256(config_diff.encode("utf-8")).hexdigest()
        return SandboxProof(
            proof_id=f"proof-{uuid.uuid4().hex[:12]}",
            proposal_id=proposal.proposal_id,
            run_id=hygiene.run_id,
            passed=verified,
            verified=verified,
            checks_run=["security_retest", "availability_health"],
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
        )
