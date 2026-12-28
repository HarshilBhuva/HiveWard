"""Read-only clone inspector collecting a sanitized TargetProfile from a target container."""

from __future__ import annotations

import hashlib
import io
import posixpath
import tarfile
import uuid
from typing import TYPE_CHECKING, Any

import structlog
from docker.errors import APIError, DockerException, NotFound

from hiveward.contracts.target import (
    DiscoveredConfig,
    DiscoveredCVE,
    PackageManager,
    TargetProfile,
)
from hiveward.policy.sanitizer import sanitize_text
from hiveward.runtime.trivy import TrivyScanError, TrivyScanner

if TYPE_CHECKING:
    from hiveward.runtime.docker_hygiene import ZeroResidueDockerContext

logger = structlog.get_logger(__name__)

MAX_CONFIG_BYTES = 8_192

CANDIDATE_CONFIG_PATHS: tuple[str, ...] = (
    "/etc/ssh/sshd_config",
    "/usr/local/apache2/conf/httpd.conf",
    "/etc/apache2/apache2.conf",
    "/etc/nginx/nginx.conf",
    "/etc/redis/redis.conf",
)

CANDIDATE_CONFIG_DIRS: tuple[str, ...] = (
    "/etc/nginx/conf.d",
    "/etc/nginx/http.d",
)


def parse_os_release(content: str) -> tuple[str, str]:
    """Parse ``ID`` and ``VERSION_ID`` from ``/etc/os-release`` text."""
    os_id = "unknown"
    os_version = "unknown"
    for line in content.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, _, raw_val = stripped.partition("=")
        val = raw_val.strip().strip('"').strip("'")
        if key == "ID" and val:
            os_id = val
        elif key == "VERSION_ID" and val:
            os_version = val
    return os_id, os_version


def detect_package_manager(
    os_id: str, available_binaries: set[str] | None = None
) -> PackageManager:
    """Infer container package manager from OS ID or discovered binaries."""
    bins = available_binaries or set()
    if "apk" in bins or os_id == "alpine":
        return "apk"
    if "apt-get" in bins or "apt" in bins or os_id in {"debian", "ubuntu"}:
        return "apt"
    if "dnf" in bins or os_id in {"fedora", "rhel", "centos", "rocky", "almalinux"}:
        return "dnf"
    return "unknown"


def parse_proc_net_tcp_listening_ports(content: str) -> list[int]:
    """Parse listening TCP ports (state ``0A``) from ``/proc/net/tcp`` or ``/proc/net/tcp6``.

    Excludes Docker's embedded DNS resolver bound to ``127.0.0.11`` (``0B00007F``),
    which receives an ephemeral random port per container on user-defined bridge networks.
    """
    ports: set[int] = set()
    for line in content.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 4:
            continue
        local_addr = parts[1]
        state = parts[3].upper()
        if state != "0A" or ":" not in local_addr:
            continue
        ip_hex, _, port_hex = local_addr.rpartition(":")
        if ip_hex.upper().endswith("0B00007F"):
            continue
        try:
            port = int(port_hex, 16)
        except ValueError:
            continue
        if 0 < port <= 65535:
            ports.add(port)
    return sorted(ports)


def _read_container_file(
    container: Any, path: str, *, max_bytes: int = MAX_CONFIG_BYTES
) -> str | None:
    try:
        stream, _stat = container.get_archive(path)
    except (NotFound, APIError, DockerException):
        return None
    buf = io.BytesIO()
    for chunk in stream:
        buf.write(chunk)
    buf.seek(0)
    try:
        with tarfile.open(fileobj=buf, mode="r:*") as tar:
            member = next((m for m in tar.getmembers() if m.isfile()), None)
            if member is None:
                return None
            extracted = tar.extractfile(member)
            if extracted is None:
                return None
            raw = extracted.read(max_bytes)
            return raw.decode("utf-8", errors="replace")
    except (tarfile.TarError, OSError):
        return None


def _read_full_container_file(container: Any, path: str) -> str | None:
    return _read_container_file(container, path, max_bytes=262_144)


def _read_container_conf_dir(container: Any, dir_path: str) -> list[tuple[str, str]]:
    """Read all ``*.conf`` files directly inside ``dir_path`` from a container archive."""
    try:
        stream, _stat = container.get_archive(dir_path)
    except (NotFound, APIError, DockerException):
        return []
    buf = io.BytesIO()
    for chunk in stream:
        buf.write(chunk)
    buf.seek(0)
    results: list[tuple[str, str]] = []
    try:
        with tarfile.open(fileobj=buf, mode="r:*") as tar:
            for member in sorted(tar.getmembers(), key=lambda m: m.name):
                if not member.isfile() or not member.name.endswith(".conf"):
                    continue
                extracted = tar.extractfile(member)
                if extracted is None:
                    continue
                rel = posixpath.basename(member.name)
                full_path = posixpath.join(dir_path, rel)
                raw = extracted.read(262_144)
                results.append((full_path, raw.decode("utf-8", errors="replace")))
    except (tarfile.TarError, OSError):
        return []
    return results


def _extract_healthcheck_cmd(target_attrs: dict[str, Any]) -> list[str] | None:
    config = target_attrs.get("Config")
    if not isinstance(config, dict):
        return None
    health = config.get("Healthcheck")
    if not isinstance(health, dict):
        return None
    test_cmd = health.get("Test")
    if isinstance(test_cmd, list) and len(test_cmd) >= 2:
        mode = str(test_cmd[0])
        if mode == "CMD-SHELL":
            return ["sh", "-c", str(test_cmd[1])]
        if mode == "CMD":
            return [str(part) for part in test_cmd[1:]]
    return None


def _decode_exec_output(output: Any) -> str:
    if isinstance(output, bytes):
        return output.decode("utf-8", errors="replace")
    return b"".join(output).decode("utf-8", errors="replace")


class TargetInspector:
    """Inspects a target container via a disposable clone and returns a TargetProfile."""

    def __init__(
        self,
        *,
        trivy_scanner: TrivyScanner | None = None,
    ) -> None:
        self._trivy_scanner = trivy_scanner

    def inspect(
        self,
        target_name: str,
        hygiene: ZeroResidueDockerContext,
        *,
        scan_cves: bool = False,
    ) -> TargetProfile:
        """Snapshot and inspect ``target_name`` without mutating the live container."""
        client = hygiene.docker_client
        short_id = uuid.uuid4().hex[:8]
        snap_repo = "hiveward-inspect-snap"
        snap_tag = f"{hygiene.run_id[:12]}-{short_id}"
        clone_name = f"hiveward-inspect-{short_id}"

        snapshot_image_id = ""
        clone_container: Any = None
        try:
            live_target = client.containers.get(target_name)
            live_attrs: dict[str, Any] = dict(getattr(live_target, "attrs", None) or {})
            healthcheck_cmd = _extract_healthcheck_cmd(live_attrs)

            # Read live /proc listening ports and processes non-intrusively before snapshot.
            ports: set[int] = set()
            for proc_path in ("/proc/net/tcp", "/proc/net/tcp6"):
                res = live_target.exec_run(["cat", proc_path])
                if res.exit_code == 0:
                    ports.update(
                        parse_proc_net_tcp_listening_ports(_decode_exec_output(res.output))
                    )

            proc_res = live_target.exec_run(["sh", "-c", "cat /proc/[0-9]*/comm 2>/dev/null"])
            processes = (
                sorted(
                    {
                        line.strip()
                        for line in _decode_exec_output(proc_res.output).splitlines()
                        if line.strip()
                    }
                )
                if proc_res.exit_code == 0
                else []
            )

            # Commit to a temporary inspection snapshot and read files from the clone.
            snapshot_img = live_target.commit(repository=snap_repo, tag=snap_tag)
            snapshot_image_id = str(snapshot_img.id or f"{snap_repo}:{snap_tag}")
            hygiene.register_image_id(snapshot_image_id)

            clone_container = client.containers.create(
                snapshot_image_id,
                name=clone_name,
                mem_limit="256m",
                labels=hygiene.labels({"hiveward.component": "inspector"}),
            )

            os_release = (
                _read_container_file(clone_container, "/etc/os-release")
                or _read_container_file(clone_container, "/usr/lib/os-release")
                or ""
            )
            os_id, os_version = parse_os_release(os_release)
            pkg_mgr = detect_package_manager(os_id)

            discovered: list[DiscoveredConfig] = []
            seen_paths: set[str] = set()
            for cfg_path in CANDIDATE_CONFIG_PATHS:
                content = _read_full_container_file(clone_container, cfg_path)
                if content is None:
                    continue
                digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
                # Keep config excerpt strictly bounded and sanitized against comment injection.
                sanitized_excerpt = sanitize_text(content[:4_096], source=cfg_path).wrapped_text
                excerpt = sanitized_excerpt[:MAX_CONFIG_BYTES]
                discovered.append(DiscoveredConfig(path=cfg_path, sha256=digest, excerpt=excerpt))
                seen_paths.add(cfg_path)

            for cfg_dir in CANDIDATE_CONFIG_DIRS:
                for cfg_path, content in _read_container_conf_dir(clone_container, cfg_dir):
                    if cfg_path in seen_paths:
                        continue
                    digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
                    sanitized_excerpt = sanitize_text(content[:4_096], source=cfg_path).wrapped_text
                    excerpt = sanitized_excerpt[:MAX_CONFIG_BYTES]
                    discovered.append(
                        DiscoveredConfig(path=cfg_path, sha256=digest, excerpt=excerpt)
                    )
                    seen_paths.add(cfg_path)

            cves: list[DiscoveredCVE] = []
            trivy_scanned = False
            if scan_cves:
                scanner = self._trivy_scanner or TrivyScanner()
                try:
                    cves = scanner.scan_image(snapshot_image_id, hygiene)
                    trivy_scanned = True
                except TrivyScanError as exc:
                    logger.warning(
                        "inspector_trivy_scan_failed",
                        target=target_name,
                        error=str(exc),
                    )

            return TargetProfile(
                target_id=target_name,
                os_id=os_id,
                os_version=os_version,
                package_manager=pkg_mgr,
                listening_tcp_ports=sorted(ports),
                processes=processes,
                healthcheck_cmd=healthcheck_cmd,
                discovered_configs=discovered,
                cves=cves,
                trivy_scanned=trivy_scanned,
            )
        finally:
            if clone_container is not None:
                try:
                    clone_container.remove(force=True, v=True)
                except (NotFound, APIError, DockerException) as exc:
                    logger.warning("inspector_clone_remove_failed", name=clone_name, error=str(exc))
            if snapshot_image_id:
                try:
                    client.images.remove(image=snapshot_image_id, force=True, noprune=False)
                except NotFound:
                    pass
                except (APIError, DockerException) as exc:
                    logger.warning(
                        "inspector_snapshot_remove_failed",
                        image_id=snapshot_image_id,
                        error=str(exc),
                    )
