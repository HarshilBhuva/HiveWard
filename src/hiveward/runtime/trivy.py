"""Universal Trivy CVE scanner operating strictly without mounting docker.sock."""

from __future__ import annotations

import json
import os
import shutil
import subprocess  # nosec B404
import tempfile
import uuid
from pathlib import Path
from typing import TYPE_CHECKING, Any

import structlog
from docker.errors import APIError, DockerException, NotFound

from hiveward.contracts.target import DiscoveredCVE

if TYPE_CHECKING:
    from hiveward.runtime.docker_hygiene import ZeroResidueDockerContext

logger = structlog.get_logger(__name__)

DEFAULT_TRIVY_IMAGE = "aquasec/trivy:0.58.1"
DEFAULT_TRIVY_TIMEOUT_SECONDS = 180
_ALLOWED_SEVERITIES = frozenset({"HIGH", "CRITICAL"})


class TrivyScanError(RuntimeError):
    """Raised when Trivy image scanning fails or produces invalid output."""


def parse_trivy_report(raw_json: str) -> list[DiscoveredCVE]:
    """Parse Trivy JSON output into deduplicated fixable HIGH/CRITICAL DiscoveredCVE entries."""
    if not raw_json.strip():
        return []
    try:
        payload = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        raise TrivyScanError(f"Invalid Trivy JSON output: {exc}") from exc

    if not isinstance(payload, dict):
        raise TrivyScanError("Trivy report root must be a JSON object.")

    results = payload.get("Results")
    if not results:
        return []
    if not isinstance(results, list):
        raise TrivyScanError("Trivy report 'Results' field must be a list.")

    seen: set[tuple[str, str]] = set()
    discovered: list[DiscoveredCVE] = []

    for result in results:
        if not isinstance(result, dict):
            continue
        vulns = result.get("Vulnerabilities")
        if not isinstance(vulns, list):
            continue
        for item in vulns:
            if not isinstance(item, dict):
                continue
            severity = str(item.get("Severity", "")).upper()
            if severity not in _ALLOWED_SEVERITIES:
                continue
            cve_id = str(item.get("VulnerabilityID", "")).strip()
            pkg_name = str(item.get("PkgName", "")).strip()
            installed = str(item.get("InstalledVersion", "")).strip()
            raw_fixed = item.get("FixedVersion")
            fixed_version = str(raw_fixed).strip() if raw_fixed else None
            if not cve_id or not pkg_name or not installed:
                continue
            if not fixed_version:
                continue
            key = (cve_id, pkg_name)
            if key in seen:
                continue
            seen.add(key)
            title = str(item.get("Title", "")).strip()[:512]
            discovered.append(
                DiscoveredCVE(
                    cve_id=cve_id[:64],
                    package_name=pkg_name[:128],
                    installed_version=installed[:128],
                    fixed_version=fixed_version[:128],
                    severity=severity[:32],
                    title=title,
                )
            )

    return discovered


def diff_cve_scans(
    before: list[DiscoveredCVE],
    after: list[DiscoveredCVE],
) -> tuple[list[str], list[str]]:
    """Compute ``(fixed_cve_ids, introduced_cve_ids)`` between before and after scans."""
    before_ids = {cve.cve_id for cve in before}
    after_ids = {cve.cve_id for cve in after}
    fixed = sorted(before_ids - after_ids)
    introduced = sorted(after_ids - before_ids)
    return fixed, introduced


def _save_image_to_tar(client: Any, image_id: str, tar_path: Path) -> None:
    image = client.images.get(image_id)
    with tar_path.open("wb") as handle:
        for chunk in image.save(named=False):
            handle.write(chunk)


class TrivyScanner:
    """Scans a Docker image ID via tarball input (host binary first, container fallback)."""

    def __init__(
        self,
        *,
        enabled: bool = True,
        timeout_seconds: int = DEFAULT_TRIVY_TIMEOUT_SECONDS,
        trivy_image: str = DEFAULT_TRIVY_IMAGE,
    ) -> None:
        self.enabled = enabled
        self._timeout_seconds = timeout_seconds
        self._trivy_image = trivy_image
        self._cache_tmpdir = tempfile.TemporaryDirectory(prefix="hiveward-trivy-cache-")

    def scan_image(
        self,
        image_id: str,
        hygiene: ZeroResidueDockerContext,
    ) -> list[DiscoveredCVE]:
        """Save ``image_id`` to a temp tarball and scan for fixable HIGH/CRITICAL CVEs."""
        if not self.enabled:
            return []

        client = hygiene.docker_client
        with tempfile.TemporaryDirectory(prefix="hiveward-trivy-") as tmp_dir:
            tar_path = Path(tmp_dir) / "image.tar"
            try:
                _save_image_to_tar(client, image_id, tar_path)
            except (DockerException, OSError) as exc:
                raise TrivyScanError(
                    f"Failed to export image '{image_id}' for Trivy scan: {exc}"
                ) from exc

            trivy_bin = shutil.which("trivy")
            if trivy_bin is not None:
                return self._scan_with_host_binary(trivy_bin, tar_path)
            return self._scan_with_ephemeral_container(Path(tmp_dir), hygiene)

    def _scan_with_host_binary(self, trivy_bin: str, tar_path: Path) -> list[DiscoveredCVE]:
        argv = [
            trivy_bin,
            "image",
            "--input",
            str(tar_path),
            "--format",
            "json",
            "--severity",
            "HIGH,CRITICAL",
            "--ignore-unfixed",
            "--quiet",
        ]
        try:
            proc = subprocess.run(  # noqa: S603 # nosec B603
                argv,
                check=False,
                capture_output=True,
                text=True,
                timeout=self._timeout_seconds,
                shell=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise TrivyScanError(
                f"Host Trivy scan timed out after {self._timeout_seconds}s."
            ) from exc
        except OSError as exc:
            raise TrivyScanError(f"Failed to execute host Trivy binary: {exc}") from exc

        if proc.returncode != 0:
            stderr_excerpt = (proc.stderr or "").strip()[:512]
            raise TrivyScanError(f"Host Trivy scan failed (rc={proc.returncode}): {stderr_excerpt}")
        return parse_trivy_report(proc.stdout)

    def _scan_with_ephemeral_container(
        self,
        tar_dir: Path,
        hygiene: ZeroResidueDockerContext,
    ) -> list[DiscoveredCVE]:
        client = hygiene.docker_client
        repo, _, tag = self._trivy_image.partition(":")
        effective_tag = tag or "latest"

        logger.info("trivy_pulling_image", image=self._trivy_image)
        try:
            hygiene.pull_image(repo, tag=effective_tag)
        except DockerException as exc:
            raise TrivyScanError(
                f"Trivy image '{self._trivy_image}' unavailable (offline/airgapped?): {exc}"
            ) from exc

        container_name = f"hiveward-trivy-{uuid.uuid4().hex[:8]}"
        container: Any = None
        cache_dir = Path(self._cache_tmpdir.name)
        logger.info("trivy_scanning_image", container=container_name, image=self._trivy_image)
        try:
            container = client.containers.create(
                self._trivy_image,
                command=[
                    "image",
                    "--input",
                    "/scan/image.tar",
                    "--format",
                    "json",
                    "--severity",
                    "HIGH,CRITICAL",
                    "--ignore-unfixed",
                    "--quiet",
                    "--cache-dir",
                    "/trivy-cache",
                ],
                name=container_name,
                mem_limit="1536m",
                user=f"{os.getuid()}:{os.getgid()}",
                volumes={
                    str(tar_dir): {"bind": "/scan", "mode": "ro"},
                    str(cache_dir): {"bind": "/trivy-cache", "mode": "rw"},
                },
                labels=hygiene.labels({"hiveward.component": "trivy"}),
            )
            container.start()
            result = container.wait(timeout=self._timeout_seconds)
            status_code = int(result.get("StatusCode", 1)) if isinstance(result, dict) else 1
            stdout = container.logs(stdout=True, stderr=False).decode("utf-8", errors="replace")
            stderr = container.logs(stdout=False, stderr=True).decode("utf-8", errors="replace")
            if status_code != 0:
                raise TrivyScanError(
                    f"Containerized Trivy scan failed (rc={status_code}): {stderr.strip()[:512]}"
                )
            return parse_trivy_report(stdout)
        except TrivyScanError:
            raise
        except DockerException as exc:
            raise TrivyScanError(f"Containerized Trivy scan error: {exc}") from exc
        finally:
            if container is not None:
                try:
                    container.remove(force=True, v=True)
                except (NotFound, APIError, DockerException) as exc:
                    logger.warning(
                        "trivy_container_remove_failed",
                        name=container_name,
                        error=str(exc),
                    )
