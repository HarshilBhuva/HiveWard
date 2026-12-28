"""Target inspection and discovered configuration contracts."""

from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

PackageManager = Literal["apk", "apt", "dnf", "unknown"]


class DiscoveredConfig(BaseModel):
    """Sanitized, size-bounded excerpt of a discovered service configuration file."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    path: str = Field(..., min_length=1, max_length=512)
    sha256: str = Field(..., pattern=r"^[a-fA-F0-9]{64}$")
    excerpt: str = Field(..., max_length=8_192)


class DiscoveredCVE(BaseModel):
    """Normalized high/critical vulnerability discovered by Trivy image scanning."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    cve_id: str = Field(..., min_length=1, max_length=64)
    package_name: str = Field(..., min_length=1, max_length=128)
    installed_version: str = Field(..., min_length=1, max_length=128)
    fixed_version: str | None = Field(default=None, max_length=128)
    severity: str = Field(..., min_length=1, max_length=32)
    title: str = Field(default="", max_length=512)


class TargetProfile(BaseModel):
    """Read-only environment profile collected from a disposable target clone."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    target_id: str = Field(..., min_length=1, max_length=128)
    os_id: str = Field(default="unknown", max_length=64)
    os_version: str = Field(default="unknown", max_length=64)
    package_manager: PackageManager = "unknown"
    listening_tcp_ports: list[int] = Field(default_factory=list)
    processes: list[str] = Field(default_factory=list)
    healthcheck_cmd: list[str] | None = None
    discovered_configs: list[DiscoveredConfig] = Field(default_factory=list)
    cves: list[DiscoveredCVE] = Field(default_factory=list)
    trivy_scanned: bool = False
    inspected_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
