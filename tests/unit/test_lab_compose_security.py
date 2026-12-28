"""Security invariant tests for lab/docker-compose.yml."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

COMPOSE_PATH = Path(__file__).resolve().parents[2] / "lab" / "docker-compose.yml"


def _load_compose() -> dict[str, Any]:
    raw = COMPOSE_PATH.read_text(encoding="utf-8")
    data = yaml.safe_load(raw)
    assert isinstance(data, dict)
    return data


def _labels_to_dict(labels: list[str] | dict[str, str] | None) -> dict[str, str]:
    if not labels:
        return {}
    if isinstance(labels, dict):
        return {str(k): str(v) for k, v in labels.items()}
    result: dict[str, str] = {}
    for entry in labels:
        key, _, value = entry.partition("=")
        result[key] = value
    return result


def test_all_lab_networks_are_internal_and_managed() -> None:
    compose = _load_compose()
    networks: dict[str, Any] = compose.get("networks", {})
    assert networks, "Expected at least one network in lab/docker-compose.yml"
    for name, cfg in networks.items():
        assert cfg.get("internal") is True, f"Network '{name}' must set internal: true"
        labels = _labels_to_dict(cfg.get("labels"))
        assert labels.get("hiveward.managed") == "true", (
            f"Network '{name}' must carry hiveward.managed=true"
        )


def test_services_never_publish_ports_and_are_managed_and_bounded() -> None:
    compose = _load_compose()
    services: dict[str, Any] = compose.get("services", {})
    assert services, "Expected services in lab/docker-compose.yml"

    for name, cfg in services.items():
        assert "ports" not in cfg, f"Service '{name}' must NOT publish host ports"
        profiles = set(cfg.get("profiles", []))
        assert profiles & {"lite", "blind", "cve", "wazuh"}, (
            f"Service '{name}' must belong to 'lite', 'blind', 'cve', or 'wazuh' profile"
        )
        assert cfg.get("mem_limit"), f"Service '{name}' must set mem_limit"
        labels = _labels_to_dict(cfg.get("labels"))
        assert labels.get("hiveward.managed") == "true", (
            f"Service '{name}' must carry hiveward.managed=true"
        )

        if "redteam" not in name and "mock-wazuh" not in name:
            assert name.startswith("hiveward-target-"), (
                f"Target service '{name}' must start with 'hiveward-target-'"
            )


def test_lab_volumes_are_managed() -> None:
    compose = _load_compose()
    volumes: dict[str, Any] = compose.get("volumes", {})
    for name, cfg in volumes.items():
        labels = _labels_to_dict(cfg.get("labels"))
        assert labels.get("hiveward.managed") == "true", (
            f"Volume '{name}' must carry hiveward.managed=true"
        )
