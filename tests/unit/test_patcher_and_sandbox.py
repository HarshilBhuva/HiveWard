"""Unit tests for inspector parsers, PatchSubagent, runbook compiler, and SandboxRunner."""

from __future__ import annotations

import io
import tarfile
from dataclasses import dataclass
from typing import Any

import yaml

from hiveward.agents.patcher import PatchSubagent
from hiveward.contracts.alerts import Finding, Severity, SocAlertCard
from hiveward.contracts.policy import ActionTier
from hiveward.contracts.target import DiscoveredConfig, TargetProfile
from hiveward.policy.gatekeeper import Gatekeeper
from hiveward.runtime.inspector import (
    detect_package_manager,
    parse_os_release,
    parse_proc_net_tcp_listening_ports,
)
from hiveward.runtime.llm_client import DeterministicHeuristicLLMClient
from hiveward.runtime.sandbox import SandboxRunner, apply_config_replace
from hiveward.soc.runbooks import build_operator_runbook, compile_ansible_playbook

SAMPLE_SHA256 = "a" * 64


def _ssh_profile() -> TargetProfile:
    return TargetProfile(
        target_id="hiveward-target-ssh",
        os_id="alpine",
        os_version="3.21.0",
        package_manager="apk",
        listening_tcp_ports=[22],
        processes=["sshd"],
        discovered_configs=[
            DiscoveredConfig(
                path="/etc/ssh/sshd_config",
                sha256=SAMPLE_SHA256,
                excerpt=(
                    "PermitRootLogin yes\n"
                    "PasswordAuthentication yes\n"
                    "MaxAuthTries 10\n"
                    "PerSourcePenalties no\n"
                ),
            )
        ],
    )


def _web_profile() -> TargetProfile:
    return TargetProfile(
        target_id="hiveward-target-web",
        os_id="debian",
        os_version="11",
        package_manager="apt",
        listening_tcp_ports=[80],
        processes=["httpd"],
        discovered_configs=[
            DiscoveredConfig(
                path="/usr/local/apache2/conf/httpd.conf",
                sha256=SAMPLE_SHA256,
                excerpt=(
                    "<Directory />\n    AllowOverride none\n    Require all granted\n</Directory>\n"
                ),
            )
        ],
    )


def _ssh_finding() -> Finding:
    return Finding(
        finding_id="f-ssh-1",
        title="SSH Brute Force",
        summary="Failed logins",
        severity=Severity.HIGH,
        target_id="hiveward-target-ssh",
        mitre_attack_ids=["T1110.001"],
        recommended_action_tier=ActionTier.TIER1_SANDBOX,
        confidence=0.92,
    )


def _web_finding() -> Finding:
    return Finding(
        finding_id="f-web-1",
        title="Apache CVE-2021-41773",
        summary="Path traversal probe",
        severity=Severity.CRITICAL,
        target_id="hiveward-target-web",
        mitre_attack_ids=["T1190"],
        cve_ids=["CVE-2021-41773"],
        recommended_action_tier=ActionTier.TIER1_SANDBOX,
        confidence=0.96,
    )


def test_inspector_pure_parsers() -> None:
    os_id, os_ver = parse_os_release('NAME="Alpine Linux"\nID=alpine\nVERSION_ID=3.21.0\n')
    assert os_id == "alpine"
    assert os_ver == "3.21.0"
    assert detect_package_manager(os_id) == "apk"
    assert detect_package_manager("debian") == "apt"
    assert detect_package_manager("fedora") == "dnf"

    proc_tcp = (
        "  sl  local_address rem_address   st tx_queue rx_queue\n"
        "   0: 00000000:0016 00000000:0000 0A 00000000:00000000\n"
        "   1: 00000000:0050 00000000:0000 0A 00000000:00000000\n"
        "   2: 0B00007F:9EB1 00000000:0000 0A 00000000:00000000\n"
        "   3: 0100007F:9C40 0100007F:0050 01 00000000:00000000\n"
    )
    assert parse_proc_net_tcp_listening_ports(proc_tcp) == [22, 80]


def test_patch_subagent_and_primitive_compilers() -> None:
    patcher = PatchSubagent(llm_client=DeterministicHeuristicLLMClient())
    gk = Gatekeeper()

    ssh_prop = patcher.run(_ssh_finding(), _ssh_profile())
    assert gk.validate_patch_proposal(ssh_prop).allowed is True
    assert any(a.kind == "config_replace" for a in ssh_prop.actions)
    assert any(a.kind == "service_reload" for a in ssh_prop.actions)
    assert isinstance(yaml.safe_load(compile_ansible_playbook(ssh_prop)), list)

    ssh_card = SocAlertCard(
        alert_id="alert-ssh-1",
        finding=_ssh_finding(),
        recommended_tier=ActionTier.TIER1_SANDBOX,
        summary="SSH hardening verified.",
        patch_proposal=ssh_prop,
        remediation_status="sandbox_verified",
    )
    runbook = build_operator_runbook(ssh_card)
    assert runbook is not None
    assert "sudo cp -a /etc/ssh/sshd_config" in runbook.backup_cmd
    assert "sudo sshd -t" in runbook.validate_and_reload_cmd
    assert "--check --diff --become" in runbook.ansible_check_cmd

    web_prop = patcher.run(_web_finding(), _web_profile())
    assert gk.validate_patch_proposal(web_prop).allowed is True
    assert isinstance(yaml.safe_load(web_prop.ansible_playbook_yaml), list)

    # Quarantined cards must return None.
    quarantined_card = ssh_card.model_copy(update={"quarantine_enforced": True})
    assert build_operator_runbook(quarantined_card) is None


def test_apply_config_replace_computes_unified_diff() -> None:
    updated, diff = apply_config_replace(
        "PermitRootLogin yes\nPasswordAuthentication yes\n",
        search_block="PermitRootLogin yes",
        replace_block="PermitRootLogin no",
        path="/etc/ssh/sshd_config",
    )
    assert "PermitRootLogin no" in updated
    assert "-PermitRootLogin yes" in diff
    assert "+PermitRootLogin no" in diff


def _make_tar_bytes(filename: str, content: str) -> bytes:
    buf = io.BytesIO()
    encoded = content.encode("utf-8")
    with tarfile.open(fileobj=buf, mode="w") as tar:
        info = tarfile.TarInfo(name=filename)
        info.size = len(encoded)
        tar.addfile(info, io.BytesIO(encoded))
    return buf.getvalue()


def _extract_tar_text(data: bytes) -> str:
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tar:
        member = next(m for m in tar.getmembers() if m.isfile())
        extracted = tar.extractfile(member)
        assert extracted is not None
        return extracted.read().decode("utf-8")


@dataclass
class _ExecResult:
    exit_code: int
    output: bytes = b""


@dataclass
class _FakeImage:
    id: str


class _FakeContainer:
    def __init__(self, name: str, content: str = "", *, health_rc: int = 0) -> None:
        self.name = name
        self.content = content
        self.status = "running"
        self.removed = False
        self.mutated = False
        self.attrs: dict[str, Any] = {"Mounts": []}
        self._health_rc = health_rc

    def commit(self, repository: str, tag: str) -> _FakeImage:
        return _FakeImage(id=f"sha256:{repository}:{tag}")

    def reload(self) -> None:
        pass

    def get_archive(self, path: str) -> tuple[list[bytes], dict[str, Any]]:
        return [_make_tar_bytes("sshd_config", self.content)], {}

    def put_archive(self, path: str, data: bytes) -> bool:
        self.mutated = True
        self.content = _extract_tar_text(data)
        return True

    def exec_run(self, cmd: list[str]) -> _ExecResult:
        if cmd == ["pidof", "sshd"]:
            return _ExecResult(exit_code=0, output=b"42\n")
        if cmd == ["cat", "/proc/net/tcp"]:
            return _ExecResult(
                exit_code=0,
                output=(
                    b"  sl local_address rem_address st\n   0: 00000000:0016 00000000:0000 0A\n"
                ),
            )
        if cmd == ["true"]:
            return _ExecResult(exit_code=self._health_rc, output=b"")
        return _ExecResult(exit_code=0, output=b"ok")

    def remove(self, force: bool = False, v: bool = False) -> None:
        self.removed = True


class _FakeHygiene:
    def __init__(self, client: Any) -> None:
        self.docker_client = client
        self.run_id = "test-run-gen-0001"
        self.registered_images: list[str] = []

    def labels(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        return {"hiveward.managed": "true", "hiveward.run_id": self.run_id, **(extra or {})}

    def register_image_id(self, image_id: str) -> None:
        self.registered_images.append(image_id)


def test_sandbox_runner_auto_availability_gate_and_cleanup() -> None:
    profile = _ssh_profile().model_copy(update={"healthcheck_cmd": ["true"]})
    proposal = PatchSubagent(llm_client=DeterministicHeuristicLLMClient()).run(
        _ssh_finding(), profile
    )

    live = _FakeContainer(
        "hiveward-target-ssh",
        content=(
            "PermitRootLogin yes\n"
            "PasswordAuthentication yes\n"
            "MaxAuthTries 10\n"
            "PerSourcePenalties no\n"
        ),
    )
    clones: list[_FakeContainer] = []
    removed_images: list[str] = []

    class _Containers:
        def get(self, name: str) -> _FakeContainer:
            return live

        def run(self, image: str, **kwargs: Any) -> _FakeContainer:
            c = _FakeContainer(name=kwargs["name"], content=live.content, health_rc=0)
            clones.append(c)
            return c

    class _Images:
        def remove(self, image: str, force: bool = False, noprune: bool = False) -> None:
            removed_images.append(image)

    class _Client:
        containers = _Containers()
        images = _Images()

    hygiene = _FakeHygiene(_Client())
    proof = SandboxRunner().verify_proposal(proposal, profile, hygiene)  # type: ignore[arg-type]

    assert live.mutated is False
    assert proof.security_check_passed is True
    assert proof.availability_check_passed is True
    assert proof.verified is True
    assert proof.sandbox_cleaned is True
    assert all(c.removed for c in clones)
    assert removed_images == hygiene.registered_images
