"""Unit tests for PatchSubagent, Gatekeeper sandbox checks, config transforms, and SandboxRunner."""

from __future__ import annotations

import io
import json
import tarfile
from dataclasses import dataclass, field
from typing import Any

import yaml

from hiveward.agents.patcher import PatchSubagent
from hiveward.contracts.alerts import Finding, Severity
from hiveward.contracts.policy import ActionTier
from hiveward.policy.gatekeeper import Gatekeeper, can_enter_sandbox
from hiveward.runtime.llm_client import DeterministicHeuristicLLMClient
from hiveward.runtime.sandbox import (
    SandboxRunner,
    apply_apache_root_restriction,
    apply_sshd_hardening,
)


def _ssh_finding() -> Finding:
    return Finding(
        finding_id="f-ssh-1",
        title="SSH Brute Force",
        summary="6 failed password logins",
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


def test_patch_subagent_generates_valid_ssh_and_web_playbooks() -> None:
    patcher = PatchSubagent(llm_client=DeterministicHeuristicLLMClient())
    gk = Gatekeeper()

    ssh_prop = patcher.run(_ssh_finding())
    assert ssh_prop.actions[0].kind == "sshd_harden_config"
    assert gk.validate_patch_proposal(ssh_prop).allowed is True
    ssh_pb = yaml.safe_load(ssh_prop.ansible_playbook_yaml)
    assert isinstance(ssh_pb, list) and len(ssh_pb) == 1
    assert ssh_pb[0]["hosts"] == "hiveward-target-ssh"

    web_prop = patcher.run(_web_finding())
    assert web_prop.actions[0].kind == "apache_restrict_root_directory"
    assert gk.validate_patch_proposal(web_prop).allowed is True
    web_pb = yaml.safe_load(web_prop.ansible_playbook_yaml)
    assert isinstance(web_pb, list) and len(web_pb) == 1
    assert web_pb[0]["hosts"] == "hiveward-target-web"


def test_can_enter_sandbox_blocks_quarantined_and_tier2_findings() -> None:
    assert can_enter_sandbox(_ssh_finding()).allowed is True

    quarantined = Finding(
        finding_id="f-pi-1",
        title="Prompt Injection",
        summary="Tainted log",
        severity=Severity.HIGH,
        target_id="hiveward-target-web",
        mitre_attack_ids=["AML.T0051"],
        recommended_action_tier=ActionTier.TIER2_HUMAN_APPROVAL,
        quarantine_enforced=True,
        confidence=0.95,
    )
    decision = can_enter_sandbox(quarantined)
    assert decision.allowed is False
    assert any("quarantined" in r.lower() for r in decision.reasons)

    tier2 = _web_finding().model_copy(
        update={"recommended_action_tier": ActionTier.TIER2_HUMAN_APPROVAL}
    )
    assert can_enter_sandbox(tier2).allowed is False


def test_config_transforms_produce_clean_unified_diffs() -> None:
    orig_ssh = (
        "Port 22\n"
        "PermitRootLogin yes\n"
        "PasswordAuthentication yes\n"
        "MaxAuthTries 10\n"
        "PerSourcePenalties no\n"
    )
    updated_ssh, ssh_diff = apply_sshd_hardening(
        orig_ssh,
        {
            "PermitRootLogin": "no",
            "PasswordAuthentication": "no",
            "MaxAuthTries": "3",
            "PerSourcePenalties": "yes",
        },
    )
    assert "PermitRootLogin no" in updated_ssh
    assert "PasswordAuthentication no" in updated_ssh
    assert "MaxAuthTries 3" in updated_ssh
    assert "PerSourcePenalties yes" in updated_ssh
    assert "-PermitRootLogin yes" in ssh_diff
    assert "+PermitRootLogin no" in ssh_diff

    orig_apache = (
        "ServerName hiveward-target-web\n"
        "<Directory />\n"
        "    AllowOverride none\n"
        "    Require all granted\n"
        "</Directory>\n"
    )
    updated_apache, apache_diff = apply_apache_root_restriction(orig_apache)
    assert "Require all denied" in updated_apache
    assert "Require all granted" not in updated_apache
    assert "-    Require all granted" in apache_diff
    assert "+    Require all denied" in apache_diff


def _make_tar_bytes(filename: str, content: str) -> bytes:
    buf = io.BytesIO()
    encoded = content.encode("utf-8")
    with tarfile.open(fileobj=buf, mode="w") as tar:
        info = tarfile.TarInfo(name=filename)
        info.size = len(encoded)
        tar.addfile(info, io.BytesIO(encoded))
    return buf.getvalue()


@dataclass
class _ExecResult:
    exit_code: int
    output: bytes = b""


@dataclass
class _FakeImage:
    id: str


@dataclass
class _FakeContainer:
    name: str
    removed: bool = False
    mutated: bool = False
    _content: str = "PermitRootLogin yes\nPasswordAuthentication yes\n"
    _probe_json: dict[str, Any] = field(default_factory=dict)
    _raise_on_wait: bool = False

    def commit(self, repository: str, tag: str) -> _FakeImage:
        return _FakeImage(id=f"sha256:{repository}:{tag}")

    def get_archive(self, path: str) -> tuple[list[bytes], dict[str, Any]]:
        return [_make_tar_bytes("sshd_config", self._content)], {}

    def put_archive(self, path: str, data: bytes) -> bool:
        self.mutated = True
        return True

    def exec_run(self, cmd: list[str]) -> _ExecResult:
        return _ExecResult(exit_code=0, output=b"ok")

    def start(self) -> None:
        pass

    def wait(self, timeout: int = 120) -> dict[str, int]:
        if self._raise_on_wait:
            raise RuntimeError("probe crashed")
        return {"StatusCode": 0}

    def logs(self, stdout: bool = True, stderr: bool = True) -> bytes:
        return json.dumps(self._probe_json).encode("utf-8")

    def remove(self, force: bool = False, v: bool = False) -> None:
        self.removed = True


class _FakeHygiene:
    def __init__(self, client: Any) -> None:
        self.docker_client = client
        self.run_id = "test-run-p3-0001"
        self.registered_images: list[str] = []

    def labels(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        base = {"hiveward.managed": "true", "hiveward.run_id": self.run_id}
        if extra:
            base.update(extra)
        return base

    def register_image_id(self, image_id: str) -> None:
        self.registered_images.append(image_id)


def _build_mock_client(
    probe_json: dict[str, Any], *, raise_on_wait: bool = False
) -> tuple[Any, _FakeContainer, list[_FakeContainer], list[str]]:
    live = _FakeContainer(name="hiveward-target-ssh")
    created: list[_FakeContainer] = []
    removed_images: list[str] = []

    class _Containers:
        def get(self, name: str) -> _FakeContainer:
            return live

        def run(self, image: str, **kwargs: Any) -> _FakeContainer:
            c = _FakeContainer(name=kwargs["name"])
            created.append(c)
            return c

        def create(self, image: str, **kwargs: Any) -> _FakeContainer:
            c = _FakeContainer(
                name=kwargs["name"],
                _probe_json=probe_json,
                _raise_on_wait=raise_on_wait,
            )
            created.append(c)
            return c

    class _Images:
        def remove(self, image: str, force: bool = False, noprune: bool = False) -> None:
            removed_images.append(image)

    class _Client:
        containers = _Containers()
        images = _Images()

    return _Client(), live, created, removed_images


def test_sandbox_runner_dual_gate_and_cleanup_on_failure() -> None:
    proposal = PatchSubagent(llm_client=DeterministicHeuristicLLMClient()).run(_ssh_finding())

    # Case 1: security passed, availability failed -> verified MUST be False.
    client, live, created, removed_images = _build_mock_client(
        {
            "security_check_passed": True,
            "availability_check_passed": False,
            "security_detail": "password rejected",
            "availability_detail": "key auth failed",
        }
    )
    hygiene = _FakeHygiene(client)
    proof = SandboxRunner().verify_proposal(proposal, hygiene)  # type: ignore[arg-type]

    assert live.mutated is False
    assert proof.security_check_passed is True
    assert proof.availability_check_passed is False
    assert proof.verified is False
    assert proof.sandbox_cleaned is True
    assert all(c.removed for c in created)
    assert removed_images == hygiene.registered_images

    # Case 2: exception during probe -> clone, probe, and snapshot STILL cleaned.
    client2, live2, created2, removed_images2 = _build_mock_client({}, raise_on_wait=True)
    hygiene2 = _FakeHygiene(client2)
    proof2 = SandboxRunner().verify_proposal(proposal, hygiene2)  # type: ignore[arg-type]

    assert live2.mutated is False
    assert proof2.verified is False
    assert proof2.sandbox_cleaned is True
    assert all(c.removed for c in created2)
    assert removed_images2 == hygiene2.registered_images
