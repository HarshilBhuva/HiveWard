"""Unit tests for OCSF Detection Finding export and Zero-Privilege GitOps PR handoff."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import httpx
import pytest
import yaml
from typer.testing import CliRunner

from hiveward.cli import app
from hiveward.contracts.alerts import Finding, Severity, SocAlertCard
from hiveward.contracts.policy import ActionTier
from hiveward.contracts.remediation import (
    PackageUpgradeAction,
    PatchProposal,
    SandboxProof,
    compute_proof_sha256,
)
from hiveward.soc.gitops import (
    GitHubPRPublisher,
    GitOpsRefusedError,
    build_gitops_bundle,
)
from hiveward.soc.ocsf import render_ocsf_findings
from hiveward.soc.runbooks import compile_ansible_playbook

if TYPE_CHECKING:
    from pathlib import Path

runner = CliRunner()


def _make_verified_card() -> SocAlertCard:
    finding = Finding(
        finding_id="find-cve-1",
        title="Outdated OpenSSL package",
        summary="Fixable CVE-2024-0727 discovered on hiveward-target-cve.",
        severity=Severity.HIGH,
        target_id="hiveward-target-cve",
        mitre_attack_ids=["T1190"],
        cve_ids=["CVE-2024-0727"],
        recommended_action_tier=ActionTier.TIER1_SANDBOX,
        confidence=0.95,
    )
    proposal = PatchProposal(
        proposal_id="prop-abc12345",
        finding_id=finding.finding_id,
        target_id="hiveward-target-cve",
        rationale="Upgrade openssl via apk.",
        actions=[
            PackageUpgradeAction(
                manager="apk",
                packages=["openssl"],
                description="Upgrade openssl to fixed version",
            )
        ],
        rollback_plan="Restore previous snapshot image.",
    )
    proposal = proposal.model_copy(
        update={"ansible_playbook_yaml": compile_ansible_playbook(proposal)}
    )
    proof = SandboxProof(
        proof_id="proof-123",
        proposal_id=proposal.proposal_id,
        run_id="run-1",
        passed=True,
        verified=True,
        checks_run=["generic_security_gate", "trivy_cve_gate", "auto_availability_gate"],
        diff_sha256="a" * 64,
        security_check_passed=True,
        security_check_detail="Trivy gate passed: fixed 1 CVE(s), 0 regressions.",
        availability_check_passed=True,
        availability_check_detail="status=running, healthcheck=ok, ports=[8080]",
        sandbox_cleaned=True,
        before_cve_ids=["CVE-2024-0727"],
        after_cve_ids=[],
        fixed_cve_ids=["CVE-2024-0727"],
        introduced_cve_ids=[],
    )
    return SocAlertCard(
        alert_id="alert-verified-1",
        finding=finding,
        recommended_tier=ActionTier.TIER1_SANDBOX,
        summary="Verified fix for CVE-2024-0727 on hiveward-target-cve.",
        mitre_attack_ids=["T1190"],
        cve_ids=["CVE-2024-0727"],
        evidence_excerpts=["libcrypto3 vulnerable version detected"],
        patch_proposal=proposal,
        sandbox_proof=proof,
        remediation_status="sandbox_verified",
        verification_status="sandbox_verified",
    )


def _make_quarantined_card() -> SocAlertCard:
    finding = Finding(
        finding_id="find-pi-1",
        title="Indirect Prompt-Injection Attempt",
        summary="Prompt-injection markers detected in telemetry.",
        severity=Severity.HIGH,
        target_id="hiveward-target-web",
        mitre_attack_ids=["AML.T0051"],
        recommended_action_tier=ActionTier.TIER2_HUMAN_APPROVAL,
        quarantine_enforced=True,
        confidence=0.94,
    )
    return SocAlertCard(
        alert_id="alert-pi-1",
        finding=finding,
        recommended_tier=ActionTier.TIER2_HUMAN_APPROVAL,
        summary="[QUARANTINED] Prompt-injection attempt on hiveward-target-web.",
        mitre_attack_ids=["AML.T0051"],
        quarantine_enforced=True,
        remediation_status="blocked_by_quarantine",
        verification_status="blocked_by_quarantine",
    )


def test_render_ocsf_findings_schema_and_mappings(tmp_path: Path) -> None:
    verified = _make_verified_card()
    quarantined = _make_quarantined_card()
    events = render_ocsf_findings([verified, quarantined])
    assert len(events) == 2

    ev_cve, ev_pi = events
    assert ev_cve["class_uid"] == 2004
    assert ev_cve["category_uid"] == 2
    assert ev_cve["type_uid"] == 200401
    assert ev_cve["activity_id"] == 1
    assert ev_cve["severity_id"] == 4
    assert ev_cve["metadata"]["version"] == "1.1.0"
    assert ev_cve["vulnerabilities"][0]["cve"]["uid"] == "CVE-2024-0727"
    assert verified.sandbox_proof is not None
    assert ev_cve["unmapped"]["sandbox_proof_sha256"] == compute_proof_sha256(
        verified.sandbox_proof
    )

    assert ev_pi["status"] == "Suppressed"
    assert ev_pi["unmapped"]["quarantine_enforced"] is True
    assert ev_pi["finding_info"]["attacks"][0]["technique"]["uid"] == "AML.T0051"

    alerts_file = tmp_path / "alerts.json"
    out_ocsf = tmp_path / "findings.ocsf.json"
    alerts_file.write_text(
        json.dumps([c.model_dump(mode="json") for c in [verified, quarantined]]),
        encoding="utf-8",
    )
    res = runner.invoke(
        app,
        ["report", "--input", str(alerts_file), "--output", str(out_ocsf), "--format", "ocsf"],
    )
    assert res.exit_code == 0, res.stdout
    loaded = json.loads(out_ocsf.read_text(encoding="utf-8"))
    assert len(loaded) == 2
    assert loaded[0]["class_uid"] == 2004


def test_build_gitops_bundle_refuses_quarantined_and_unverified() -> None:
    quarantined = _make_quarantined_card()
    with pytest.raises(GitOpsRefusedError, match="quarantined"):
        build_gitops_bundle(quarantined)

    unverified = _make_verified_card().model_copy(update={"remediation_status": "sandbox_failed"})
    with pytest.raises(GitOpsRefusedError, match="sandbox_verified"):
        build_gitops_bundle(unverified)


def test_gitops_bundle_dry_run_and_github_api_publish(tmp_path: Path) -> None:
    card = _make_verified_card()
    bundle = build_gitops_bundle(card)
    assert bundle.branch_name.startswith("hiveward/remediate-hiveward-target-cve-")
    assert "Zero-Privilege Notice" in bundle.pr_body_markdown
    assert bundle.proof_sha256 in bundle.pr_body_markdown
    parsed_yaml = yaml.safe_load(bundle.playbook_yaml)
    assert isinstance(parsed_yaml, list)

    # Dry-run writes files locally without network.
    publisher = GitHubPRPublisher()
    manifest_path = publisher.write_dry_run_bundle(bundle, tmp_path / "bundle")
    assert manifest_path.is_file()
    assert (tmp_path / "bundle" / bundle.playbook_path).is_file()
    assert (tmp_path / "bundle" / bundle.proof_path).is_file()
    assert (tmp_path / "bundle" / "pr_body.md").is_file()

    # CLI open-pr defaults to --dry-run.
    alerts_file = tmp_path / "alerts.json"
    alerts_file.write_text(json.dumps([card.model_dump(mode="json")]), encoding="utf-8")
    cli_res = runner.invoke(
        app,
        [
            "open-pr",
            "--alerts",
            str(alerts_file),
            "--alert-id",
            card.alert_id,
            "--bundle-out",
            str(tmp_path / "cli-bundle"),
        ],
    )
    assert cli_res.exit_code == 0, cli_res.stdout
    assert "dry-run bundle written" in cli_res.stdout

    # Mocked GitHub API publish verifies all 4 calls.
    calls: list[tuple[str, str]] = []

    def gh_handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.url.path))
        if request.method == "GET" and request.url.path.endswith("/git/ref/heads/main"):
            return httpx.Response(200, json={"object": {"sha": "deadbeef" * 5}})
        if request.method == "POST" and request.url.path.endswith("/git/refs"):
            return httpx.Response(201, json={"ref": f"refs/heads/{bundle.branch_name}"})
        if request.method == "PUT" and "/contents/" in request.url.path:
            return httpx.Response(201, json={"content": {"path": request.url.path}})
        if request.method == "POST" and request.url.path.endswith("/pulls"):
            return httpx.Response(
                201,
                json={"html_url": "https://github.com/HarshilBhuva/HiveWard/pull/42"},
            )
        return httpx.Response(404)

    api_publisher = GitHubPRPublisher(transport=httpx.MockTransport(gh_handler))
    pr_url = api_publisher.publish_github_pr(
        bundle,
        repo="HarshilBhuva/HiveWard",
        token="ghp_test",  # noqa: S106
    )
    assert pr_url == "https://github.com/HarshilBhuva/HiveWard/pull/42"
    assert len(calls) == 5
    assert calls[0][0] == "GET"
    assert calls[1][0] == "POST"
    assert calls[2][0] == "PUT"
    assert calls[3][0] == "PUT"
    assert calls[4][0] == "POST"
