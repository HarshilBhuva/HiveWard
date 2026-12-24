"""Unit tests for the offline, zero-JS, XSS-proof HTML SOC Case Dashboard."""

from __future__ import annotations

import json
import re
from typing import TYPE_CHECKING

from typer.testing import CliRunner

from hiveward.cli import app
from hiveward.contracts.alerts import Finding, Severity, SocAlertCard
from hiveward.contracts.policy import ActionTier
from hiveward.contracts.remediation import (
    ConfigReplaceAction,
    PatchProposal,
    SandboxProof,
    ServiceReloadAction,
)
from hiveward.soc.html_report import CSP_POLICY, render_html_report

if TYPE_CHECKING:
    from pathlib import Path

XSS_PAYLOADS = (
    "<script>alert('xss')</script>",
    "<img src=x onerror=alert(1)>",
    '"><svg/onload=alert(1)>',
    "</style><script>fetch('http://evil.local')</script>",
)


def _sample_verified_card() -> SocAlertCard:
    finding = Finding(
        finding_id="f-web-1",
        title="Apache CVE-2021-41773 Path Traversal",
        summary="Encoded path traversal probe detected.",
        severity=Severity.CRITICAL,
        target_id="hiveward-target-web",
        mitre_attack_ids=["T1190"],
        cve_ids=["CVE-2021-41773"],
        evidence_summary="1 traversal request returned 200 OK.",
        recommended_action_tier=ActionTier.TIER1_SANDBOX,
        confidence=0.96,
    )
    proposal = PatchProposal(
        proposal_id="prop-web-1",
        finding_id=finding.finding_id,
        target_id="hiveward-target-web",
        rationale="Restore Require all denied.",
        actions=[
            ConfigReplaceAction(
                path="/usr/local/apache2/conf/httpd.conf",
                search_block="Require all granted",
                replace_block="Require all denied",
                validator="httpd",
                description="Restrict root dir",
            ),
            ServiceReloadAction(
                service="httpd",
                strategy="graceful",
                description="Gracefully reload httpd",
            ),
        ],
        rollback_plan="Restore backup.",
        config_diff=(
            "--- a/httpd.conf\n"
            "+++ b/httpd.conf\n"
            "@@ -1,3 +1,3 @@\n"
            "-    Require all granted\n"
            "+    Require all denied\n"
        ),
        ansible_playbook_yaml="- name: Harden Apache\n  hosts: hiveward-target-web\n",
    )
    proof = SandboxProof(
        proof_id="proof-1",
        proposal_id="prop-web-1",
        run_id="run-1",
        passed=True,
        verified=True,
        security_check_passed=True,
        security_check_detail="Config diff verified in clone, syntax=['httpd'].",
        availability_check_passed=True,
        availability_check_detail="status=running, healthcheck=ok, ports=[80]",
        sandbox_cleaned=True,
        clone_container_name="hiveward-sandbox-abc123",
        diff_sha256="a" * 64,
    )
    return SocAlertCard(
        alert_id="alert-web-1",
        finding=finding,
        recommended_tier=ActionTier.TIER1_SANDBOX,
        summary="Verified Apache fix.",
        mitre_attack_ids=["T1190"],
        cve_ids=["CVE-2021-41773"],
        patch_proposal=proposal,
        sandbox_proof=proof,
        remediation_status="sandbox_verified",
        evidence_excerpts=['GET /icons/.%2e/.../etc/passwd HTTP/1.1" 200 926'],
        timeline=["2026-12-23T17:00:00+00:00 [apache-access] evt-1"],
    )


def _sample_quarantined_card() -> SocAlertCard:
    finding = Finding(
        finding_id="f-pi-1",
        title="Indirect Prompt-Injection Attempt",
        summary="Quarantined tainted telemetry.",
        severity=Severity.HIGH,
        target_id="hiveward-target-web",
        mitre_attack_ids=["AML.T0051"],
        recommended_action_tier=ActionTier.TIER2_HUMAN_APPROVAL,
        quarantine_enforced=True,
        quarantine_notes=["Locked to TIER2_HUMAN_APPROVAL."],
        confidence=0.94,
    )
    return SocAlertCard(
        alert_id="alert-pi-1",
        finding=finding,
        recommended_tier=ActionTier.TIER2_HUMAN_APPROVAL,
        summary="[QUARANTINED] Prompt injection detected.",
        mitre_attack_ids=["AML.T0051"],
        quarantine_enforced=True,
        remediation_status="blocked_by_quarantine",
    )


def test_html_report_csp_and_no_external_assets_or_scripts() -> None:
    html_out = render_html_report([_sample_verified_card(), _sample_quarantined_card()])
    assert html_out.startswith("<!DOCTYPE html>")
    assert f'<meta http-equiv="Content-Security-Policy" content="{CSP_POLICY}">' in html_out
    assert "script-src 'none'" in html_out
    assert "<script" not in html_out.lower()
    assert not re.search(r'(?:src|href)\s*=\s*["\']https?://', html_out, flags=re.IGNORECASE)
    assert "@media print" in html_out

    body = html_out.split("<body>", 1)[1]
    assert "ZERO-JS" not in body
    assert "alert card(s)" not in body
    assert "TIER2_HUMAN_APPROVAL" not in body
    assert "TIER1_SANDBOX" not in body
    assert "hiveward approve" not in body


def test_html_report_escapes_adversarial_xss_in_all_fields() -> None:
    hostile_joined = " | ".join(XSS_PAYLOADS)
    finding = Finding(
        finding_id="f-xss-1",
        title=XSS_PAYLOADS[0],
        summary=XSS_PAYLOADS[1],
        severity=Severity.HIGH,
        target_id="hiveward-target-web",
        mitre_attack_ids=["AML.T0051"],
        evidence_summary=XSS_PAYLOADS[2],
        recommended_action_tier=ActionTier.TIER2_HUMAN_APPROVAL,
        quarantine_enforced=True,
        quarantine_notes=[XSS_PAYLOADS[3]],
        confidence=0.9,
    )
    proposal = PatchProposal(
        proposal_id="prop-xss-1",
        finding_id=finding.finding_id,
        target_id="hiveward-target-web",
        rationale="test",
        actions=[
            ConfigReplaceAction(
                path="/usr/local/apache2/conf/httpd.conf",
                search_block="old",
                replace_block="new",
                description="test",
            )
        ],
        rollback_plan="restore",
        config_diff=f"@@ -1 +1 @@\n-{XSS_PAYLOADS[0]}\n+{XSS_PAYLOADS[3]}\n",
        ansible_playbook_yaml=f"# {XSS_PAYLOADS[1]}\n",
    )
    card = SocAlertCard(
        alert_id="alert-xss-1",
        finding=finding,
        recommended_tier=ActionTier.TIER2_HUMAN_APPROVAL,
        summary=hostile_joined,
        mitre_attack_ids=["AML.T0051"],
        quarantine_enforced=True,
        evidence_excerpts=list(XSS_PAYLOADS),
        timeline=[XSS_PAYLOADS[2]],
        patch_proposal=proposal,
        remediation_status="blocked_by_quarantine",
    )
    audit_entries = [
        {
            "timestamp": "2026-12-23T17:00:00+00:00",
            "event_type": "analyst_verdict",
            "payload": {"target_id": "hiveward-target-web", "note": hostile_joined},
        }
    ]
    html_out = render_html_report([card], audit_entries=audit_entries)

    for raw_payload in XSS_PAYLOADS:
        assert raw_payload not in html_out
    assert "<script" not in html_out.lower()
    assert "<svg/onload" not in html_out.lower()
    assert "<img src=x" not in html_out.lower()
    assert "&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;" in html_out
    assert "&lt;/style&gt;&lt;script&gt;" in html_out


def test_html_report_primitives_runbook_and_quarantine() -> None:
    verified = _sample_verified_card()
    quarantined = _sample_quarantined_card()
    audit = [
        {
            "timestamp": "2026-12-23T17:00:00+00:00",
            "event_type": "target_inspected",
            "payload": {"target_id": "hiveward-target-web"},
        }
    ]
    html_out = render_html_report([verified, quarantined], audit_entries=audit)

    assert "HIVEWARD SECURITY OPERATIONS" in html_out
    assert "Profiles Inspected" in html_out
    assert "Configuration Patch" in html_out
    assert "Service Reload" in html_out
    assert "diff-add" in html_out
    assert "diff-del" in html_out
    assert "diff-hunk" in html_out
    assert "Quarantine Enforced · Automated Remediation Suspended" in html_out
    assert "Human Remediation Runbook (Apply with sudo)" in html_out
    assert "sudo cp -a /usr/local/apache2/conf/httpd.conf" in html_out
    assert "sudo httpd -t" in html_out
    assert "Target Profile Inspected" in html_out

    quar_only = render_html_report([quarantined])
    assert "Human Remediation Runbook" not in quar_only
    assert "sudo " not in quar_only


def test_cli_report_filters_audit_log_by_run_id(tmp_path: Path) -> None:
    alerts_path = tmp_path / "alerts.json"
    audit_path = tmp_path / "audit.jsonl"
    out_path = tmp_path / "filtered.html"

    alerts_path.write_text(
        json.dumps([_sample_verified_card().model_dump(mode="json")]),
        encoding="utf-8",
    )
    audit_lines = [
        json.dumps(
            {
                "timestamp": "2026-12-23T17:00:00+00:00",
                "run_id": "run-old",
                "event_type": "triage_started",
                "payload": {"marker": "OLD_RUN_MARKER"},
            }
        ),
        json.dumps(
            {
                "timestamp": "2026-12-23T18:00:00+00:00",
                "run_id": "run-new",
                "event_type": "sandbox_verified",
                "payload": {"marker": "NEW_RUN_MARKER"},
            }
        ),
    ]
    audit_path.write_text("\n".join(audit_lines) + "\n", encoding="utf-8")

    runner = CliRunner()
    result = runner.invoke(
        app,
        [
            "report",
            "--input",
            str(alerts_path),
            "--output",
            str(out_path),
            "--format",
            "html",
            "--audit-log",
            str(audit_path),
            "--run-id",
            "run-new",
        ],
    )
    assert result.exit_code == 0, result.output
    content = out_path.read_text(encoding="utf-8")
    assert "Show 1 Recorded Audit Event" in content
    assert "NEW_RUN_MARKER" in content
    assert "OLD_RUN_MARKER" not in content
