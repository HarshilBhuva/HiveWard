"""Zero-dependency, offline, XSS-proof HTML SOC Case Dashboard renderer."""

from __future__ import annotations

import html
import json
import re
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from hiveward.contracts.remediation import compute_proof_sha256
from hiveward.soc.runbooks import build_operator_runbook

if TYPE_CHECKING:
    from hiveward.contracts.alerts import SocAlertCard

CSP_POLICY = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; script-src 'none';"

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

_TIER_LABELS: dict[str, str] = {
    "TIER0_READ": "Tier 0 · Read-Only",
    "TIER1_SANDBOX": "Tier 1 · Sandbox Verified",
    "TIER2_HUMAN_APPROVAL": "Tier 2 · Manual Review",
}

_STATUS_LABELS: dict[str, str] = {
    "sandbox_verified": "Sandbox Verified",
    "sandbox_failed": "Verification Failed",
    "blocked_by_quarantine": "Quarantined",
    "blocked_by_policy": "Policy Blocked",
    "not_applicable": "Review Pending",
}

_ACTION_LABELS: dict[str, str] = {
    "config_replace": "Configuration Patch",
    "package_upgrade": "Package Upgrade",
    "file_permissions": "File Permissions Hardening",
    "sysctl_set": "Kernel Parameter Hardening",
    "service_reload": "Service Reload",
}

_EVENT_LABELS: dict[str, str] = {
    "triage_started": "Triage Started",
    "monitor_clustered": "Events Clustered",
    "analyst_verdict": "Analyst Verdict Recorded",
    "quarantine_enforced": "Quarantine Enforced",
    "target_inspected": "Target Profile Inspected",
    "remediation_blocked": "Automated Remediation Blocked",
    "patch_proposed": "Remediation Proposed",
    "sandbox_verified": "Sandbox Verification Passed",
    "sandbox_failed": "Sandbox Verification Failed",
    "soc_alert_dispatched": "SOC Alert Dispatched",
    "artifact_manifest": "Artifact Manifest Recorded",
    "triage_finished": "Triage Completed",
    "telemetry_event": "Telemetry Event Ingested",
}

_CSS = """
:root {
  --bg: #0a0f14;
  --surface: #111821;
  --surface-alt: #161f2b;
  --surface-deep: #0d131b;
  --border: #233040;
  --border-strong: #314357;
  --text: #e6edf3;
  --text-soft: #c9d4e0;
  --muted: #93a4b8;
  --emerald: #10b981;
  --emerald-bg: rgba(16, 185, 129, 0.14);
  --blue: #3b82f6;
  --blue-bg: rgba(59, 130, 246, 0.14);
  --amber: #f59e0b;
  --amber-bg: rgba(245, 158, 11, 0.12);
  --crimson: #ef4444;
  --crimson-bg: rgba(239, 68, 68, 0.14);
  --font-sans: ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  --font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
}
* { box-sizing: border-box; }
::selection { background: rgba(59, 130, 246, 0.35); color: #fff; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--text);
  font-family: var(--font-sans);
  line-height: 1.55;
  padding: 28px 24px 40px;
}
.container { max-width: 1180px; margin: 0 auto; }
header.top {
  text-align: center;
  padding: 28px 24px 26px;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 12px;
  margin-bottom: 22px;
}
.eyebrow {
  font-size: 0.72rem;
  font-weight: 700;
  letter-spacing: 0.14em;
  text-transform: uppercase;
  color: #60a5fa;
  margin-bottom: 8px;
}
h1 { margin: 0; font-size: 1.75rem; font-weight: 700; letter-spacing: -0.025em; }
h2 { margin: 32px 0 12px; font-size: 1.08rem; font-weight: 650; }
.meta {
  color: var(--muted);
  font-size: 0.88rem;
  margin-top: 8px;
  font-variant-numeric: tabular-nums;
}
.kpi-strip {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
  gap: 12px;
  margin-bottom: 14px;
}
.kpi {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 16px 18px;
}
.kpi-label {
  color: var(--muted);
  font-size: 0.74rem;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.05em;
}
.kpi-value {
  font-size: 1.75rem;
  font-weight: 700;
  font-variant-numeric: tabular-nums;
  margin-top: 6px;
  line-height: 1.15;
}
.kpi-emerald .kpi-value { color: #34d399; }
.kpi-blue .kpi-value { color: #60a5fa; }
.kpi-amber .kpi-value { color: #fbbf24; }
.kpi-crimson .kpi-value { color: #f87171; }
.chart-box {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 14px 18px;
  margin-bottom: 22px;
}
.severity-bar {
  display: flex;
  width: 100%;
  height: 12px;
  border-radius: 999px;
  overflow: hidden;
  background: #1a2430;
}
.sev-seg { height: 100%; display: block; }
.seg-critical { background: var(--crimson); }
.seg-high { background: var(--amber); }
.seg-medium { background: var(--blue); }
.seg-low { background: var(--emerald); }
.chart-legend {
  display: flex;
  flex-wrap: wrap;
  gap: 18px;
  font-size: 0.8rem;
  color: var(--muted);
  margin-top: 10px;
  font-variant-numeric: tabular-nums;
}
.dot { display: inline-block; width: 9px; height: 9px; border-radius: 2px; margin-right: 6px; }
.filter-radio { position: absolute; opacity: 0; pointer-events: none; }
.filter-bar { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 16px; }
.filter-bar label {
  cursor: pointer;
  padding: 7px 14px;
  border-radius: 8px;
  border: 1px solid var(--border);
  background: var(--surface);
  color: var(--muted);
  font-size: 0.84rem;
  font-weight: 500;
  user-select: none;
}
.filter-bar label:hover { border-color: var(--border-strong); color: var(--text); }
#filter-all:checked ~ .filter-bar label[for="filter-all"],
#filter-verified:checked ~ .filter-bar label[for="filter-verified"],
#filter-quarantined:checked ~ .filter-bar label[for="filter-quarantined"],
#filter-high:checked ~ .filter-bar label[for="filter-high"] {
  background: var(--blue-bg);
  border-color: var(--blue);
  color: #bfdbfe;
}
#filter-verified:checked ~ .cards-list .card:not([data-verified="true"]) { display: none; }
#filter-quarantined:checked ~ .cards-list .card:not([data-quarantined="true"]) { display: none; }
#filter-high:checked ~ .cards-list .card:not([data-high="true"]) { display: none; }
.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 20px 22px;
  margin-bottom: 16px;
}
.card-top {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: baseline;
  gap: 12px;
  margin-bottom: 10px;
}
.card-title { margin: 0; font-size: 1.1rem; font-weight: 650; }
.case-id { font-size: 0.78rem; color: var(--muted); white-space: nowrap; }
.case-id code { font-family: var(--font-mono); color: var(--text-soft); }
.chips { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; margin-bottom: 12px; }
.pill {
  display: inline-block;
  padding: 3px 10px;
  border-radius: 999px;
  font-size: 0.74rem;
  font-weight: 600;
  border: 1px solid var(--border-strong);
  background: var(--surface-alt);
  color: var(--text-soft);
}
.pill-mono { font-family: var(--font-mono); }
.sev-critical {
  background: var(--crimson-bg);
  border-color: rgba(239, 68, 68, 0.5);
  color: #fca5a5;
}
.sev-high { background: var(--amber-bg); border-color: rgba(245, 158, 11, 0.5); color: #fde68a; }
.sev-medium { background: var(--blue-bg); border-color: rgba(59, 130, 246, 0.5); color: #bfdbfe; }
.sev-low, .sev-info { background: var(--surface-alt); color: var(--muted); }
.tier-pill { background: var(--blue-bg); border-color: rgba(59, 130, 246, 0.4); color: #93c5fd; }
.status-verified {
  background: var(--emerald-bg);
  border-color: rgba(16, 185, 129, 0.48);
  color: #6ee7b7;
}
.status-blocked {
  background: var(--amber-bg);
  border-color: rgba(245, 158, 11, 0.48);
  color: #fcd34d;
}
.card-summary { color: var(--text-soft); font-size: 0.93rem; margin: 6px 0 10px; max-width: 82ch; }
.evidence-note { color: var(--muted); font-size: 0.86rem; margin: 0 0 12px; max-width: 82ch; }
.quarantine-banner {
  border: 1px solid rgba(245, 158, 11, 0.5);
  background: var(--amber-bg);
  color: #fde68a;
  border-radius: 8px;
  padding: 12px 15px;
  margin: 12px 0 10px;
  font-size: 0.88rem;
}
.quarantine-banner strong { display: block; margin-bottom: 3px; }
.investigation-guidance {
  margin-top: 8px;
  padding: 10px 14px;
  border: 1px solid var(--border);
  border-radius: 8px;
  background: var(--surface-alt);
  color: var(--text-soft);
  font-size: 0.84rem;
}
.gate-strip {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(215px, 1fr));
  gap: 10px;
  margin: 12px 0;
  padding: 13px 14px;
  background: var(--surface-alt);
  border: 1px solid var(--border);
  border-radius: 8px;
  font-size: 0.82rem;
}
.gate-item strong {
  display: block;
  color: var(--muted);
  font-size: 0.71rem;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  margin-bottom: 2px;
}
.pass-text { color: #34d399; font-weight: 700; }
.fail-text { color: #f87171; font-weight: 700; }
.mono { font-family: var(--font-mono); font-size: 0.8rem; word-break: break-all; }
.hash-full { color: var(--muted); font-size: 0.7rem; margin-top: 2px; }
details {
  margin-top: 10px;
  border: 1px solid var(--border);
  border-radius: 8px;
  background: var(--surface-deep);
}
summary {
  cursor: pointer;
  padding: 9px 13px;
  font-size: 0.84rem;
  font-weight: 600;
  color: var(--text-soft);
  user-select: none;
}
summary:hover { color: #fff; }
pre {
  margin: 0;
  padding: 12px 14px;
  border-top: 1px solid var(--border);
  overflow-x: auto;
  font-family: var(--font-mono);
  font-size: 0.79rem;
  line-height: 1.5;
}
.diff-line { display: block; padding: 0 6px; }
.diff-add { background: rgba(16, 185, 129, 0.16); color: #6ee7b7; }
.diff-del { background: rgba(239, 68, 68, 0.16); color: #fca5a5; }
.diff-hunk { background: rgba(59, 130, 246, 0.14); color: #93c5fd; }
.diff-meta { color: var(--muted); }
.evidence-list {
  margin: 0;
  padding: 10px 14px 12px 30px;
  border-top: 1px solid var(--border);
  font-family: var(--font-mono);
  font-size: 0.79rem;
  color: var(--text-soft);
}
.evidence-list li { margin-bottom: 4px; }
.runbook-note { color: var(--muted); font-size: 0.82rem; margin: 0; padding: 10px 13px 0; }
.runbook-steps { padding: 10px 13px 13px; display: grid; gap: 10px; }
.runbook-step {
  border: 1px solid var(--border);
  border-radius: 6px;
  background: var(--surface);
  overflow: hidden;
}
.runbook-step-label {
  padding: 6px 11px;
  font-size: 0.74rem;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: #93c5fd;
  background: rgba(59, 130, 246, 0.08);
  border-bottom: 1px solid var(--border);
}
.runbook-step pre { border-top: none; padding: 9px 11px; font-size: 0.77rem; }
.table-wrap {
  overflow-x: auto;
  border: 1px solid var(--border);
  border-radius: 10px;
  background: var(--surface);
}
table { width: 100%; border-collapse: collapse; font-size: 0.83rem; }
th, td {
  text-align: left;
  padding: 12px 14px;
  border-bottom: 1px solid var(--border);
  vertical-align: top;
}
th {
  background: var(--surface-alt);
  color: var(--muted);
  font-size: 0.72rem;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  white-space: nowrap;
}
tr:last-child td { border-bottom: none; }
td details { margin-top: 0; background: var(--surface-deep); }
td details summary { padding: 5px 10px; font-size: 0.76rem; }
td details pre { font-size: 0.73rem; max-width: 460px; white-space: pre-wrap; }
footer { margin-top: 32px; color: var(--muted); font-size: 0.78rem; text-align: center; }
@media print {
  :root {
    --bg: #ffffff;
    --surface: #ffffff;
    --surface-alt: #f4f6f9;
    --surface-deep: #f8fafc;
    --border: #d0d7de;
    --border-strong: #b6c0cc;
    --text: #0f172a;
    --text-soft: #1e293b;
    --muted: #475569;
  }
  body { background: #fff; color: #0f172a; padding: 0; font-size: 11pt; }
  .filter-bar, .filter-radio { display: none !important; }
  .card { break-inside: avoid; page-break-inside: avoid; border: 1px solid #cbd5e1; }
  .kpi, .chart-box, header.top, .table-wrap { break-inside: avoid; }
  .sev-critical { background: #fee2e2; color: #991b1b; }
  .sev-high { background: #fef3c7; color: #92400e; }
  .sev-medium { background: #dbeafe; color: #1e40af; }
  .status-verified { background: #d1fae5; color: #065f46; }
  .status-blocked, .quarantine-banner { background: #fef3c7; color: #92400e; }
  .tier-pill { background: #dbeafe; color: #1e40af; }
  .diff-add { background: #d1fae5; color: #065f46; }
  .diff-del { background: #fee2e2; color: #991b1b; }
  .diff-hunk { background: #dbeafe; color: #1e40af; }
  .pass-text { color: #047857; }
  .fail-text { color: #b91c1c; }
  .eyebrow { color: #1d4ed8; }
}
"""


def _safe_text(value: object) -> str:
    """Strip control characters and strictly HTML-escape any dynamic value."""
    cleaned = _CONTROL_CHARS_RE.sub("", str(value))
    return html.escape(cleaned, quote=True)


def _humanize_tier(value: str) -> str:
    return _TIER_LABELS.get(value, value.replace("_", " ").title())


def _humanize_status(value: str) -> str:
    return _STATUS_LABELS.get(value, value.replace("_", " ").title())


def _humanize_action(value: str) -> str:
    return _ACTION_LABELS.get(value, value.replace("_", " ").title())


def _humanize_event(value: str) -> str:
    return _EVENT_LABELS.get(value, value.replace("_", " ").title())


def _clean_summary(summary: str, *, quarantined: bool) -> str:
    cleaned = summary.strip()
    if quarantined:
        cleaned = re.sub(r"^\[QUARANTINED\]\s*", "", cleaned, flags=re.IGNORECASE)
    return cleaned


def _render_diff_html(diff_text: str) -> str:
    rendered_lines: list[str] = []
    for raw_line in diff_text.splitlines():
        escaped = _safe_text(raw_line)
        if raw_line.startswith("+++") or raw_line.startswith("---"):
            css_class = "diff-meta"
        elif raw_line.startswith("@@"):
            css_class = "diff-hunk"
        elif raw_line.startswith("+"):
            css_class = "diff-add"
        elif raw_line.startswith("-"):
            css_class = "diff-del"
        else:
            css_class = "diff-meta"
        rendered_lines.append(f'<span class="diff-line {css_class}">{escaped}</span>')
    return "\n".join(rendered_lines)


def _render_severity_bar(cards: list[SocAlertCard]) -> str:
    total = len(cards)
    if total == 0:
        return ""
    counts = {
        "critical": sum(1 for c in cards if c.finding.severity.value == "critical"),
        "high": sum(1 for c in cards if c.finding.severity.value == "high"),
        "medium": sum(1 for c in cards if c.finding.severity.value == "medium"),
        "low": sum(1 for c in cards if c.finding.severity.value in {"low", "info"}),
    }
    segments: list[str] = []
    for key in ("critical", "high", "medium", "low"):
        count = counts[key]
        if count <= 0:
            continue
        pct = (count / total) * 100.0
        segments.append(f'<span class="sev-seg seg-{key}" style="width:{pct:.2f}%;"></span>')

    legend = (
        '<div class="chart-legend">'
        '<span><i class="dot" style="background:#ef4444;"></i>'
        f"Critical: {counts['critical']}</span>"
        f'<span><i class="dot" style="background:#f59e0b;"></i>High: {counts["high"]}</span>'
        f'<span><i class="dot" style="background:#3b82f6;"></i>Medium: {counts["medium"]}</span>'
        f'<span><i class="dot" style="background:#10b981;"></i>Low / Info: {counts["low"]}</span>'
        "</div>"
    )
    return (
        '<div class="chart-box">'
        '<div class="severity-bar" role="img" aria-label="Alert severity breakdown">'
        f"{''.join(segments)}</div>"
        f"{legend}</div>"
    )


def _render_card(card: SocAlertCard) -> str:
    sev = card.finding.severity.value.lower()
    is_verified = card.remediation_status == "sandbox_verified"
    is_high = sev in {"critical", "high"}
    chips = [
        f'<span class="pill sev-{_safe_text(sev)}">{_safe_text(sev.upper())}</span>',
        f'<span class="pill tier-pill">{_safe_text(_humanize_tier(card.recommended_tier.value))}'
        "</span>",
        f'<span class="pill pill-mono">{_safe_text(card.finding.target_id)}</span>',
    ]
    if is_verified:
        chips.append('<span class="pill status-verified">Sandbox Verified</span>')
    elif card.quarantine_enforced:
        chips.append('<span class="pill status-blocked">Quarantined</span>')
    else:
        chips.append(
            f'<span class="pill">{_safe_text(_humanize_status(card.remediation_status))}</span>'
        )
    for mid in card.mitre_attack_ids:
        chips.append(f'<span class="pill pill-mono">{_safe_text(mid)}</span>')
    for cve in card.cve_ids:
        chips.append(f'<span class="pill pill-mono">{_safe_text(cve)}</span>')

    display_summary = _clean_summary(card.summary, quarantined=card.quarantine_enforced)

    parts: list[str] = [
        f'<article class="card" data-verified="{str(is_verified).lower()}" '
        f'data-quarantined="{str(card.quarantine_enforced).lower()}" '
        f'data-high="{str(is_high).lower()}">',
        '<div class="card-top">',
        f'<h3 class="card-title">{_safe_text(card.finding.title)}</h3>',
        f'<span class="case-id">Case ID: <code>{_safe_text(card.alert_id)}</code></span>',
        "</div>",
        f'<div class="chips">{"".join(chips)}</div>',
        f'<p class="card-summary">{_safe_text(display_summary)}</p>',
    ]

    if card.finding.evidence_summary:
        parts.append(
            '<p class="evidence-note">'
            f"<strong>Evidence Summary:</strong> {_safe_text(card.finding.evidence_summary)}</p>"
        )

    if card.quarantine_enforced:
        parts.append(
            '<div class="quarantine-banner">'
            "<strong>Quarantine Enforced · Automated Remediation Suspended</strong>"
            "Prompt-injection indicators were detected in untrusted telemetry; manual analyst "
            "review is required before taking action.</div>"
            '<div class="investigation-guidance">'
            "<strong>Read-Only Investigation Guidance:</strong> Inspect the source IP address, "
            "raw HTTP request headers, and correlated SIEM events before deciding whether to "
            "escalate or block traffic.</div>"
        )

    if card.sandbox_proof is not None:
        proof = card.sandbox_proof
        proof_sha = compute_proof_sha256(proof)
        sec_cls = "pass-text" if proof.security_check_passed else "fail-text"
        sec_lbl = "Pass" if proof.security_check_passed else "Fail"
        avail_cls = "pass-text" if proof.availability_check_passed else "fail-text"
        avail_lbl = "Pass" if proof.availability_check_passed else "Fail"
        parts.append(
            '<div class="gate-strip">'
            '<div class="gate-item"><strong>Security Check</strong>'
            f'<span class="{sec_cls}">{sec_lbl}</span> — '
            f"{_safe_text(proof.security_check_detail)}</div>"
            '<div class="gate-item"><strong>Availability Check</strong>'
            f'<span class="{avail_cls}">{avail_lbl}</span> — '
            f"{_safe_text(proof.availability_check_detail)}</div>"
            '<div class="gate-item"><strong>Verification Proof SHA-256</strong>'
            f'<span class="mono" title="{_safe_text(proof_sha)}">'
            f"{_safe_text(proof_sha[:16])}…</span>"
            f'<div class="mono hash-full">{_safe_text(proof_sha)}</div></div>'
            "</div>"
        )

    if card.patch_proposal is not None:
        prop = card.patch_proposal
        action_labels = ", ".join(_humanize_action(a.kind) for a in prop.actions)
        parts.append(
            f'<p class="evidence-note"><strong>Primitives:</strong> {_safe_text(action_labels)}</p>'
        )
        if prop.config_diff:
            open_attr = " open" if is_verified else ""
            parts.append(
                f"<details{open_attr}><summary>Unified Configuration Diff "
                f"({_safe_text(prop.proposal_id)})</summary>"
                f"<pre>{_render_diff_html(prop.config_diff)}</pre></details>"
            )
        if prop.ansible_playbook_yaml:
            parts.append(
                "<details><summary>Rendered Ansible Playbook (YAML)</summary>"
                f"<pre>{_safe_text(prop.ansible_playbook_yaml)}</pre></details>"
            )

    if card.evidence_excerpts or card.timeline:
        ev_items = "".join(f"<li>{_safe_text(item)}</li>" for item in card.evidence_excerpts)
        tl_items = "".join(f"<li>{_safe_text(item)}</li>" for item in card.timeline)
        ev_html = f'<ul class="evidence-list">{ev_items}</ul>' if ev_items else ""
        tl_html = f'<ul class="evidence-list">{tl_items}</ul>' if tl_items else ""
        parts.append(
            f"<details><summary>Evidence &amp; Timeline</summary>{ev_html}{tl_html}</details>"
        )

    runbook = build_operator_runbook(card)
    if runbook is not None:
        steps = [
            ("1. Backup", runbook.backup_cmd),
            ("2. Apply Verified Fix", runbook.apply_cmd),
            ("3. Validate & Reload", runbook.validate_and_reload_cmd),
            ("4. Live Verification", runbook.verify_cmd),
            ("5. Rollback", runbook.rollback_cmd),
            (
                "Ansible Alternative (Dry-Run & Apply)",
                f"{runbook.ansible_check_cmd}\n{runbook.ansible_apply_cmd}",
            ),
        ]
        step_html = "".join(
            '<div class="runbook-step">'
            f'<div class="runbook-step-label">{_safe_text(label)}</div>'
            f"<pre><code>{_safe_text(cmd)}</code></pre></div>"
            for label, cmd in steps
        )
        parts.append(
            "<details><summary>Human Remediation Runbook (Apply with sudo)</summary>"
            '<p class="runbook-note">HiveWard operates with zero host privileges. Review the '
            "sandbox proof and diff above, then execute these verified steps on the target host "
            "under your operator credentials.</p>"
            f'<div class="runbook-steps">{step_html}</div></details>'
        )

    parts.append("</article>")
    return "\n".join(parts)


def _render_audit_trail(audit_entries: list[dict[str, Any]]) -> str:
    if not audit_entries:
        return ""
    rows: list[str] = []
    for entry in audit_entries:
        ts = _safe_text(entry.get("timestamp", ""))
        raw_ev = str(entry.get("event_type", ""))
        ev_label = _safe_text(_humanize_event(raw_ev))
        payload = entry.get("payload", {})
        if isinstance(payload, dict):
            summary_raw = (
                payload.get("target_id")
                or payload.get("target_name")
                or payload.get("category")
                or "—"
            )
            detail_pretty = json.dumps(payload, indent=2, sort_keys=True)
        else:
            summary_raw = "—"
            detail_pretty = str(payload)
        rows.append(
            "<tr>"
            f'<td class="mono">{ts}</td>'
            f"<td>{ev_label}</td>"
            f'<td class="mono">{_safe_text(summary_raw)}</td>'
            f"<td><details><summary>View Payload</summary>"
            f"<pre>{_safe_text(detail_pretty)}</pre></details></td>"
            "</tr>"
        )
    count = len(audit_entries)
    noun = "Event" if count == 1 else "Events"
    return (
        "<h2>Audit Trail</h2>"
        f"<details><summary>Show {count} Recorded Audit {noun}</summary>"
        '<div class="table-wrap" style="border:none;border-top:1px solid var(--border);'
        'border-radius:0 0 8px 8px;">'
        "<table><thead><tr>"
        "<th>Timestamp</th><th>Event</th><th>Target / Category</th><th>Payload</th>"
        f"</tr></thead><tbody>{''.join(rows)}</tbody></table></div></details>"
    )


def render_html_report(
    cards: list[SocAlertCard],
    *,
    audit_entries: list[dict[str, Any]] | None = None,
    title: str = "HiveWard SOC Case Dashboard",
) -> str:
    """Render a self-contained, offline, zero-JS, XSS-proof HTML SOC dashboard."""
    generated_at = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    total_alerts = len(cards)
    alert_noun = "Security Alert" if total_alerts == 1 else "Security Alerts"
    crit_high = sum(1 for c in cards if c.finding.severity.value in {"critical", "high"})
    verified_count = sum(1 for c in cards if c.remediation_status == "sandbox_verified")
    quarantined_count = sum(1 for c in cards if c.quarantine_enforced)
    profiles_inspected = sum(
        1 for e in (audit_entries or []) if e.get("event_type") == "target_inspected"
    )

    kpi_html = [
        '<div class="kpi"><div class="kpi-label">Total Alerts</div>'
        f'<div class="kpi-value">{total_alerts}</div></div>',
        '<div class="kpi kpi-crimson"><div class="kpi-label">Critical &amp; High</div>'
        f'<div class="kpi-value">{crit_high}</div></div>',
        '<div class="kpi kpi-emerald"><div class="kpi-label">Sandbox Verified</div>'
        f'<div class="kpi-value">{verified_count}</div></div>',
        '<div class="kpi kpi-amber"><div class="kpi-label">Quarantined</div>'
        f'<div class="kpi-value">{quarantined_count}</div></div>',
        '<div class="kpi kpi-blue"><div class="kpi-label">Profiles Inspected</div>'
        f'<div class="kpi-value">{profiles_inspected}</div></div>',
    ]

    cards_html = "\n".join(_render_card(c) for c in cards)
    audit_html = _render_audit_trail(audit_entries or [])

    return "\n".join(
        [
            "<!DOCTYPE html>",
            '<html lang="en">',
            "<head>",
            '<meta charset="utf-8">',
            '<meta name="viewport" content="width=device-width, initial-scale=1">',
            f'<meta http-equiv="Content-Security-Policy" content="{CSP_POLICY}">',
            f"<title>{_safe_text(title)}</title>",
            f"<style>{_CSS}</style>",
            "</head>",
            "<body>",
            '<div class="container">',
            '<header class="top">',
            '<div class="eyebrow">HIVEWARD SECURITY OPERATIONS</div>',
            f"<h1>{_safe_text(title)}</h1>",
            f'<div class="meta">Generated {_safe_text(generated_at)} · '
            f"{total_alerts} {alert_noun}</div>",
            "</header>",
            f'<section class="kpi-strip">{"".join(kpi_html)}</section>',
            _render_severity_bar(cards),
            '<input class="filter-radio" type="radio" name="f" id="filter-all" checked>',
            '<input class="filter-radio" type="radio" name="f" id="filter-verified">',
            '<input class="filter-radio" type="radio" name="f" id="filter-quarantined">',
            '<input class="filter-radio" type="radio" name="f" id="filter-high">',
            '<nav class="filter-bar" aria-label="Filter alert cards">',
            f'<label for="filter-all">All ({total_alerts})</label>',
            f'<label for="filter-verified">Sandbox Verified ({verified_count})</label>',
            f'<label for="filter-quarantined">Quarantined ({quarantined_count})</label>',
            f'<label for="filter-high">Critical &amp; High ({crit_high})</label>',
            "</nav>",
            f'<section class="cards-list">{cards_html}</section>',
            audit_html,
            "<footer>HiveWard Security Operations · Incident &amp; Remediation Report</footer>",
            "</div>",
            "</body>",
            "</html>",
            "",
        ]
    )
