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
    "TIER0_READ": "Tier 0 · Read-only",
    "TIER1_SANDBOX": "Tier 1 · Sandbox verified",
    "TIER2_HUMAN_APPROVAL": "Tier 2 · Manual review",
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
    "remediation_retry_scheduled": "Self-Correction Retry Scheduled",
    "sandbox_verified": "Sandbox Verification Passed",
    "sandbox_failed": "Sandbox Verification Failed",
    "soc_alert_dispatched": "SOC Alert Dispatched",
    "artifact_manifest": "Artifact Manifest Recorded",
    "triage_finished": "Triage Completed",
    "telemetry_event": "Telemetry Event Ingested",
}

_CSS = """
:root {
  --bg: #141415;
  --surface: #19191b;
  --surface-raised: #232325;
  --surface-inset: #0f0f10;
  --hairline: rgba(237, 237, 237, 0.08);
  --hairline-strong: rgba(237, 237, 237, 0.14);
  --text: #ededed;
  --text-secondary: #a1a1a6;
  --text-muted: #85858b;
  --accent: #5b8def;
  --accent-bg: rgba(91, 141, 239, 0.12);
  --positive: #4cc38a;
  --positive-bg: rgba(76, 195, 138, 0.10);
  --caution: #d99a3a;
  --caution-bg: rgba(217, 154, 58, 0.10);
  --negative: #e5484d;
  --negative-bg: rgba(229, 72, 77, 0.10);
  --font-sans: "Geist", "Inter", ui-sans-serif, -apple-system, BlinkMacSystemFont,
    "Segoe UI", Roboto, sans-serif;
  --font-mono: "Geist Mono", "JetBrains Mono", ui-monospace, SFMono-Regular,
    Menlo, Monaco, Consolas, monospace;
  --ease: cubic-bezier(0.22, 1, 0.36, 1);
}
* { box-sizing: border-box; }
::selection { background: rgba(91, 141, 239, 0.28); color: var(--text); }
body {
  margin: 0;
  background: var(--bg);
  color: var(--text);
  font-family: var(--font-sans);
  font-size: 14px;
  font-weight: 400;
  line-height: 1.5;
  padding: 32px 24px 48px;
  -webkit-font-smoothing: antialiased;
}
.container { max-width: 1200px; margin: 0 auto; }

/* Header */
header.top {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: flex-end;
  gap: 16px;
  padding-bottom: 24px;
  border-bottom: 1px solid var(--hairline);
  margin-bottom: 24px;
}
.brand-row {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-bottom: 8px;
}
.brand-mark {
  width: 8px;
  height: 8px;
  border-radius: 2px;
  background: var(--accent);
  flex-shrink: 0;
}
.eyebrow {
  font-size: 12px;
  font-weight: 500;
  letter-spacing: 0.01em;
  color: var(--text-muted);
}
h1 {
  margin: 0;
  font-size: 28px;
  font-weight: 500;
  line-height: 1.15;
  letter-spacing: -0.02em;
  color: var(--text);
}
h2 {
  margin: 32px 0 12px;
  font-size: 16px;
  font-weight: 500;
  line-height: 1.3;
  color: var(--text);
}
.meta {
  color: var(--text-muted);
  font-family: var(--font-mono);
  font-size: 12px;
  line-height: 1.4;
  font-variant-numeric: tabular-nums;
  text-align: right;
}

/* Summary overview panel */
.overview-panel {
  background: var(--surface);
  border: 1px solid var(--hairline);
  border-radius: 12px;
  overflow: hidden;
  margin-bottom: 24px;
}
.kpi-strip {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
}
.kpi {
  padding: 20px 24px;
  border-right: 1px solid var(--hairline);
}
.kpi:last-child { border-right: none; }
.kpi-label {
  color: var(--text-muted);
  font-size: 12px;
  font-weight: 400;
  line-height: 1.35;
}
.kpi-value {
  font-size: 32px;
  font-weight: 500;
  font-variant-numeric: tabular-nums;
  line-height: 1;
  margin-top: 8px;
  color: var(--text);
  letter-spacing: -0.02em;
}
.kpi-positive .kpi-value { color: var(--positive); }
.chart-band {
  padding: 16px 24px;
  border-top: 1px solid var(--hairline);
  background: var(--surface-inset);
}
.severity-bar {
  display: flex;
  width: 100%;
  height: 8px;
  border-radius: 4px;
  overflow: hidden;
  background: var(--surface-raised);
  gap: 2px;
}
.sev-seg { height: 100%; display: block; border-radius: 2px; }
.seg-critical { background: var(--negative); }
.seg-high { background: var(--caution); }
.seg-medium { background: var(--accent); }
.seg-low { background: var(--positive); }
.chart-legend {
  display: flex;
  flex-wrap: wrap;
  gap: 20px;
  font-size: 12px;
  color: var(--text-secondary);
  margin-top: 12px;
  font-variant-numeric: tabular-nums;
}
.legend-item { display: inline-flex; align-items: center; gap: 8px; }
.dot { display: inline-block; width: 8px; height: 8px; border-radius: 2px; flex-shrink: 0; }
.dot-critical { background: var(--negative); }
.dot-high { background: var(--caution); }
.dot-medium { background: var(--accent); }
.dot-low { background: var(--positive); }

/* Segmented filter bar */
.filter-radio { position: absolute; opacity: 0; pointer-events: none; }
.filter-bar {
  display: inline-flex;
  flex-wrap: wrap;
  gap: 4px;
  padding: 4px;
  background: var(--surface-inset);
  border: 1px solid var(--hairline);
  border-radius: 10px;
  margin-bottom: 20px;
}
.filter-bar label {
  cursor: pointer;
  height: 32px;
  padding: 0 12px;
  display: inline-flex;
  align-items: center;
  border-radius: 6px;
  border: 1px solid transparent;
  color: var(--text-muted);
  font-size: 13px;
  font-weight: 400;
  font-variant-numeric: tabular-nums;
  user-select: none;
  transition: color 140ms var(--ease), background-color 140ms var(--ease),
    border-color 140ms var(--ease);
}
.filter-bar label:hover { color: var(--text); }
.filter-radio:focus-visible ~ .filter-bar {
  outline: 2px solid var(--accent);
  outline-offset: 2px;
}
#filter-all:checked ~ .filter-bar label[for="filter-all"],
#filter-verified:checked ~ .filter-bar label[for="filter-verified"],
#filter-quarantined:checked ~ .filter-bar label[for="filter-quarantined"],
#filter-high:checked ~ .filter-bar label[for="filter-high"] {
  background: var(--surface-raised);
  border-color: var(--hairline-strong);
  color: var(--text);
  font-weight: 500;
  box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.08);
}
#filter-verified:checked ~ .cards-list .card:not([data-verified="true"]) { display: none; }
#filter-quarantined:checked ~ .cards-list .card:not([data-quarantined="true"]) { display: none; }
#filter-high:checked ~ .cards-list .card:not([data-high="true"]) { display: none; }

/* Alert cards */
.cards-list { display: grid; gap: 16px; }
.card {
  background: var(--surface);
  border: 1px solid var(--hairline);
  border-radius: 12px;
  padding: 24px;
}
.card-top {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: flex-start;
  gap: 12px;
  margin-bottom: 12px;
}
.card-title-group { display: grid; gap: 4px; }
.card-title {
  margin: 0;
  font-size: 18px;
  font-weight: 500;
  line-height: 1.3;
  letter-spacing: -0.01em;
  color: var(--text);
}
.case-id {
  font-family: var(--font-mono);
  font-size: 12px;
  color: var(--text-muted);
  white-space: nowrap;
  font-variant-numeric: tabular-nums;
}
.status-badge {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  height: 28px;
  padding: 0 12px;
  border-radius: 6px;
  font-size: 12px;
  font-weight: 500;
  border: 1px solid var(--hairline);
  background: var(--surface-raised);
  color: var(--text-secondary);
}
.status-verified {
  background: var(--positive-bg);
  border-color: rgba(76, 195, 138, 0.24);
  color: var(--positive);
}
.status-blocked {
  background: var(--caution-bg);
  border-color: rgba(217, 154, 58, 0.24);
  color: var(--caution);
}
.status-failed {
  background: var(--negative-bg);
  border-color: rgba(229, 72, 77, 0.24);
  color: var(--negative);
}

/* Quiet inline metadata row */
.meta-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px 16px;
  padding: 12px 0;
  border-top: 1px solid var(--hairline);
  border-bottom: 1px solid var(--hairline);
  margin-bottom: 16px;
  font-size: 12px;
  color: var(--text-secondary);
}
.meta-item {
  display: inline-flex;
  align-items: center;
  gap: 8px;
}
.meta-mono { font-family: var(--font-mono); color: var(--text-secondary); }
.sev-label { font-weight: 500; color: var(--text); }
.sev-critical-dot { background: var(--negative); }
.sev-high-dot { background: var(--caution); }
.sev-medium-dot { background: var(--accent); }
.sev-low-dot, .sev-info-dot { background: var(--text-muted); }

.card-summary {
  color: var(--text-secondary);
  font-size: 14px;
  line-height: 1.55;
  margin: 0 0 12px;
  max-width: 78ch;
}
.evidence-note {
  color: var(--text-muted);
  font-size: 13px;
  line-height: 1.5;
  margin: 0 0 16px;
  max-width: 78ch;
}
.evidence-note strong { color: var(--text-secondary); font-weight: 500; }

/* Quarantine banner */
.quarantine-banner {
  border: 1px solid rgba(217, 154, 58, 0.28);
  background: var(--caution-bg);
  color: var(--text);
  border-radius: 8px;
  padding: 12px 16px;
  margin: 16px 0 12px;
  font-size: 13px;
  line-height: 1.5;
}
.quarantine-banner strong {
  display: block;
  color: var(--caution);
  font-weight: 500;
  margin-bottom: 4px;
}
.investigation-guidance {
  padding: 12px 16px;
  border: 1px solid var(--hairline);
  border-radius: 8px;
  background: var(--surface-inset);
  color: var(--text-secondary);
  font-size: 13px;
  line-height: 1.5;
  margin-bottom: 16px;
}
.investigation-guidance strong { color: var(--text); font-weight: 500; }

/* Verification gate strip */
.gate-strip {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
  gap: 16px;
  margin: 16px 0;
  padding: 16px;
  background: var(--surface-inset);
  border: 1px solid var(--hairline);
  border-radius: 8px;
  font-size: 13px;
}
.gate-item strong {
  display: block;
  color: var(--text-muted);
  font-size: 12px;
  font-weight: 400;
  margin-bottom: 4px;
}
.gate-detail { color: var(--text-secondary); font-size: 12px; display: block; margin-top: 4px; }
.pass-text { color: var(--positive); font-weight: 500; }
.fail-text { color: var(--negative); font-weight: 500; }
.mono {
  font-family: var(--font-mono);
  font-size: 12px;
  word-break: break-all;
  font-variant-numeric: tabular-nums;
}
.hash-full { color: var(--text-muted); font-size: 11px; margin-top: 4px; }

/* Disclosures */
details {
  margin-top: 12px;
  border: 1px solid var(--hairline);
  border-radius: 8px;
  background: var(--surface-inset);
  overflow: hidden;
}
summary {
  cursor: pointer;
  padding: 12px 16px;
  font-size: 13px;
  font-weight: 500;
  color: var(--text-secondary);
  user-select: none;
  list-style: none;
  display: flex;
  justify-content: space-between;
  align-items: center;
  transition: color 140ms var(--ease), background-color 140ms var(--ease);
}
summary::-webkit-details-marker { display: none; }
summary::after {
  content: "+";
  font-family: var(--font-mono);
  font-size: 14px;
  color: var(--text-muted);
}
details[open] > summary::after { content: "-"; }
summary:hover { color: var(--text); background: rgba(255, 255, 255, 0.02); }
summary:focus-visible { outline: 2px solid var(--accent); outline-offset: -2px; }
pre {
  margin: 0;
  padding: 12px 16px;
  border-top: 1px solid var(--hairline);
  overflow-x: auto;
  font-family: var(--font-mono);
  font-size: 12px;
  line-height: 1.6;
  color: var(--text-secondary);
}
.diff-line { display: block; padding: 0 8px; margin: 0 -8px; border-radius: 2px; }
.diff-add { background: rgba(76, 195, 138, 0.14); color: #8fe0b8; }
.diff-del { background: rgba(229, 72, 77, 0.14); color: #f59a9d; }
.diff-hunk { background: rgba(91, 141, 239, 0.10); color: #9ab9f7; }
.diff-meta { color: var(--text-muted); }

.evidence-list {
  margin: 0;
  padding: 12px 16px 12px 32px;
  border-top: 1px solid var(--hairline);
  font-family: var(--font-mono);
  font-size: 12px;
  line-height: 1.6;
  color: var(--text-secondary);
}
.evidence-list li { margin-bottom: 4px; }

/* Runbook steps */
.runbook-note {
  color: var(--text-muted);
  font-size: 13px;
  margin: 0;
  padding: 12px 16px 0;
  border-top: 1px solid var(--hairline);
}
.runbook-steps { padding: 12px 16px 16px; display: grid; gap: 12px; }
.runbook-step {
  border: 1px solid var(--hairline);
  border-radius: 8px;
  background: var(--surface);
  overflow: hidden;
}
.runbook-step-label {
  padding: 8px 12px;
  font-size: 12px;
  font-weight: 500;
  color: var(--text-secondary);
  background: var(--surface-raised);
  border-bottom: 1px solid var(--hairline);
}
.runbook-step pre { border-top: none; padding: 12px; font-size: 12px; color: var(--text); }

/* Audit table */
.table-wrap { overflow-x: auto; border-top: 1px solid var(--hairline); }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th, td {
  text-align: left;
  padding: 12px 16px;
  border-bottom: 1px solid var(--hairline);
  vertical-align: top;
}
th {
  background: var(--surface);
  color: var(--text-muted);
  font-size: 12px;
  font-weight: 500;
  white-space: nowrap;
}
tbody tr { transition: background-color 140ms var(--ease); }
tbody tr:hover { background: rgba(255, 255, 255, 0.02); }
tr:last-child td { border-bottom: none; }
td details { margin-top: 0; background: var(--surface); }
td details summary { padding: 4px 12px; font-size: 12px; }
td details pre { font-size: 12px; max-width: 480px; white-space: pre-wrap; }

footer {
  margin-top: 40px;
  padding-top: 20px;
  border-top: 1px solid var(--hairline);
  color: var(--text-muted);
  font-size: 12px;
  display: flex;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px;
}

@media (max-width: 640px) {
  body { padding: 20px 16px 32px; }
  h1 { font-size: 24px; }
  .meta { text-align: left; }
  .kpi { border-right: none; border-bottom: 1px solid var(--hairline); padding: 16px 20px; }
  .kpi:last-child { border-bottom: none; }
  .card { padding: 20px; }
}

@media print {
  :root {
    --bg: #ffffff;
    --surface: #ffffff;
    --surface-raised: #f4f4f5;
    --surface-inset: #fafafa;
    --hairline: rgba(23, 23, 23, 0.12);
    --hairline-strong: rgba(23, 23, 23, 0.22);
    --text: #171717;
    --text-secondary: #525252;
    --text-muted: #737373;
    --accent: #2563eb;
    --positive: #15803d;
    --positive-bg: #f0fdf4;
    --caution: #a16207;
    --caution-bg: #fefce8;
    --negative: #b91c1c;
    --negative-bg: #fef2f2;
  }
  body { background: #fff; color: #171717; padding: 0; font-size: 11pt; }
  .filter-bar, .filter-radio { display: none !important; }
  .card, .overview-panel { break-inside: avoid; page-break-inside: avoid; }
  .diff-add { background: #dcfce7; color: #166534; }
  .diff-del { background: #fee2e2; color: #991b1b; }
  .diff-hunk { background: #dbeafe; color: #1e40af; }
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
        '<span class="legend-item"><i class="dot dot-critical"></i>'
        f"Critical {counts['critical']}</span>"
        '<span class="legend-item"><i class="dot dot-high"></i>'
        f"High {counts['high']}</span>"
        '<span class="legend-item"><i class="dot dot-medium"></i>'
        f"Medium {counts['medium']}</span>"
        '<span class="legend-item"><i class="dot dot-low"></i>'
        f"Low / Info {counts['low']}</span>"
        "</div>"
    )
    return (
        '<div class="chart-band">'
        '<div class="severity-bar" role="img" aria-label="Alert severity breakdown">'
        f"{''.join(segments)}</div>"
        f"{legend}</div>"
    )


def _render_card(card: SocAlertCard) -> str:
    sev = card.finding.severity.value.lower()
    is_verified = card.remediation_status == "sandbox_verified"
    is_high = sev in {"critical", "high"}

    if is_verified:
        status_html = (
            '<span class="status-badge status-verified">'
            '<i class="dot" style="background:var(--positive);"></i>Sandbox Verified</span>'
        )
    elif card.quarantine_enforced:
        status_html = (
            '<span class="status-badge status-blocked">'
            '<i class="dot" style="background:var(--caution);"></i>Quarantined</span>'
        )
    elif card.remediation_status == "sandbox_failed":
        status_html = (
            '<span class="status-badge status-failed">'
            '<i class="dot" style="background:var(--negative);"></i>Verification Failed</span>'
        )
    else:
        status_html = (
            f'<span class="status-badge">'
            f"{_safe_text(_humanize_status(card.remediation_status))}</span>"
        )

    meta_items = [
        f'<span class="meta-item sev-label">'
        f'<i class="dot sev-{_safe_text(sev)}-dot"></i>{_safe_text(sev.capitalize())}</span>',
        f'<span class="meta-item">{_safe_text(_humanize_tier(card.recommended_tier.value))}</span>',
        f'<span class="meta-item meta-mono">{_safe_text(card.finding.target_id)}</span>',
    ]
    for mid in card.mitre_attack_ids:
        meta_items.append(f'<span class="meta-item meta-mono">{_safe_text(mid)}</span>')
    for cve in card.cve_ids:
        meta_items.append(f'<span class="meta-item meta-mono">{_safe_text(cve)}</span>')

    display_summary = _clean_summary(card.summary, quarantined=card.quarantine_enforced)

    parts: list[str] = [
        f'<article class="card" data-verified="{str(is_verified).lower()}" '
        f'data-quarantined="{str(card.quarantine_enforced).lower()}" '
        f'data-high="{str(is_high).lower()}">',
        '<div class="card-top">',
        '<div class="card-title-group">',
        f'<h3 class="card-title">{_safe_text(card.finding.title)}</h3>',
        f'<span class="case-id">{_safe_text(card.alert_id)}</span>',
        "</div>",
        status_html,
        "</div>",
        f'<div class="meta-row">{"".join(meta_items)}</div>',
        f'<p class="card-summary">{_safe_text(display_summary)}</p>',
    ]

    if card.finding.evidence_summary:
        parts.append(
            '<p class="evidence-note">'
            f"<strong>Evidence:</strong> {_safe_text(card.finding.evidence_summary)}</p>"
        )

    if card.quarantine_enforced:
        parts.append(
            '<div class="quarantine-banner">'
            "<strong>Quarantine Enforced · Automated Remediation Suspended</strong>"
            "Prompt-injection indicators were detected in untrusted telemetry; manual analyst "
            "review is required before taking action.</div>"
            '<div class="investigation-guidance">'
            "<strong>Read-only investigation:</strong> Inspect the source IP address, "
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
        attempt_label = (
            f"{proof.attempts_used}/2 · Self-Corrected"
            if proof.attempts_used > 1
            else f"{proof.attempts_used}/2"
        )
        cve_delta_html = ""
        if proof.before_cve_ids or proof.fixed_cve_ids or proof.introduced_cve_ids:
            if proof.introduced_cve_ids:
                cve_badge = (
                    f'<span class="fail-text">{len(proof.introduced_cve_ids)} Regression(s)</span>'
                )
            else:
                cve_badge = (
                    f'<span class="pass-text">Fixed {len(proof.fixed_cve_ids)} CVE(s) · '
                    "Zero Regressions</span>"
                )
            cve_delta_html = f'<div class="gate-item"><strong>CVE Delta</strong>{cve_badge}</div>'
        parts.append(
            '<div class="gate-strip">'
            '<div class="gate-item"><strong>Security check</strong>'
            f'<span class="{sec_cls}">{sec_lbl}</span>'
            f'<span class="gate-detail">{_safe_text(proof.security_check_detail)}</span></div>'
            '<div class="gate-item"><strong>Availability check</strong>'
            f'<span class="{avail_cls}">{avail_lbl}</span>'
            f'<span class="gate-detail">{_safe_text(proof.availability_check_detail)}</span></div>'
            '<div class="gate-item"><strong>Attempts</strong>'
            f'<span class="mono">{_safe_text(attempt_label)}</span></div>'
            f"{cve_delta_html}"
            '<div class="gate-item"><strong>Proof SHA-256</strong>'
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
                f"<details{open_attr}><summary>Unified configuration diff "
                f"({_safe_text(prop.proposal_id)})</summary>"
                f"<pre>{_render_diff_html(prop.config_diff)}</pre></details>"
            )
        if prop.ansible_playbook_yaml:
            parts.append(
                "<details><summary>Ansible playbook (YAML)</summary>"
                f"<pre>{_safe_text(prop.ansible_playbook_yaml)}</pre></details>"
            )

    if card.evidence_excerpts or card.timeline:
        ev_items = "".join(f"<li>{_safe_text(item)}</li>" for item in card.evidence_excerpts)
        tl_items = "".join(f"<li>{_safe_text(item)}</li>" for item in card.timeline)
        ev_html = f'<ul class="evidence-list">{ev_items}</ul>' if ev_items else ""
        tl_html = f'<ul class="evidence-list">{tl_items}</ul>' if tl_items else ""
        parts.append(
            f"<details><summary>Evidence &amp; timeline</summary>{ev_html}{tl_html}</details>"
        )

    runbook = build_operator_runbook(card)
    if runbook is not None:
        steps = [
            ("1. Backup", runbook.backup_cmd),
            ("2. Apply verified fix", runbook.apply_cmd),
            ("3. Validate & reload", runbook.validate_and_reload_cmd),
            ("4. Live verification", runbook.verify_cmd),
            ("5. Rollback", runbook.rollback_cmd),
            (
                "Ansible alternative (dry-run & apply)",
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
            f"<td><details><summary>Payload</summary>"
            f"<pre>{_safe_text(detail_pretty)}</pre></details></td>"
            "</tr>"
        )
    count = len(audit_entries)
    noun = "Event" if count == 1 else "Events"
    return (
        "<h2>Audit trail</h2>"
        f"<details><summary>Show {count} Recorded Audit {noun}</summary>"
        '<div class="table-wrap">'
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
    generated_at = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
    total_alerts = len(cards)
    alert_noun = "alert" if total_alerts == 1 else "alerts"
    crit_high = sum(1 for c in cards if c.finding.severity.value in {"critical", "high"})
    verified_count = sum(1 for c in cards if c.remediation_status == "sandbox_verified")
    quarantined_count = sum(1 for c in cards if c.quarantine_enforced)
    profiles_inspected = sum(
        1 for e in (audit_entries or []) if e.get("event_type") == "target_inspected"
    )

    kpi_html = [
        '<div class="kpi"><div class="kpi-label">Total alerts</div>'
        f'<div class="kpi-value">{total_alerts}</div></div>',
        '<div class="kpi"><div class="kpi-label">Critical &amp; high</div>'
        f'<div class="kpi-value">{crit_high}</div></div>',
        '<div class="kpi kpi-positive"><div class="kpi-label">Sandbox verified</div>'
        f'<div class="kpi-value">{verified_count}</div></div>',
        '<div class="kpi"><div class="kpi-label">Quarantined</div>'
        f'<div class="kpi-value">{quarantined_count}</div></div>',
        '<div class="kpi"><div class="kpi-label">Profiles Inspected</div>'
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
            "<div>",
            '<div class="brand-row"><span class="brand-mark" aria-hidden="true"></span>'
            '<span class="eyebrow">HIVEWARD SECURITY OPERATIONS</span></div>',
            f"<h1>{_safe_text(title)}</h1>",
            "</div>",
            f'<div class="meta">{_safe_text(generated_at)}<br>{total_alerts} {alert_noun}</div>',
            "</header>",
            '<section class="overview-panel">'
            f'<div class="kpi-strip">{"".join(kpi_html)}</div>'
            f"{_render_severity_bar(cards)}"
            "</section>",
            '<input class="filter-radio" type="radio" name="f" id="filter-all" checked>',
            '<input class="filter-radio" type="radio" name="f" id="filter-verified">',
            '<input class="filter-radio" type="radio" name="f" id="filter-quarantined">',
            '<input class="filter-radio" type="radio" name="f" id="filter-high">',
            '<nav class="filter-bar" aria-label="Filter alert cards">',
            f'<label for="filter-all">All {total_alerts}</label>',
            f'<label for="filter-verified">Verified {verified_count}</label>',
            f'<label for="filter-quarantined">Quarantined {quarantined_count}</label>',
            f'<label for="filter-high">Critical &amp; high {crit_high}</label>',
            "</nav>",
            f'<section class="cards-list">{cards_html}</section>',
            audit_html,
            "<footer><span>HiveWard Security Operations</span>"
            "<span>Offline incident &amp; remediation report</span></footer>",
            "</div>",
            "</body>",
            "</html>",
            "",
        ]
    )
