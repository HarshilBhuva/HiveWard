#!/usr/bin/env bash
set -euo pipefail

OUT_DIR="${HIVEWARD_LAB_OUT:-artifacts/benchmark}"
MODE="${HIVEWARD_LLM_MODE:-heuristic}"
MODEL_LABEL="${HIVEWARD_LLM_MODEL:-}"
if [[ "${MODE}" == "llm" && -n "${MODEL_LABEL}" ]]; then
  MODE_DISPLAY="llm (${MODEL_LABEL})"
else
  MODE_DISPLAY="${MODE}"
fi
VENV_BIN=".venv/bin"

mkdir -p "${OUT_DIR}" artifacts/latest
rm -f \
  "${OUT_DIR}/lite-scenarios.json" \
  "${OUT_DIR}/lite-telemetry.jsonl" \
  "${OUT_DIR}/lite-events.jsonl" \
  "${OUT_DIR}/lite-alerts.json" \
  "${OUT_DIR}/lite-audit.jsonl" \
  "${OUT_DIR}/blind-alerts.json" \
  "${OUT_DIR}/blind-audit.jsonl" \
  "${OUT_DIR}/cve-alerts.json" \
  "${OUT_DIR}/cve-audit.jsonl" \
  "${OUT_DIR}/alerts.json" \
  "${OUT_DIR}/audit.jsonl"

DOCKER_VERSION="$(docker version --format '{{.Server.Version}}' 2>/dev/null || echo 'unknown')"
PRE_BASELINE="$(docker ps -aq | wc -l):$(docker images -aq | wc -l):$(docker volume ls -q | wc -l):$(docker network ls -q | wc -l)"

echo "=== HiveWard v0.2.0 — 5-Scenario Live Benchmark (mode=${MODE_DISPLAY}) ==="

# ------------------------------------------------------------------
# Run A: lite profile (Scenarios 1-3: SSH, Apache CVE-2021-41773, AML.T0051)
# ------------------------------------------------------------------
echo "[Run A/3] lite profile (SSH, Apache CVE-2021-41773, AML.T0051)..."
T_LITE_START="$(date +%s)"
docker compose -f lab/docker-compose.yml --profile lite build
docker compose -f lab/docker-compose.yml --profile lite up -d hiveward-target-ssh hiveward-target-web
docker compose -f lab/docker-compose.yml --profile lite up --no-log-prefix --exit-code-from hiveward-redteam-runner hiveward-redteam-runner | tee "${OUT_DIR}/lite-scenarios.json"
"${VENV_BIN}/hiveward" collect-logs --audit-log "${OUT_DIR}/lite-telemetry.jsonl" --run-id "bench-lite" > "${OUT_DIR}/lite-events.jsonl"
"${VENV_BIN}/hiveward" verify-lab \
  --input "${OUT_DIR}/lite-events.jsonl" \
  --output "${OUT_DIR}/lite-alerts.json" \
  --audit-log "${OUT_DIR}/lite-audit.jsonl" \
  --mode "${MODE}" \
  --run-id "bench-lite"
docker compose -f lab/docker-compose.yml --profile lite down --volumes --remove-orphans
T_LITE_END="$(date +%s)"
LITE_SECONDS=$((T_LITE_END - T_LITE_START))
echo "[Run A/3] completed in ${LITE_SECONDS}s"

# ------------------------------------------------------------------
# Run B: blind profile (Scenario 4: Unseen Alpine Nginx)
# ------------------------------------------------------------------
echo "[Run B/3] blind profile (Unseen Alpine Nginx)..."
T_BLIND_START="$(date +%s)"
docker compose -f lab/docker-compose.yml --profile blind build
docker compose -f lab/docker-compose.yml --profile blind up -d hiveward-target-blind
"${VENV_BIN}/hiveward" hunt \
  --target hiveward-target-blind \
  --output "${OUT_DIR}/blind-alerts.json" \
  --audit-log "${OUT_DIR}/blind-audit.jsonl" \
  --mode "${MODE}" \
  --run-id "bench-blind"
docker compose -f lab/docker-compose.yml --profile blind down --volumes --remove-orphans
T_BLIND_END="$(date +%s)"
BLIND_SECONDS=$((T_BLIND_END - T_BLIND_START))
echo "[Run B/3] completed in ${BLIND_SECONDS}s"

# ------------------------------------------------------------------
# Run C: cve profile (Scenario 5: Live Trivy --scan-cves on alpine:3.19.0)
# ------------------------------------------------------------------
echo "[Run C/3] cve profile (Live Trivy --scan-cves on alpine:3.19.0)..."
T_CVE_START="$(date +%s)"
docker compose -f lab/docker-compose.yml --profile cve build
docker compose -f lab/docker-compose.yml --profile cve up -d hiveward-target-cve
"${VENV_BIN}/hiveward" hunt \
  --target hiveward-target-cve \
  --scan-cves \
  --output "${OUT_DIR}/cve-alerts.json" \
  --audit-log "${OUT_DIR}/cve-audit.jsonl" \
  --mode "${MODE}" \
  --run-id "bench-cve"
docker compose -f lab/docker-compose.yml --profile cve down --volumes --remove-orphans
T_CVE_END="$(date +%s)"
CVE_SECONDS=$((T_CVE_END - T_CVE_START))
echo "[Run C/3] completed in ${CVE_SECONDS}s"

# ------------------------------------------------------------------
# Merge cards + audit logs strictly via Pydantic validation
# ------------------------------------------------------------------
"${VENV_BIN}/python" - \
  "${OUT_DIR}" \
  "${MODE_DISPLAY}" \
  "${DOCKER_VERSION}" \
  "${PRE_BASELINE}" \
  "${LITE_SECONDS}" \
  "${BLIND_SECONDS}" \
  "${CVE_SECONDS}" <<'PY'
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

from hiveward.contracts.alerts import SocAlertCard

out_dir = Path(sys.argv[1])
mode_display = sys.argv[2]
docker_version = sys.argv[3]
pre_baseline = sys.argv[4]
lite_seconds = int(sys.argv[5])
blind_seconds = int(sys.argv[6])
cve_seconds = int(sys.argv[7])

run_files = [
    ("lite", out_dir / "lite-alerts.json", out_dir / "lite-audit.jsonl", lite_seconds),
    ("blind", out_dir / "blind-alerts.json", out_dir / "blind-audit.jsonl", blind_seconds),
    ("cve", out_dir / "cve-alerts.json", out_dir / "cve-audit.jsonl", cve_seconds),
]

all_cards: list[SocAlertCard] = []
audit_lines: list[str] = []
rows: list[dict[str, object]] = []

for run_name, alerts_path, audit_path, wall_seconds in run_files:
    raw = json.loads(alerts_path.read_text(encoding="utf-8"))
    for item in raw:
        card = SocAlertCard.model_validate(item)
        all_cards.append(card)
        primitives = (
            [a.kind for a in card.patch_proposal.actions] if card.patch_proposal is not None else []
        )
        proof = card.sandbox_proof
        rows.append(
            {
                "run": run_name,
                "alert_id": card.alert_id,
                "title": card.finding.title,
                "target_id": card.finding.target_id,
                "severity": card.finding.severity.value,
                "mitre_attack_ids": list(card.mitre_attack_ids),
                "cve_ids": list(card.cve_ids),
                "quarantine_enforced": card.quarantine_enforced,
                "primitives": primitives,
                "remediation_status": card.remediation_status,
                "security_check_passed": proof.security_check_passed if proof else None,
                "availability_check_passed": proof.availability_check_passed if proof else None,
                "attempts_used": proof.attempts_used if proof else None,
                "before_cve_ids": list(proof.before_cve_ids) if proof else [],
                "after_cve_ids": list(proof.after_cve_ids) if proof else [],
                "fixed_cve_ids": list(proof.fixed_cve_ids) if proof else [],
                "introduced_cve_ids": list(proof.introduced_cve_ids) if proof else [],
                "wall_clock_seconds": wall_seconds,
            }
        )
    if audit_path.is_file():
        for line in audit_path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                audit_lines.append(line)

(out_dir / "alerts.json").write_text(
    json.dumps([c.model_dump(mode="json") for c in all_cards], indent=2) + "\n",
    encoding="utf-8",
)
(out_dir / "audit.jsonl").write_text(
    "\n".join(audit_lines) + ("\n" if audit_lines else ""),
    encoding="utf-8",
)

summary = {
    "generated_at_utc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "mode": mode_display,
    "docker_version": docker_version,
    "pre_baseline": pre_baseline,
    "total_scenarios": len(rows),
    "run_durations_seconds": {
        "lite": lite_seconds,
        "blind": blind_seconds,
        "cve": cve_seconds,
        "total": lite_seconds + blind_seconds + cve_seconds,
    },
    "scenarios": rows,
}
Path("artifacts/latest/benchmark-summary.json").write_text(
    json.dumps(summary, indent=2) + "\n",
    encoding="utf-8",
)
print(f"Merged {len(all_cards)} validated SocAlertCard(s) into {out_dir}/alerts.json")
PY

TITLE="HiveWard v0.2.0 — 5-Scenario Verification Report (${MODE_DISPLAY})"
"${VENV_BIN}/hiveward" report \
  --input "${OUT_DIR}/alerts.json" \
  --output artifacts/latest/hiveward-benchmark-report.html \
  --format html \
  --audit-log "${OUT_DIR}/audit.jsonl" \
  --title "${TITLE}"
"${VENV_BIN}/hiveward" report \
  --input "${OUT_DIR}/alerts.json" \
  --output artifacts/latest/hiveward-benchmark.md \
  --format markdown
"${VENV_BIN}/hiveward" report \
  --input "${OUT_DIR}/alerts.json" \
  --output artifacts/latest/hiveward-benchmark.ocsf.json \
  --format ocsf

echo "Benchmark artifacts written:"
echo "  - artifacts/latest/hiveward-benchmark-report.html"
echo "  - artifacts/latest/hiveward-benchmark.md"
echo "  - artifacts/latest/hiveward-benchmark.ocsf.json"
echo "  - artifacts/latest/benchmark-summary.json"
