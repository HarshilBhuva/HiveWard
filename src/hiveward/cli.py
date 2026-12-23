"""Command-line interface for HiveWard."""

import json
from pathlib import Path
from typing import Annotated

import docker
import typer
from docker.errors import DockerException

from hiveward import __version__
from hiveward.contracts.alerts import SocAlertCard, TelemetryEvent
from hiveward.contracts.remediation import ApplyRecord, ApprovalDecision, compute_proof_sha256
from hiveward.runtime.audit import AuditLogger
from hiveward.runtime.docker_hygiene import (
    ZeroResidueDockerContext,
    cleanup_managed_resources,
    snapshot_docker_state,
)
from hiveward.runtime.llm_client import build_llm_client
from hiveward.runtime.orchestrator import Orchestrator
from hiveward.runtime.remediator import RemediationDeniedError, Remediator
from hiveward.runtime.telemetry import collect_container_telemetry
from hiveward.soc.dispatcher import StructuredJsonDispatcher, render_markdown_report

app = typer.Typer(
    name="hiveward",
    help="HiveWard: autonomous multi-agent security monitoring and sandbox-verified patching.",
    no_args_is_help=True,
)


@app.command()
def version() -> None:
    """Print the HiveWard version."""
    typer.echo(f"hiveward {__version__}")


@app.command()
def doctor() -> None:
    """Check Docker daemon availability without creating or leaving artifacts."""
    try:
        client = docker.from_env()
    except DockerException as exc:
        typer.echo(f"docker: unavailable ({exc})", err=True)
        raise typer.Exit(code=1) from exc

    try:
        info = client.info()
        snap = snapshot_docker_state(client)
        server_version = info.get("ServerVersion", "unknown")
        typer.echo(f"docker: ok (server {server_version})")
        typer.echo(f"baseline: {snap.counts()}")
    except DockerException as exc:
        typer.echo(f"docker: unavailable ({exc})", err=True)
        raise typer.Exit(code=1) from exc
    finally:
        client.close()


@app.command()
def cleanup(
    verify: bool = typer.Option(
        False,
        "--verify",
        help="Verify no hiveward.managed=true resources remain after cleanup.",
    ),
) -> None:
    """Remove any leftover hiveward.managed=true Docker resources."""
    try:
        client = docker.from_env()
    except DockerException as exc:
        typer.echo(f"docker: unavailable ({exc})", err=True)
        raise typer.Exit(code=1) from exc

    try:
        removed = cleanup_managed_resources(client)
        typer.echo(f"removed: {removed}")
        if verify:
            filters: dict[str, str | list[str] | bool] = {"label": ["hiveward.managed=true"]}
            remaining = {
                "containers": len(client.containers.list(all=True, filters=filters)),
                "networks": len(client.networks.list(filters=filters)),
                "volumes": len(client.volumes.list(filters=filters)),
                "images": len(client.images.list(all=True, filters=filters)),
            }
            if any(remaining.values()):
                typer.echo(f"residue remaining: {remaining}", err=True)
                raise typer.Exit(code=1)
            typer.echo("verify: ok (0 hiveward.managed resources remaining)")
    except DockerException as exc:
        typer.echo(f"cleanup failed: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    finally:
        client.close()


@app.command(name="collect-logs")
def collect_logs(
    tail: Annotated[
        int,
        typer.Option("--tail", help="Maximum log lines to inspect per container."),
    ] = 500,
    audit_log: Annotated[
        Path | None,
        typer.Option(
            "--audit-log",
            help="Optional path to append collected TelemetryEvent records as JSONL.",
        ),
    ] = None,
    run_id: Annotated[
        str,
        typer.Option("--run-id", help="Run identifier for audit records."),
    ] = "manual",
) -> None:
    """Collect and sanitize telemetry from hiveward-target-* containers (read-only)."""
    try:
        client = docker.from_env()
    except DockerException as exc:
        typer.echo(f"docker: unavailable ({exc})", err=True)
        raise typer.Exit(code=1) from exc

    try:
        events = collect_container_telemetry(client, tail=tail)
        audit = AuditLogger(audit_log) if audit_log is not None else None
        for event in events:
            payload = event.model_dump(mode="json")
            typer.echo(json.dumps(payload))
            if audit is not None:
                audit.append("telemetry_event", payload, run_id=run_id)
    except DockerException as exc:
        typer.echo(f"collect-logs failed: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    finally:
        client.close()


@app.command()
def analyze(
    input_path: Annotated[
        Path,
        typer.Option("--input", help="Path to JSONL file of TelemetryEvent records."),
    ],
    output_path: Annotated[
        Path,
        typer.Option("--output", help="Path to write dispatched SocAlertCard JSON/JSONL output."),
    ],
    audit_log: Annotated[
        Path | None,
        typer.Option("--audit-log", help="Optional path to append JSONL orchestrator audit logs."),
    ] = None,
    mode: Annotated[
        str,
        typer.Option("--mode", help="LLM backend mode: heuristic or llm."),
    ] = "heuristic",
    run_id: Annotated[
        str,
        typer.Option("--run-id", help="Run identifier for audit logs and manifest."),
    ] = "analyze-local",
) -> None:
    """Run Monitor -> Analyst -> Quarantine -> SOC alerting over collected telemetry."""
    if not input_path.is_file():
        typer.echo(f"input file not found: {input_path}", err=True)
        raise typer.Exit(code=1)

    events: list[TelemetryEvent] = []
    for raw_line in input_path.read_text(encoding="utf-8").splitlines():
        stripped = raw_line.strip()
        if not stripped:
            continue
        events.append(TelemetryEvent.model_validate_json(stripped))

    llm_client = build_llm_client(mode=mode)
    dispatcher = StructuredJsonDispatcher(output_path=output_path)
    audit = AuditLogger(audit_log) if audit_log is not None else None
    orchestrator = Orchestrator(
        llm_client=llm_client,
        dispatcher=dispatcher,
        audit_logger=audit,
    )
    alerts = orchestrator.run_triage_sync(events, run_id=run_id)

    typer.echo(f"{'SEVERITY':<10} {'TIER':<22} {'QUAR':<6} {'ATTACK/CVE':<26} {'TARGET':<22} TITLE")
    for alert in alerts:
        ids = ",".join(alert.mitre_attack_ids + alert.cve_ids) or "-"
        quar = "YES" if alert.quarantine_enforced else "no"
        typer.echo(
            f"{alert.finding.severity.value.upper():<10} "
            f"{alert.recommended_tier.value:<22} "
            f"{quar:<6} "
            f"{ids:<26} "
            f"{alert.finding.target_id:<22} "
            f"{alert.finding.title}"
        )
    typer.echo(f"\nwrote {len(alerts)} SOC alert card(s) to {output_path}")


@app.command(name="verify-lab")
def verify_lab(
    input_path: Annotated[
        Path,
        typer.Option("--input", help="Path to JSONL file of TelemetryEvent records."),
    ],
    output_path: Annotated[
        Path,
        typer.Option("--output", help="Path to write dispatched SocAlertCard JSON/JSONL output."),
    ],
    audit_log: Annotated[
        Path | None,
        typer.Option("--audit-log", help="Optional path to append JSONL audit logs."),
    ] = None,
    mode: Annotated[
        str,
        typer.Option("--mode", help="LLM backend mode: heuristic or llm."),
    ] = "heuristic",
    run_id: Annotated[
        str,
        typer.Option("--run-id", help="Run identifier for audit logs and manifest."),
    ] = "lab-verify",
) -> None:
    """Run triage plus clone-only sandbox Dual Verification Gate against the live lab."""
    if not input_path.is_file():
        typer.echo(f"input file not found: {input_path}", err=True)
        raise typer.Exit(code=1)

    events: list[TelemetryEvent] = []
    for raw_line in input_path.read_text(encoding="utf-8").splitlines():
        stripped = raw_line.strip()
        if not stripped:
            continue
        events.append(TelemetryEvent.model_validate_json(stripped))

    llm_client = build_llm_client(mode=mode)
    dispatcher = StructuredJsonDispatcher(output_path=output_path)
    audit = AuditLogger(audit_log) if audit_log is not None else None
    orchestrator = Orchestrator(
        llm_client=llm_client,
        dispatcher=dispatcher,
        audit_logger=audit,
    )

    try:
        with ZeroResidueDockerContext(run_id=run_id) as hygiene:
            alerts = orchestrator.run_remediation_loop_sync(
                events,
                enable_sandbox=True,
                hygiene=hygiene,
                run_id=run_id,
            )
    except DockerException as exc:
        typer.echo(f"verify-lab docker error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    typer.echo(
        f"{'SEVERITY':<9} {'ATTACK/CVE':<22} {'TARGET':<20} "
        f"{'QUAR':<5} {'REMEDIATION':<22} {'SEC_CHECK':<10} AVAIL_CHECK"
    )
    for alert in alerts:
        ids = ",".join(alert.mitre_attack_ids + alert.cve_ids) or "-"
        quar = "YES" if alert.quarantine_enforced else "no"
        if alert.sandbox_proof is not None:
            sec = "PASS" if alert.sandbox_proof.security_check_passed else "FAIL"
            avail = "PASS" if alert.sandbox_proof.availability_check_passed else "FAIL"
        else:
            sec = "-"
            avail = "-"
        typer.echo(
            f"{alert.finding.severity.value.upper():<9} "
            f"{ids:<22} "
            f"{alert.finding.target_id:<20} "
            f"{quar:<5} "
            f"{alert.remediation_status:<22} "
            f"{sec:<10} "
            f"{avail}"
        )
    typer.echo(f"\nwrote {len(alerts)} verified SOC alert card(s) to {output_path}")


@app.command()
def report(
    input_path: Annotated[
        Path,
        typer.Option("--input", help="Path to JSON file containing SocAlertCard list."),
    ],
    output_path: Annotated[
        Path,
        typer.Option("--output", help="Path to write Markdown SOC case report."),
    ],
) -> None:
    """Render an analyst-ready Markdown SOC case report from alerts JSON."""
    if not input_path.is_file():
        typer.echo(f"input file not found: {input_path}", err=True)
        raise typer.Exit(code=1)
    raw = json.loads(input_path.read_text(encoding="utf-8"))
    cards = [SocAlertCard.model_validate(item) for item in raw]
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_markdown_report(cards), encoding="utf-8")
    typer.echo(f"wrote SOC case report ({len(cards)} card(s)) to {output_path}")


@app.command()
def approve(
    alerts_path: Annotated[
        Path,
        typer.Option("--alerts", help="Path to JSON file containing verified SocAlertCard list."),
    ],
    alert_id: Annotated[
        str,
        typer.Option("--alert-id", help="Alert ID to approve and apply live."),
    ],
    approver: Annotated[
        str,
        typer.Option("--approver", help="Human operator name approving this action."),
    ],
    reason: Annotated[
        str,
        typer.Option("--reason", help="Explicit justification for live remediation."),
    ],
    backup_dir: Annotated[
        Path,
        typer.Option("--backup-dir", help="Directory to store pre-apply SHA-256 backups."),
    ],
    audit_log: Annotated[
        Path | None,
        typer.Option("--audit-log", help="Optional path to append JSONL audit records."),
    ] = None,
    record_out: Annotated[
        Path | None,
        typer.Option("--record-out", help="Optional path to write the ApplyRecord JSON."),
    ] = None,
) -> None:
    """Validate human approval and apply a sandbox-verified patch to a live lab target."""
    if not alerts_path.is_file():
        typer.echo(f"alerts file not found: {alerts_path}", err=True)
        raise typer.Exit(code=1)

    raw = json.loads(alerts_path.read_text(encoding="utf-8"))
    cards = [SocAlertCard.model_validate(item) for item in raw]
    card = next((c for c in cards if c.alert_id == alert_id), None)
    if card is None:
        typer.echo(f"alert not found: {alert_id}", err=True)
        raise typer.Exit(code=1)
    if card.patch_proposal is None or card.sandbox_proof is None:
        typer.echo(f"alert {alert_id} has no verified sandbox proof.", err=True)
        raise typer.Exit(code=1)

    decision = ApprovalDecision(
        alert_id=card.alert_id,
        proposal_id=card.patch_proposal.proposal_id,
        approved=True,
        approver=approver,
        reason=reason,
        sandbox_proof_sha256=compute_proof_sha256(card.sandbox_proof),
    )
    audit = AuditLogger(audit_log) if audit_log is not None else None
    remediator = Remediator(audit_logger=audit)

    try:
        with ZeroResidueDockerContext() as hygiene:
            apply_record = remediator.apply_approved_card(card, decision, backup_dir, hygiene)
    except (RemediationDeniedError, DockerException, RuntimeError) as exc:
        typer.echo(f"approve failed: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    out_file = record_out or (backup_dir / "apply-record.json")
    out_file.parent.mkdir(parents=True, exist_ok=True)
    out_file.write_text(apply_record.model_dump_json(indent=2) + "\n", encoding="utf-8")
    typer.echo(json.dumps(apply_record.model_dump(mode="json"), indent=2))
    if not apply_record.applied:
        raise typer.Exit(code=1)


@app.command()
def rollback(
    apply_record_path: Annotated[
        Path,
        typer.Option("--apply-record", help="Path to ApplyRecord JSON created by approve."),
    ],
    audit_log: Annotated[
        Path | None,
        typer.Option("--audit-log", help="Optional path to append JSONL audit records."),
    ] = None,
) -> None:
    """Restore a target's pre-apply backup and verify SHA-256 + service availability."""
    if not apply_record_path.is_file():
        typer.echo(f"apply record not found: {apply_record_path}", err=True)
        raise typer.Exit(code=1)

    apply_record = ApplyRecord.model_validate_json(apply_record_path.read_text(encoding="utf-8"))
    audit = AuditLogger(audit_log) if audit_log is not None else None
    remediator = Remediator(audit_logger=audit)

    try:
        with ZeroResidueDockerContext() as hygiene:
            rb_record = remediator.rollback_target(apply_record, hygiene)
    except (RemediationDeniedError, DockerException, FileNotFoundError) as exc:
        typer.echo(f"rollback failed: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    typer.echo(json.dumps(rb_record.model_dump(mode="json"), indent=2))
    if not rb_record.rolled_back:
        raise typer.Exit(code=1)


if __name__ == "__main__":
    app()
