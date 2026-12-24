"""Command-line interface for HiveWard (strictly Zero-Privilege)."""

import json
from pathlib import Path
from typing import Annotated

import docker
import typer
from docker.errors import DockerException

from hiveward import __version__
from hiveward.contracts.alerts import SocAlertCard, TelemetryEvent
from hiveward.runtime.audit import AuditLogger
from hiveward.runtime.docker_hygiene import (
    ZeroResidueDockerContext,
    cleanup_managed_resources,
    snapshot_docker_state,
)
from hiveward.runtime.inspector import TargetInspector
from hiveward.runtime.llm_client import build_llm_client
from hiveward.runtime.orchestrator import Orchestrator
from hiveward.runtime.telemetry import collect_container_telemetry
from hiveward.soc.dispatcher import StructuredJsonDispatcher, render_markdown_report
from hiveward.soc.html_report import render_html_report

app = typer.Typer(
    name="hiveward",
    help="HiveWard: Zero-Privilege autonomous security monitoring and sandbox-verified runbooks.",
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


@app.command(name="inspect")
def inspect_target(
    target: Annotated[
        str,
        typer.Option("--target", help="Target container name to inspect read-only via clone."),
    ],
) -> None:
    """Inspect a target container read-only via a disposable clone and emit TargetProfile JSON."""
    try:
        with ZeroResidueDockerContext() as hygiene:
            profile = TargetInspector().inspect(target, hygiene)
    except DockerException as exc:
        typer.echo(f"inspect failed: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(profile.model_dump_json(indent=2))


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
    """Run triage plus clone inspection and 5-Primitive sandbox verification."""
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
        typer.Option("--output", help="Path to write Markdown or HTML SOC case report."),
    ],
    report_format: Annotated[
        str | None,
        typer.Option("--format", help="Output format: markdown or html (auto-detected from ext)."),
    ] = None,
    audit_log: Annotated[
        Path | None,
        typer.Option("--audit-log", help="Optional JSONL audit log to embed in HTML reports."),
    ] = None,
    run_id: Annotated[
        str | None,
        typer.Option("--run-id", help="Optional run_id filter applied to --audit-log entries."),
    ] = None,
) -> None:
    """Render an analyst-ready Markdown or offline HTML SOC case report."""
    if not input_path.is_file():
        typer.echo(f"input file not found: {input_path}", err=True)
        raise typer.Exit(code=1)
    raw = json.loads(input_path.read_text(encoding="utf-8"))
    cards = [SocAlertCard.model_validate(item) for item in raw]

    fmt = (
        report_format.lower()
        if report_format is not None
        else ("html" if output_path.suffix.lower() == ".html" else "markdown")
    )
    if fmt not in {"markdown", "html"}:
        typer.echo(f"unsupported report format: {fmt} (expected markdown or html)", err=True)
        raise typer.Exit(code=1)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    if fmt == "html":
        audit_entries: list[dict[str, object]] = []
        if audit_log is not None and audit_log.is_file():
            for line in audit_log.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                entry: dict[str, object] = json.loads(line)
                if run_id is not None:
                    entry_run_id = entry.get("run_id")
                    payload_obj = entry.get("payload")
                    payload_run_id = (
                        payload_obj.get("run_id") if isinstance(payload_obj, dict) else None
                    )
                    if entry_run_id != run_id and payload_run_id != run_id:
                        continue
                audit_entries.append(entry)
        rendered = render_html_report(cards, audit_entries=audit_entries or None)
    else:
        rendered = render_markdown_report(cards)

    output_path.write_text(rendered, encoding="utf-8")
    typer.echo(f"wrote {fmt.upper()} SOC case report ({len(cards)} card(s)) to {output_path}")


if __name__ == "__main__":
    app()
