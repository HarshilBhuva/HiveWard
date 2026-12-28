"""Command-line interface for HiveWard (strictly Zero-Privilege)."""

import json
import os
from pathlib import Path
from typing import Annotated, Literal

import docker
import httpx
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
from hiveward.runtime.sandbox import SandboxRunner
from hiveward.runtime.telemetry import collect_container_telemetry
from hiveward.runtime.trivy import TrivyScanner
from hiveward.runtime.watcher import HiveWardWatcher, WatchConfig
from hiveward.soc.dispatcher import StructuredJsonDispatcher, render_markdown_report
from hiveward.soc.gitops import GitHubPRPublisher, GitOpsRefusedError, build_gitops_bundle
from hiveward.soc.html_report import render_html_report
from hiveward.soc.ocsf import render_ocsf_findings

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
def hunt(
    target: Annotated[
        str,
        typer.Option("--target", help="Target container name (hiveward-target-*)."),
    ],
    output_path: Annotated[
        Path | None,
        typer.Option("--output", help="Optional path to write SocAlertCard JSON output."),
    ] = None,
    html_path: Annotated[
        Path | None,
        typer.Option("--html", help="Optional path to write offline HTML SOC case report."),
    ] = None,
    markdown_path: Annotated[
        Path | None,
        typer.Option("--markdown", help="Optional path to write Markdown SOC case report."),
    ] = None,
    ocsf_path: Annotated[
        Path | None,
        typer.Option("--ocsf", help="Optional path to write OCSF Detection Finding JSON."),
    ] = None,
    audit_log: Annotated[
        Path | None,
        typer.Option("--audit-log", help="Optional path to append JSONL audit logs."),
    ] = None,
    mode: Annotated[
        str,
        typer.Option("--mode", help="LLM backend mode: heuristic or llm."),
    ] = "heuristic",
    scan_cves: Annotated[
        bool,
        typer.Option(
            "--scan-cves/--no-scan-cves",
            help="Run Trivy CVE scanning on inspection and post-patch snapshots.",
        ),
    ] = False,
    run_id: Annotated[
        str,
        typer.Option("--run-id", help="Run identifier for audit logs and manifest."),
    ] = "hunt-local",
) -> None:
    """Unified hunt pipeline: inspect -> triage -> bounded clone-verify -> reports."""
    llm_client = build_llm_client(mode=mode)
    dispatcher = StructuredJsonDispatcher(output_path=output_path)
    audit = AuditLogger(audit_log) if audit_log is not None else None
    trivy_scanner = TrivyScanner(enabled=scan_cves) if scan_cves else None
    inspector = TargetInspector(trivy_scanner=trivy_scanner)
    sandbox_runner = SandboxRunner(trivy_scanner=trivy_scanner)
    orchestrator = Orchestrator(
        llm_client=llm_client,
        dispatcher=dispatcher,
        audit_logger=audit,
        inspector=inspector,
        sandbox_runner=sandbox_runner,
        scan_cves=scan_cves,
    )

    try:
        with ZeroResidueDockerContext(run_id=run_id) as hygiene:
            profile = inspector.inspect(target, hygiene, scan_cves=scan_cves)
            all_events = collect_container_telemetry(hygiene.docker_client, tail=500)
            target_events = [ev for ev in all_events if ev.target_id == target]

            # If container logs are quiet, synthesize a generic config/CVE audit event
            # grounded in the discovered TargetProfile so Monitor -> Analyst -> Patch runs.
            has_actionable = any(
                ev.sanitization_flags
                or ev.source == "ssh-auth"
                or ev.metadata.get("path_traversal_detected")
                or str(ev.metadata.get("event_subtype", "")).startswith("ssh_")
                for ev in target_events
            )
            if not has_actionable and (profile.discovered_configs or profile.cves):
                cfg_paths = [c.path for c in profile.discovered_configs]
                cve_ids = [c.cve_id for c in profile.cves]
                target_events.append(
                    TelemetryEvent(
                        event_id=f"hunt-audit-{run_id[:12]}",
                        source="config-audit",
                        target_id=target,
                        raw_message=(
                            f"Read-only config audit on {target}: "
                            f"{len(cfg_paths)} config(s) discovered ({', '.join(cfg_paths)}), "
                            f"{len(cve_ids)} fixable CVE(s) discovered."
                        ),
                        metadata={
                            "event_subtype": "config_audit",
                            "config_paths": cfg_paths,
                            "cve_ids": cve_ids,
                        },
                    )
                )

            alerts = orchestrator.run_remediation_loop_sync(
                target_events,
                enable_sandbox=True,
                hygiene=hygiene,
                run_id=run_id,
                pre_inspected_profiles={target: profile},
            )
    except DockerException as exc:
        typer.echo(f"hunt docker error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    if markdown_path is not None:
        markdown_path.parent.mkdir(parents=True, exist_ok=True)
        markdown_path.write_text(render_markdown_report(alerts), encoding="utf-8")

    if html_path is not None:
        audit_entries: list[dict[str, object]] = []
        if audit_log is not None and audit_log.is_file():
            for line in audit_log.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                entry: dict[str, object] = json.loads(line)
                if entry.get("run_id") == run_id:
                    audit_entries.append(entry)
        html_path.parent.mkdir(parents=True, exist_ok=True)
        html_path.write_text(
            render_html_report(alerts, audit_entries=audit_entries or None),
            encoding="utf-8",
        )

    if ocsf_path is not None:
        ocsf_path.parent.mkdir(parents=True, exist_ok=True)
        ocsf_path.write_text(
            json.dumps(render_ocsf_findings(alerts), indent=2) + "\n",
            encoding="utf-8",
        )

    typer.echo(
        f"{'SEVERITY':<9} {'TARGET':<24} {'REMEDIATION':<22} "
        f"{'SEC':<5} {'AVAIL':<6} {'ATTEMPTS':<9} TITLE"
    )
    for alert in alerts:
        if alert.sandbox_proof is not None:
            sec = "PASS" if alert.sandbox_proof.security_check_passed else "FAIL"
            avail = "PASS" if alert.sandbox_proof.availability_check_passed else "FAIL"
            attempts = f"{alert.sandbox_proof.attempts_used}/2"
        else:
            sec = "-"
            avail = "-"
            attempts = "-"
        typer.echo(
            f"{alert.finding.severity.value.upper():<9} "
            f"{alert.finding.target_id:<24} "
            f"{alert.remediation_status:<22} "
            f"{sec:<5} "
            f"{avail:<6} "
            f"{attempts:<9} "
            f"{alert.finding.title}"
        )


@app.command()
def report(
    input_path: Annotated[
        Path,
        typer.Option("--input", help="Path to JSON file containing SocAlertCard list."),
    ],
    output_path: Annotated[
        Path,
        typer.Option("--output", help="Path to write Markdown, HTML, or OCSF SOC case report."),
    ],
    report_format: Annotated[
        str | None,
        typer.Option(
            "--format",
            help="Output format: markdown, html, or ocsf (auto-detected from extension).",
        ),
    ] = None,
    audit_log: Annotated[
        Path | None,
        typer.Option("--audit-log", help="Optional JSONL audit log to embed in HTML reports."),
    ] = None,
    run_id: Annotated[
        str | None,
        typer.Option("--run-id", help="Optional run_id filter applied to --audit-log entries."),
    ] = None,
    title: Annotated[
        str | None,
        typer.Option("--title", help="Optional custom title for HTML SOC case reports."),
    ] = None,
) -> None:
    """Render an analyst-ready Markdown, offline HTML, or OCSF Detection Finding report."""
    if not input_path.is_file():
        typer.echo(f"input file not found: {input_path}", err=True)
        raise typer.Exit(code=1)
    raw = json.loads(input_path.read_text(encoding="utf-8"))
    cards = [SocAlertCard.model_validate(item) for item in raw]

    if report_format is not None:
        fmt = report_format.lower()
    elif output_path.suffix.lower() == ".html":
        fmt = "html"
    elif output_path.name.lower().endswith(".ocsf.json") or output_path.suffix.lower() == ".json":
        fmt = "ocsf"
    else:
        fmt = "markdown"

    if fmt not in {"markdown", "html", "ocsf"}:
        typer.echo(
            f"unsupported report format: {fmt} (expected markdown, html, or ocsf)",
            err=True,
        )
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
        rendered = render_html_report(
            cards,
            audit_entries=audit_entries or None,
            title=title or "HiveWard SOC Case Dashboard",
        )
    elif fmt == "ocsf":
        rendered = json.dumps(render_ocsf_findings(cards), indent=2) + "\n"
    else:
        rendered = render_markdown_report(cards)

    output_path.write_text(rendered, encoding="utf-8")
    typer.echo(f"wrote {fmt.upper()} SOC case report ({len(cards)} card(s)) to {output_path}")


@app.command()
def watch(
    source: Annotated[
        Literal["docker", "wazuh"],
        typer.Option("--source", help="Telemetry source: docker or wazuh."),
    ] = "docker",
    interval: Annotated[
        float,
        typer.Option("--interval", help="Polling interval in seconds."),
    ] = 15.0,
    cooldown_minutes: Annotated[
        int,
        typer.Option("--cooldown-minutes", help="Deduplication cooldown window per cluster."),
    ] = 30,
    max_concurrent: Annotated[
        int,
        typer.Option("--max-concurrent", help="Max concurrent stateless hunts (1..4)."),
    ] = 2,
    max_llm_calls_per_hour: Annotated[
        int,
        typer.Option("--max-llm-calls-per-hour", help="Hourly LLM budget cap."),
    ] = 30,
    state_db: Annotated[
        Path,
        typer.Option("--state-db", help="SQLite WAL state DB path."),
    ] = Path("state/watch.db"),
    out_dir: Annotated[
        Path,
        typer.Option("--out-dir", help="Output directory for watch cycle reports."),
    ] = Path("artifacts/watch"),
    mode: Annotated[
        Literal["heuristic", "llm"],
        typer.Option("--mode", help="LLM backend mode: heuristic or llm."),
    ] = "heuristic",
    scan_cves: Annotated[
        bool,
        typer.Option("--scan-cves/--no-scan-cves", help="Enable Trivy CVE scanning."),
    ] = False,
    once: Annotated[
        bool,
        typer.Option("--once", help="Run a single polling cycle and exit."),
    ] = False,
    wazuh_url: Annotated[
        str | None,
        typer.Option("--wazuh-url", help="Read-only Wazuh MCP endpoint URL."),
    ] = None,
    wazuh_token: Annotated[
        str | None,
        typer.Option("--wazuh-token", help="Bearer token for Wazuh MCP."),
    ] = None,
    webhook_url: Annotated[
        str | None,
        typer.Option("--webhook-url", help="Optional SOC webhook dispatch URL."),
    ] = None,
    audit_log: Annotated[
        Path | None,
        typer.Option("--audit-log", help="Optional JSONL audit log path."),
    ] = None,
) -> None:
    """Run the event-driven zero-privilege watcher daemon (read-only telemetry + clone verify)."""
    cfg = WatchConfig(
        source=source,
        interval_seconds=interval,
        cooldown_minutes=cooldown_minutes,
        max_concurrent_hunts=max_concurrent,
        max_llm_calls_per_hour=max_llm_calls_per_hour,
        state_db=state_db,
        out_dir=out_dir,
        mode=mode,
        scan_cves=scan_cves,
        max_cycles=1 if once else None,
        wazuh_url=wazuh_url,
        wazuh_token=wazuh_token,
        webhook_url=webhook_url,
        audit_log=audit_log,
    )
    watcher = HiveWardWatcher(cfg)
    results = watcher.run_sync()
    for res in results:
        typer.echo(
            f"cycle={res.cycle_number} id={res.cycle_id} events={res.events_fetched} "
            f"clusters={res.clusters_total} hunts={res.hunts_executed} "
            f"skip_cooldown={res.clusters_skipped_cooldown} "
            f"skip_budget={res.clusters_skipped_budget} "
            f"alerts={res.alerts_dispatched}"
        )


@app.command(name="open-pr")
def open_pr(
    alerts_path: Annotated[
        Path,
        typer.Option("--alerts", help="Path to JSON file containing SocAlertCard list."),
    ],
    alert_id: Annotated[
        str,
        typer.Option("--alert-id", help="Alert ID to compile into a GitOps PR bundle."),
    ],
    repo: Annotated[
        str | None,
        typer.Option("--repo", help="GitHub repository (owner/name) for --execute."),
    ] = None,
    base: Annotated[
        str,
        typer.Option("--base", help="Base branch for the remediation PR."),
    ] = "main",
    execute: Annotated[
        bool,
        typer.Option(
            "--execute/--dry-run",
            help="Write dry-run bundle locally (default) or publish PR to GitHub.",
        ),
    ] = False,
    bundle_out: Annotated[
        Path,
        typer.Option("--bundle-out", help="Directory to write dry-run GitOps bundle files."),
    ] = Path("artifacts/gitops-pr"),
) -> None:
    """Compile a sandbox-verified alert into a Zero-Privilege GitOps PR handoff."""
    if not alerts_path.is_file():
        typer.echo(f"alerts file not found: {alerts_path}", err=True)
        raise typer.Exit(code=1)

    raw = json.loads(alerts_path.read_text(encoding="utf-8"))
    cards = [SocAlertCard.model_validate(item) for item in raw]
    card = next((c for c in cards if c.alert_id == alert_id), None)
    if card is None:
        typer.echo(f"alert_id not found: {alert_id}", err=True)
        raise typer.Exit(code=1)

    try:
        bundle = build_gitops_bundle(card, base_branch=base)
    except GitOpsRefusedError as exc:
        typer.echo(f"open-pr refused: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    publisher = GitHubPRPublisher()
    if not execute:
        manifest_path = publisher.write_dry_run_bundle(bundle, bundle_out)
        typer.echo(f"dry-run bundle written to: {manifest_path}")
        typer.echo(f"branch: {bundle.branch_name}")
        typer.echo(f"playbook: {bundle.playbook_path}")
        typer.echo(f"proof: {bundle.proof_path} (sha256={bundle.proof_sha256})")
        return

    if not repo:
        typer.echo("--repo owner/name is required when using --execute", err=True)
        raise typer.Exit(code=1)
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if not token:
        typer.echo("GITHUB_TOKEN environment variable is required when using --execute", err=True)
        raise typer.Exit(code=1)

    try:
        pr_url = publisher.publish_github_pr(bundle, repo=repo, token=token)
    except httpx.HTTPError as exc:
        typer.echo(f"open-pr GitHub API error: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(f"opened PR: {pr_url}")


if __name__ == "__main__":
    app()
