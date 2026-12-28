"""Event-driven zero-privilege ``hiveward watch`` daemon with cooldowns and LLM budgets."""

from __future__ import annotations

import asyncio
import json
import shutil
import signal
import threading
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

import docker
import structlog
from pydantic import BaseModel, ConfigDict, Field

from hiveward.agents.monitor import MonitorSubagent
from hiveward.runtime.audit import AuditLogger
from hiveward.runtime.docker_hygiene import ZeroResidueDockerContext
from hiveward.runtime.inspector import TargetInspector
from hiveward.runtime.llm_client import build_llm_client
from hiveward.runtime.orchestrator import Orchestrator
from hiveward.runtime.sandbox import SandboxRunner
from hiveward.runtime.telemetry import collect_container_telemetry
from hiveward.runtime.trivy import TrivyScanner
from hiveward.runtime.watch_state import WatchStateStore
from hiveward.runtime.wazuh_mcp import WazuhMCPClient
from hiveward.soc.dispatcher import (
    StructuredJsonDispatcher,
    WebhookDispatcher,
    render_markdown_report,
)
from hiveward.soc.html_report import render_html_report
from hiveward.soc.ocsf import render_ocsf_findings

if TYPE_CHECKING:
    from types import FrameType

    from hiveward.agents.base import LLMClient
    from hiveward.contracts.alerts import SocAlertCard, TelemetryCluster, TelemetryEvent

logger = structlog.get_logger(__name__)


class WatchConfig(BaseModel):
    """Configuration for the zero-privilege ``hiveward watch`` polling daemon."""

    model_config = ConfigDict(extra="forbid")

    source: Literal["docker", "wazuh"] = "docker"
    interval_seconds: float = Field(default=15.0, ge=0.05)
    cooldown_minutes: int = Field(default=30, ge=0)
    max_concurrent_hunts: int = Field(default=2, ge=1, le=4)
    max_llm_calls_per_hour: int = Field(default=30, ge=1)
    state_db: Path = Field(default=Path("state/watch.db"))
    out_dir: Path = Field(default=Path("artifacts/watch"))
    mode: Literal["heuristic", "llm"] = "heuristic"
    scan_cves: bool = False
    max_cycles: int | None = Field(default=None, ge=1)
    wazuh_url: str | None = None
    wazuh_token: str | None = None
    webhook_url: str | None = None
    audit_log: Path | None = None
    enable_sandbox: bool = True
    tail: int = Field(default=500, ge=1)


class WatchCycleResult(BaseModel):
    """Summary metrics produced by a single ``HiveWardWatcher`` cycle."""

    model_config = ConfigDict(extra="forbid")

    cycle_id: str
    cycle_number: int
    events_fetched: int = 0
    clusters_total: int = 0
    clusters_skipped_cooldown: int = 0
    clusters_skipped_budget: int = 0
    hunts_executed: int = 0
    alerts_dispatched: int = 0
    reports_written: list[str] = Field(default_factory=list)


def _extract_cluster_rules_and_cves(cluster: TelemetryCluster) -> tuple[list[str], list[str]]:
    rule_refs: set[str] = set(cluster.flag_ids)
    cve_ids: set[str] = set()
    for ev in cluster.events:
        meta = ev.metadata
        rule_id = meta.get("wazuh_rule_id")
        if rule_id:
            rule_refs.add(str(rule_id))
        subtype = meta.get("event_subtype")
        if subtype:
            rule_refs.add(str(subtype))
        cve_hint = meta.get("cve_hint")
        if cve_hint:
            cve_ids.add(str(cve_hint))
        raw_cves = meta.get("cve_ids")
        if isinstance(raw_cves, list):
            for cve in raw_cves:
                if cve:
                    cve_ids.add(str(cve))
    return sorted(rule_refs), sorted(cve_ids)


class HiveWardWatcher:
    """Stateless-per-incident watcher daemon with cooldown dedup and hourly LLM budget caps."""

    def __init__(
        self,
        config: WatchConfig,
        *,
        state_store: WatchStateStore | None = None,
        wazuh_client: WazuhMCPClient | None = None,
        llm_client: LLMClient | None = None,
        webhook_dispatcher: WebhookDispatcher | None = None,
        audit_logger: AuditLogger | None = None,
    ) -> None:
        self.config = config
        self._owns_state = state_store is None
        self._state = state_store or WatchStateStore(config.state_db)
        self._wazuh_client = wazuh_client
        self._llm_client = llm_client
        self._webhook = webhook_dispatcher or WebhookDispatcher(webhook_url=config.webhook_url)
        self._audit_logger = audit_logger or (
            AuditLogger(config.audit_log) if config.audit_log is not None else None
        )
        self._stop_event = threading.Event()
        self._prev_sigint: Any = None
        self._prev_sigterm: Any = None
        self._signals_installed = False

    def request_stop(self) -> None:
        """Signal the watcher loop to exit gracefully after the current step."""
        self._stop_event.set()

    def _audit(self, event_type: str, payload: dict[str, object], *, run_id: str) -> None:
        if self._audit_logger is not None:
            self._audit_logger.append(event_type, payload, run_id=run_id)

    def _install_signal_handlers(self) -> None:
        if threading.current_thread() is not threading.main_thread():
            return
        self._prev_sigint = signal.getsignal(signal.SIGINT)
        self._prev_sigterm = signal.getsignal(signal.SIGTERM)
        signal.signal(signal.SIGINT, self._handle_signal)
        signal.signal(signal.SIGTERM, self._handle_signal)
        self._signals_installed = True

    def _restore_signal_handlers(self) -> None:
        if not self._signals_installed or threading.current_thread() is not threading.main_thread():
            return
        signal.signal(signal.SIGINT, self._prev_sigint)
        signal.signal(signal.SIGTERM, self._prev_sigterm)
        self._signals_installed = False

    def _handle_signal(self, signum: int, _frame: FrameType | None) -> None:
        logger.info("watch_signal_received", signum=signum)
        self._stop_event.set()

    def _fetch_events(self) -> list[TelemetryEvent]:
        if self.config.source == "wazuh":
            client = self._wazuh_client or WazuhMCPClient(
                base_url=self.config.wazuh_url,
                token=self.config.wazuh_token,
            )
            return client.fetch_alerts()

        docker_client = docker.from_env()
        try:
            return collect_container_telemetry(docker_client, tail=self.config.tail)
        finally:
            docker_client.close()

    def _run_stateless_cluster_hunt(
        self,
        cluster: TelemetryCluster,
        *,
        hunt_run_id: str,
    ) -> list[SocAlertCard]:
        llm_client = self._llm_client or build_llm_client(mode=self.config.mode)
        dispatcher = StructuredJsonDispatcher()
        trivy_scanner = (
            TrivyScanner(enabled=self.config.scan_cves) if self.config.scan_cves else None
        )
        inspector = TargetInspector(trivy_scanner=trivy_scanner)
        sandbox_runner = SandboxRunner(trivy_scanner=trivy_scanner)
        orchestrator = Orchestrator(
            llm_client=llm_client,
            dispatcher=dispatcher,
            audit_logger=self._audit_logger,
            inspector=inspector,
            sandbox_runner=sandbox_runner,
            scan_cves=self.config.scan_cves,
        )
        if self.config.enable_sandbox:
            with ZeroResidueDockerContext(run_id=hunt_run_id) as hygiene:
                return orchestrator.run_remediation_loop_sync(
                    list(cluster.events),
                    enable_sandbox=True,
                    hygiene=hygiene,
                    run_id=hunt_run_id,
                )
        return orchestrator.run_remediation_loop_sync(
            list(cluster.events),
            enable_sandbox=False,
            hygiene=None,
            run_id=hunt_run_id,
        )

    def _write_cycle_outputs(
        self,
        cycle_id: str,
        alerts: list[SocAlertCard],
    ) -> list[str]:
        cycle_dir = self.config.out_dir / cycle_id
        cycle_dir.mkdir(parents=True, exist_ok=True)
        latest_dir = self.config.out_dir / "latest"
        latest_dir.mkdir(parents=True, exist_ok=True)

        alerts_path = cycle_dir / "alerts.json"
        report_md_path = cycle_dir / "report.md"
        report_html_path = cycle_dir / "hiveward-report.html"
        ocsf_path = cycle_dir / "findings.ocsf.json"

        alerts_path.write_text(
            json.dumps([a.model_dump(mode="json") for a in alerts], indent=2) + "\n",
            encoding="utf-8",
        )
        report_md_path.write_text(render_markdown_report(alerts), encoding="utf-8")

        audit_entries: list[dict[str, object]] = []
        if self.config.audit_log is not None and self.config.audit_log.is_file():
            for line in self.config.audit_log.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                entry: dict[str, object] = json.loads(line)
                audit_entries.append(entry)

        report_html_path.write_text(
            render_html_report(alerts, audit_entries=audit_entries or None),
            encoding="utf-8",
        )
        ocsf_path.write_text(
            json.dumps(render_ocsf_findings(alerts), indent=2) + "\n",
            encoding="utf-8",
        )

        written: list[str] = []
        for path in (alerts_path, report_md_path, report_html_path, ocsf_path):
            shutil.copy2(path, latest_dir / path.name)
            written.append(str(path))
        return written

    async def run_cycle(self, cycle_number: int = 1) -> WatchCycleResult:
        """Execute a single read-only poll -> dedup -> budget -> stateless-hunt cycle."""
        ts = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        cycle_id = f"watch-{ts}-{uuid.uuid4().hex[:6]}"
        result = WatchCycleResult(cycle_id=cycle_id, cycle_number=cycle_number)

        events = self._fetch_events()
        result.events_fetched = len(events)

        clusters = MonitorSubagent().run(events)
        result.clusters_total = len(clusters)

        cooldown_seconds = self.config.cooldown_minutes * 60
        eligible: list[tuple[TelemetryCluster, str]] = []
        for cluster in clusters:
            rules, cves = _extract_cluster_rules_and_cves(cluster)
            fp = self._state.compute_fingerprint(cluster.target_id, cluster.category, rules, cves)
            if self._state.is_on_cooldown(fp, cooldown_seconds):
                result.clusters_skipped_cooldown += 1
                self._audit(
                    "watch_cluster_skipped_cooldown",
                    {
                        "cycle_id": cycle_id,
                        "target_id": cluster.target_id,
                        "category": cluster.category,
                        "fingerprint": fp,
                    },
                    run_id=cycle_id,
                )
                continue
            eligible.append((cluster, fp))

        semaphore = asyncio.Semaphore(self.config.max_concurrent_hunts)
        cycle_alerts: list[SocAlertCard] = []

        async def _process_cluster(
            cluster: TelemetryCluster,
            fingerprint: str,
        ) -> list[SocAlertCard]:
            if self._stop_event.is_set():
                return []
            if not self._state.can_consume_budget(self.config.max_llm_calls_per_hour):
                result.clusters_skipped_budget += 1
                self._audit(
                    "watch_cluster_skipped_budget",
                    {
                        "cycle_id": cycle_id,
                        "target_id": cluster.target_id,
                        "category": cluster.category,
                        "fingerprint": fingerprint,
                        "max_llm_calls_per_hour": self.config.max_llm_calls_per_hour,
                    },
                    run_id=cycle_id,
                )
                return []

            hunt_run_id = f"{cycle_id}-{uuid.uuid4().hex[:6]}"
            async with semaphore:
                if self._stop_event.is_set():
                    return []
                alerts = await asyncio.to_thread(
                    self._run_stateless_cluster_hunt,
                    cluster,
                    hunt_run_id=hunt_run_id,
                )
                result.hunts_executed += 1
                self._state.record_budget_use(hunt_run_id, count=1)
                first_alert_id = alerts[0].alert_id if alerts else "none"
                self._state.record_trigger(fingerprint, cluster.target_id, first_alert_id)
                return alerts

        for cluster, fp in eligible:
            produced = await _process_cluster(cluster, fp)
            cycle_alerts.extend(produced)

        for alert in cycle_alerts:
            if self._webhook.enabled:
                self._webhook.dispatch(alert)
            result.alerts_dispatched += 1

        if cycle_alerts:
            result.reports_written = self._write_cycle_outputs(cycle_id, cycle_alerts)

        self._audit(
            "watch_cycle_finished",
            result.model_dump(mode="json"),
            run_id=cycle_id,
        )
        return result

    async def run(self) -> list[WatchCycleResult]:
        """Run the watch loop until ``max_cycles`` is reached or SIGINT/SIGTERM arrives."""
        self._install_signal_handlers()
        results: list[WatchCycleResult] = []
        cycle_number = 0
        try:
            while not self._stop_event.is_set():
                cycle_number += 1
                cycle_res = await self.run_cycle(cycle_number=cycle_number)
                results.append(cycle_res)
                if self.config.max_cycles is not None and cycle_number >= self.config.max_cycles:
                    break
                if self._stop_event.wait(timeout=self.config.interval_seconds):
                    break
        finally:
            self._restore_signal_handlers()
            if self._owns_state:
                self._state.close()
        return results

    def run_sync(self) -> list[WatchCycleResult]:
        """Synchronous convenience wrapper around ``run``."""
        return asyncio.run(self.run())
