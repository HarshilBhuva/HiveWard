"""Human-approved live remediation and SHA-256-verified rollback manager."""

from __future__ import annotations

import hashlib
import time
import uuid
from pathlib import Path
from typing import TYPE_CHECKING, Any

import structlog
from docker.errors import APIError, DockerException, NotFound

from hiveward.contracts.remediation import (
    ApplyRecord,
    ApprovalDecision,
    RollbackRecord,
    compute_proof_sha256,
)
from hiveward.policy.gatekeeper import Gatekeeper
from hiveward.runtime.sandbox import (
    DEFAULT_KEYS_VOLUME,
    DEFAULT_LAB_NETWORK,
    DEFAULT_PROBE_IMAGE,
    _parse_probe_json,
    _read_file_from_container,
    _write_file_to_container,
    apply_apache_root_restriction,
    apply_sshd_hardening,
)

if TYPE_CHECKING:
    from hiveward.contracts.alerts import SocAlertCard
    from hiveward.runtime.audit import AuditLogger
    from hiveward.runtime.docker_hygiene import ZeroResidueDockerContext

logger = structlog.get_logger(__name__)

_CONFIG_PATHS: dict[str, str] = {
    "sshd_harden_config": "/etc/ssh/sshd_config",
    "apache_restrict_root_directory": "/usr/local/apache2/conf/httpd.conf",
}


class RemediationDeniedError(PermissionError):
    """Raised when a live remediation fails policy or approval preconditions."""


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _reload_daemon(container: Any, action_kind: str) -> None:
    if action_kind == "sshd_harden_config":
        syntax = container.exec_run(["sshd", "-t"])
        if syntax.exit_code != 0:
            raise RuntimeError(f"sshd -t failed: {syntax.output!r}")
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            pid_res = container.exec_run(["pidof", "sshd"])
            pids = pid_res.output.decode("utf-8", errors="replace").split()
            if pid_res.exit_code == 0 and pids:
                reload_res = container.exec_run(["kill", "-HUP", pids[0]])
                if reload_res.exit_code == 0:
                    return
            time.sleep(0.3)
        raise RuntimeError("sshd reload failed: sshd process not ready")

    if action_kind == "apache_restrict_root_directory":
        syntax = container.exec_run(["httpd", "-t"])
        if syntax.exit_code != 0:
            raise RuntimeError(f"httpd -t failed: {syntax.output!r}")
        reload_res = container.exec_run(["apachectl", "-k", "graceful"])
        if reload_res.exit_code != 0:
            raise RuntimeError(f"apachectl graceful failed: {reload_res.output!r}")
        return

    raise RemediationDeniedError(f"Unsupported live action kind '{action_kind}'.")


def _probe_mode_for_action(action_kind: str) -> str:
    if action_kind == "sshd_harden_config":
        return "verify-ssh"
    if action_kind == "apache_restrict_root_directory":
        return "verify-web"
    raise RemediationDeniedError(f"No probe mode registered for action kind '{action_kind}'.")


def _probe_mode_for_target(target_name: str) -> str:
    if "ssh" in target_name.lower():
        return "verify-ssh"
    if "web" in target_name.lower() or "apache" in target_name.lower():
        return "verify-web"
    raise RemediationDeniedError(f"Cannot infer probe mode for target '{target_name}'.")


def _config_path_for_target(target_name: str) -> str:
    if "ssh" in target_name.lower():
        return _CONFIG_PATHS["sshd_harden_config"]
    if "web" in target_name.lower() or "apache" in target_name.lower():
        return _CONFIG_PATHS["apache_restrict_root_directory"]
    raise RemediationDeniedError(f"Cannot infer config path for target '{target_name}'.")


def _action_kind_for_target(target_name: str) -> str:
    if "ssh" in target_name.lower():
        return "sshd_harden_config"
    if "web" in target_name.lower() or "apache" in target_name.lower():
        return "apache_restrict_root_directory"
    raise RemediationDeniedError(f"Cannot infer action kind for target '{target_name}'.")


class Remediator:
    """Applies human-approved patches to live lab targets with automatic rollback."""

    def __init__(
        self,
        *,
        gatekeeper: Gatekeeper | None = None,
        audit_logger: AuditLogger | None = None,
        network_name: str = DEFAULT_LAB_NETWORK,
        keys_volume: str = DEFAULT_KEYS_VOLUME,
        probe_image: str = DEFAULT_PROBE_IMAGE,
        probe_timeout: int = 120,
    ) -> None:
        self._gatekeeper = gatekeeper or Gatekeeper()
        self._audit_logger = audit_logger
        self._network_name = network_name
        self._keys_volume = keys_volume
        self._probe_image = probe_image
        self._probe_timeout = probe_timeout

    def _audit(self, event_type: str, payload: dict[str, object], *, run_id: str) -> None:
        if self._audit_logger is not None:
            self._audit_logger.append(event_type, payload, run_id=run_id)

    def _run_probe(
        self,
        *,
        hygiene: ZeroResidueDockerContext,
        target_name: str,
        probe_mode: str,
    ) -> tuple[bool, bool, str]:
        client = hygiene.docker_client
        probe_name = f"hiveward-live-probe-{uuid.uuid4().hex[:8]}"
        volumes: dict[str, dict[str, str]] = {}
        if probe_mode == "verify-ssh":
            volumes[self._keys_volume] = {"bind": "/run/hiveward-keys", "mode": "ro"}

        probe_container: Any = None
        try:
            probe_container = client.containers.create(
                self._probe_image,
                command=["--mode", probe_mode, "--host", target_name],
                name=probe_name,
                network=self._network_name,
                volumes=volumes or None,
                mem_limit="256m",
                labels=hygiene.labels({"hiveward.component": "live-probe"}),
            )
            probe_container.start()
            probe_container.wait(timeout=self._probe_timeout)
            raw_logs = probe_container.logs(stdout=True, stderr=True).decode(
                "utf-8", errors="replace"
            )
            parsed = _parse_probe_json(raw_logs)
            sec_ok = bool(parsed.get("security_check_passed", False))
            avail_ok = bool(parsed.get("availability_check_passed", False))
            detail = (
                f"security={parsed.get('security_detail', '')} | "
                f"availability={parsed.get('availability_detail', '')}"
            )
            return sec_ok, avail_ok, detail[:2_048]
        finally:
            if probe_container is not None:
                try:
                    probe_container.remove(force=True, v=True)
                except (NotFound, APIError, DockerException) as exc:
                    logger.warning("live_probe_remove_failed", name=probe_name, error=str(exc))

    def _validate_preconditions(self, card: SocAlertCard, decision: ApprovalDecision) -> None:
        if not decision.approved:
            raise RemediationDeniedError("ApprovalDecision.approved is False.")
        if card.quarantine_enforced:
            raise RemediationDeniedError(
                f"Alert '{card.alert_id}' is quarantined; live apply is forbidden."
            )
        if card.remediation_status != "sandbox_verified":
            raise RemediationDeniedError(
                f"Alert '{card.alert_id}' status is '{card.remediation_status}', "
                "expected 'sandbox_verified'."
            )
        if card.patch_proposal is None or card.sandbox_proof is None:
            raise RemediationDeniedError("Alert card is missing patch_proposal or sandbox_proof.")
        if not card.sandbox_proof.verified:
            raise RemediationDeniedError("SandboxProof.verified is not True.")
        expected_sha = compute_proof_sha256(card.sandbox_proof)
        if decision.sandbox_proof_sha256 != expected_sha:
            raise RemediationDeniedError(
                "ApprovalDecision.sandbox_proof_sha256 does not match SandboxProof digest."
            )
        if decision.proposal_id != card.patch_proposal.proposal_id:
            raise RemediationDeniedError(
                "ApprovalDecision.proposal_id does not match card.patch_proposal.proposal_id."
            )
        gk_decision = self._gatekeeper.validate_patch_proposal(card.patch_proposal)
        if not gk_decision.allowed:
            raise RemediationDeniedError(
                f"Gatekeeper denied proposal '{card.patch_proposal.proposal_id}': "
                f"{gk_decision.reasons}"
            )

    def apply_approved_card(
        self,
        card: SocAlertCard,
        decision: ApprovalDecision,
        backup_dir: Path,
        hygiene: ZeroResidueDockerContext,
    ) -> ApplyRecord:
        """Apply an explicitly approved, sandbox-verified patch to a live lab target."""
        self._validate_preconditions(card, decision)
        assert card.patch_proposal is not None
        proposal = card.patch_proposal
        action = proposal.actions[0]
        target_name = proposal.target_name
        run_id = hygiene.run_id

        self._audit(
            "approval_verified",
            {
                "alert_id": card.alert_id,
                "proposal_id": proposal.proposal_id,
                "approver": decision.approver,
                "reason": decision.reason,
                "sandbox_proof_sha256": decision.sandbox_proof_sha256,
            },
            run_id=run_id,
        )

        client = hygiene.docker_client
        target_container = client.containers.get(target_name)
        original_content = _read_file_from_container(target_container, action.target_path)
        pre_sha = _sha256_text(original_content)

        backup_dir.mkdir(parents=True, exist_ok=True)
        backup_path = backup_dir / f"{target_name}-{proposal.proposal_id}.bak"
        backup_path.write_text(original_content, encoding="utf-8")
        self._audit(
            "backup_created",
            {
                "target_name": target_name,
                "backup_path": str(backup_path),
                "pre_apply_config_sha256": pre_sha,
            },
            run_id=run_id,
        )

        auto_rolled_back = False
        sec_ok = False
        avail_ok = False
        post_sha = pre_sha
        detail = ""

        try:
            if action.kind == "sshd_harden_config":
                directives = action.parameters or {
                    "PermitRootLogin": "no",
                    "PasswordAuthentication": "no",
                    "MaxAuthTries": "3",
                    "PerSourcePenalties": "yes",
                }
                updated_content, _diff = apply_sshd_hardening(original_content, directives)
            elif action.kind == "apache_restrict_root_directory":
                updated_content, _diff = apply_apache_root_restriction(original_content)
            else:
                raise RemediationDeniedError(f"Unsupported live action kind '{action.kind}'.")

            _write_file_to_container(target_container, action.target_path, updated_content)
            post_sha = _sha256_text(updated_content)
            _reload_daemon(target_container, action.kind)
            self._audit(
                "live_applied",
                {
                    "target_name": target_name,
                    "proposal_id": proposal.proposal_id,
                    "post_apply_config_sha256": post_sha,
                },
                run_id=run_id,
            )

            probe_mode = _probe_mode_for_action(action.kind)
            sec_ok, avail_ok, detail = self._run_probe(
                hygiene=hygiene,
                target_name=target_name,
                probe_mode=probe_mode,
            )
            if not avail_ok or not sec_ok:
                raise RuntimeError(f"Post-apply verification failed: {detail}")

            self._audit(
                "post_apply_verified",
                {
                    "target_name": target_name,
                    "proposal_id": proposal.proposal_id,
                    "security_passed": sec_ok,
                    "availability_passed": avail_ok,
                },
                run_id=run_id,
            )
            return ApplyRecord(
                alert_id=card.alert_id,
                proposal_id=proposal.proposal_id,
                target_name=target_name,
                action_kind=action.kind,
                pre_apply_config_sha256=pre_sha,
                post_apply_config_sha256=post_sha,
                backup_path=str(backup_path),
                post_apply_security_passed=sec_ok,
                post_apply_availability_passed=avail_ok,
                applied=True,
                auto_rolled_back=False,
                detail=detail,
            )
        except Exception as exc:
            # Automatic rollback restoring exact backup bytes.
            _write_file_to_container(target_container, action.target_path, original_content)
            restored_bytes = _read_file_from_container(target_container, action.target_path)
            restored_sha = _sha256_text(restored_bytes)
            try:
                _reload_daemon(target_container, action.kind)
            except Exception as reload_exc:
                logger.warning("auto_rollback_reload_failed", error=str(reload_exc))
            auto_rolled_back = restored_sha == pre_sha
            detail = f"Auto-rolled back after error: {exc}"[:2_048]
            self._audit(
                "auto_rollback",
                {
                    "target_name": target_name,
                    "proposal_id": proposal.proposal_id,
                    "restored_sha256": restored_sha,
                    "matches_pre_apply": auto_rolled_back,
                    "error": str(exc),
                },
                run_id=run_id,
            )
            return ApplyRecord(
                alert_id=card.alert_id,
                proposal_id=proposal.proposal_id,
                target_name=target_name,
                action_kind=action.kind,
                pre_apply_config_sha256=pre_sha,
                post_apply_config_sha256=restored_sha,
                backup_path=str(backup_path),
                post_apply_security_passed=sec_ok,
                post_apply_availability_passed=avail_ok,
                applied=False,
                auto_rolled_back=auto_rolled_back,
                detail=detail,
            )

    def rollback_target(
        self,
        record: ApplyRecord,
        hygiene: ZeroResidueDockerContext,
    ) -> RollbackRecord:
        """Restore the exact pre-apply backup and verify SHA-256 and service availability."""
        backup_file = Path(record.backup_path)
        if not backup_file.is_file():
            raise FileNotFoundError(f"Backup file not found: {backup_file}")

        backup_content = backup_file.read_text(encoding="utf-8")
        backup_sha = _sha256_text(backup_content)
        if backup_sha != record.pre_apply_config_sha256:
            raise RemediationDeniedError(
                "Backup file SHA-256 does not match ApplyRecord.pre_apply_config_sha256."
            )

        target_name = record.target_name
        config_path = _CONFIG_PATHS.get(record.action_kind) or _config_path_for_target(target_name)
        action_kind = record.action_kind or _action_kind_for_target(target_name)
        probe_mode = _probe_mode_for_target(target_name)

        client = hygiene.docker_client
        target_container = client.containers.get(target_name)
        _write_file_to_container(target_container, config_path, backup_content)
        restored = _read_file_from_container(target_container, config_path)
        restored_sha = _sha256_text(restored)
        matches = restored_sha == record.pre_apply_config_sha256

        _reload_daemon(target_container, action_kind)
        _sec_ok, avail_ok, detail = self._run_probe(
            hygiene=hygiene,
            target_name=target_name,
            probe_mode=probe_mode,
        )
        rolled_back = matches and avail_ok
        self._audit(
            "manual_rollback",
            {
                "target_name": target_name,
                "restored_config_sha256": restored_sha,
                "matches_pre_apply": matches,
                "availability_check_passed": avail_ok,
                "rolled_back": rolled_back,
            },
            run_id=hygiene.run_id,
        )
        return RollbackRecord(
            target_name=target_name,
            restored_config_sha256=restored_sha,
            matches_pre_apply=matches,
            availability_check_passed=avail_ok,
            rolled_back=rolled_back,
            detail=detail,
        )
