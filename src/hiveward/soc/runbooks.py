"""Pure generic compiler converting verified 5-Primitive plans to Ansible & sudo runbooks."""

from __future__ import annotations

import shlex
from typing import TYPE_CHECKING, Any

import yaml
from pydantic import BaseModel, ConfigDict, Field

from hiveward.contracts.remediation import (
    ConfigReplaceAction,
    FilePermissionsAction,
    PackageUpgradeAction,
    PatchProposal,
    ServiceReloadAction,
    SysctlSetAction,
)

if TYPE_CHECKING:
    from hiveward.contracts.alerts import SocAlertCard


class OperatorRunbook(BaseModel):
    """Human-executed, copy-pasteable host remediation runbook compiled from primitives."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    title: str
    backup_cmd: str
    apply_cmd: str
    validate_and_reload_cmd: str
    verify_cmd: str
    rollback_cmd: str
    ansible_check_cmd: str
    ansible_apply_cmd: str
    notes: list[str] = Field(default_factory=list)


def _validator_cmd(validator: str) -> str | None:
    if validator == "sshd":
        return "sshd -t"
    if validator == "httpd":
        return "httpd -t"
    if validator == "nginx":
        return "nginx -t"
    return None


def _reload_cmd(action: ServiceReloadAction) -> str:
    svc = shlex.quote(action.service)
    if action.service == "sshd":
        if action.strategy == "restart":
            return f"sudo systemctl restart {svc}"
        return f'sudo systemctl reload {svc} || sudo kill -HUP "$(pidof {svc})"'
    if action.service == "httpd":
        if action.strategy == "restart":
            return "sudo apachectl -k restart"
        return "sudo apachectl -k graceful"
    if action.service == "nginx":
        if action.strategy == "restart":
            return f"sudo systemctl restart {svc}"
        return "sudo nginx -s reload"
    return f"sudo systemctl reload {svc} || sudo systemctl restart {svc}"


def compile_ansible_playbook(proposal: PatchProposal) -> str:
    """Compile any 5-Primitive PatchProposal into a clean, valid Ansible YAML playbook."""
    tasks: list[dict[str, Any]] = []
    for action in proposal.actions:
        if isinstance(action, ConfigReplaceAction):
            task_args: dict[str, Any] = {
                "path": action.path,
                "regexp": action.search_block,
                "replace": action.replace_block,
            }
            val_cmd = _validator_cmd(action.validator)
            if val_cmd is not None:
                task_args["validate"] = (
                    f"{val_cmd} -f %s" if action.validator == "sshd" else val_cmd
                )
            tasks.append({"name": action.description, "ansible.builtin.replace": task_args})
        elif isinstance(action, PackageUpgradeAction):
            tasks.append(
                {
                    "name": action.description,
                    "ansible.builtin.package": {
                        "name": action.packages,
                        "state": "latest",
                    },
                }
            )
        elif isinstance(action, FilePermissionsAction):
            file_args: dict[str, Any] = {"path": action.path, "mode": action.mode}
            if action.owner:
                file_args["owner"] = action.owner.split(":", 1)[0]
                if ":" in action.owner:
                    file_args["group"] = action.owner.split(":", 1)[1]
            tasks.append({"name": action.description, "ansible.builtin.file": file_args})
        elif isinstance(action, SysctlSetAction):
            tasks.append(
                {
                    "name": action.description,
                    "ansible.posix.sysctl": {
                        "name": action.key,
                        "value": action.value,
                        "state": "present",
                        "reload": True,
                    },
                }
            )
        elif isinstance(action, ServiceReloadAction):
            state = "restarted" if action.strategy == "restart" else "reloaded"
            tasks.append(
                {
                    "name": action.description,
                    "ansible.builtin.service": {"name": action.service, "state": state},
                }
            )

    playbook = [
        {
            "name": f"HiveWard remediation {proposal.proposal_id} for {proposal.target_id}",
            "hosts": proposal.target_id,
            "become": True,
            "tasks": tasks,
        }
    ]
    return yaml.safe_dump(playbook, sort_keys=False)


def build_operator_runbook(card: SocAlertCard) -> OperatorRunbook | None:
    """Compile any sandbox-verified PatchProposal into copy-pasteable ``sudo`` + Ansible steps."""
    if (
        card.quarantine_enforced
        or card.remediation_status != "sandbox_verified"
        or card.patch_proposal is None
    ):
        return None

    proposal = card.patch_proposal
    backup_cmds: list[str] = []
    apply_cmds: list[str] = []
    validate_cmds: list[str] = []
    rollback_cmds: list[str] = []
    verify_cmds: list[str] = []

    for action in proposal.actions:
        if isinstance(action, ConfigReplaceAction):
            q_path = shlex.quote(action.path)
            q_search = shlex.quote(action.search_block)
            q_replace = shlex.quote(action.replace_block)
            backup_cmds.append(
                f"sudo cp -a {q_path} {q_path}.bak.$(date -u +%Y%m%dT%H%M%SZ) && "
                f"sudo sha256sum {q_path}"
            )
            apply_cmds.append(
                "sudo python3 -c "
                + shlex.quote(
                    f"from pathlib import Path; p=Path({action.path!r}); "
                    f"s=p.read_text(); "
                    f"assert {action.search_block!r} in s, 'search_block missing'; "
                    f"p.write_text(s.replace({action.search_block!r}, {action.replace_block!r}, 1))"
                )
            )
            rollback_cmds.append(f"sudo cp -a {q_path}.bak.<TIMESTAMP> {q_path}")
            val = _validator_cmd(action.validator)
            if val is not None:
                validate_cmds.append(f"sudo {val}")
            verify_cmds.append(
                f"# Confirm patched config contains replacement (replacing {q_search}):\n"
                f"sudo grep -F {q_replace} {q_path}"
            )
        elif isinstance(action, PackageUpgradeAction):
            q_pkgs = " ".join(shlex.quote(p) for p in action.packages)
            if action.manager == "apk":
                apply_cmds.append(f"sudo apk upgrade --no-cache {q_pkgs}")
            elif action.manager == "apt":
                apply_cmds.append(
                    f"sudo apt-get update && sudo apt-get install --only-upgrade -y {q_pkgs}"
                )
            else:
                apply_cmds.append(f"sudo dnf upgrade -y {q_pkgs}")
            verify_cmds.append(f"# Confirm upgraded package versions: {q_pkgs}")
        elif isinstance(action, FilePermissionsAction):
            q_path = shlex.quote(action.path)
            q_mode = shlex.quote(action.mode)
            apply_cmds.append(f"sudo chmod {q_mode} {q_path}")
            if action.owner:
                apply_cmds.append(f"sudo chown {shlex.quote(action.owner)} {q_path}")
            verify_cmds.append(f"sudo stat -c '%a %U:%G %n' {q_path}")
        elif isinstance(action, SysctlSetAction):
            q_kv = shlex.quote(f"{action.key}={action.value}")
            apply_cmds.append(f"sudo sysctl -w {q_kv}")
            verify_cmds.append(f"sudo sysctl {shlex.quote(action.key)}")
        elif isinstance(action, ServiceReloadAction):
            validate_cmds.append(_reload_cmd(action))
            rollback_cmds.append(_reload_cmd(action))

    playbook_name = shlex.quote(f"hiveward-{proposal.proposal_id}.yml")
    return OperatorRunbook(
        title=f"Operator Remediation Runbook ({card.finding.target_id})",
        backup_cmd="\n".join(backup_cmds) or "# No file backup required for these primitives.",
        apply_cmd="\n".join(apply_cmds) or "# No direct apply command generated.",
        validate_and_reload_cmd=" && ".join(validate_cmds) or "# No reload required.",
        verify_cmd="\n".join(verify_cmds)
        or "# Verify target listening ports and healthcheck remain healthy.",
        rollback_cmd=" && ".join(rollback_cmds)
        or "# Restore previous container image or snapshot if rollback is needed.",
        ansible_check_cmd=(
            f"ansible-playbook -i <inventory> {playbook_name} --check --diff --become"
        ),
        ansible_apply_cmd=f"ansible-playbook -i <inventory> {playbook_name} --become",
        notes=[
            "Review the sandbox proof and unified diff before executing on any live host.",
            "Keep an active operator session open when reloading remote access services.",
        ],
    )
