"""Zero-Privilege GitOps PR handoff compiler and GitHub Contents/PR publisher."""

from __future__ import annotations

import base64
import json
import re
from typing import TYPE_CHECKING

import httpx
from pydantic import BaseModel, ConfigDict, Field

from hiveward.contracts.remediation import compute_proof_sha256
from hiveward.soc.runbooks import build_operator_runbook, compile_ansible_playbook

if TYPE_CHECKING:
    from pathlib import Path

    from hiveward.contracts.alerts import SocAlertCard

_SLUG_RE = re.compile(r"[^a-z0-9-]+")


class GitOpsRefusedError(ValueError):
    """Raised when a SocAlertCard fails Zero-Privilege preconditions for GitOps PR handoff."""


class GitOpsBundle(BaseModel):
    """Immutable, human-reviewable remediation PR bundle compiled from a verified proof."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    alert_id: str = Field(..., min_length=1, max_length=128)
    proposal_id: str = Field(..., min_length=1, max_length=128)
    target_id: str = Field(..., min_length=1, max_length=128)
    branch_name: str = Field(..., min_length=1, max_length=180)
    base_branch: str = Field(default="main", min_length=1, max_length=128)
    playbook_path: str = Field(..., min_length=1, max_length=256)
    playbook_yaml: str = Field(..., min_length=1)
    proof_path: str = Field(..., min_length=1, max_length=256)
    proof_json: str = Field(..., min_length=1)
    proof_sha256: str = Field(..., pattern=r"^[a-fA-F0-9]{64}$")
    commit_message: str = Field(..., min_length=1, max_length=256)
    pr_title: str = Field(..., min_length=1, max_length=256)
    pr_body_markdown: str = Field(..., min_length=1)


def _slugify(value: str) -> str:
    lowered = value.strip().lower().replace("_", "-")
    cleaned = _SLUG_RE.sub("-", lowered).strip("-")
    return cleaned or "target"


def build_gitops_bundle(card: SocAlertCard, *, base_branch: str = "main") -> GitOpsBundle:
    """Compile a sandbox-verified SocAlertCard into a deterministic GitOps PR bundle."""
    if card.quarantine_enforced:
        raise GitOpsRefusedError(
            f"Refusing GitOps handoff for quarantined alert '{card.alert_id}' (AML.T0051)."
        )
    if card.remediation_status != "sandbox_verified":
        raise GitOpsRefusedError(
            f"Refusing GitOps handoff for alert '{card.alert_id}' "
            f"with status '{card.remediation_status}' (must be 'sandbox_verified')."
        )
    if card.patch_proposal is None or card.sandbox_proof is None:
        raise GitOpsRefusedError(
            f"Refusing GitOps handoff for alert '{card.alert_id}': "
            "missing patch_proposal or sandbox_proof."
        )
    if not card.sandbox_proof.verified:
        raise GitOpsRefusedError(
            f"Refusing GitOps handoff for alert '{card.alert_id}': sandbox proof is not verified."
        )

    proposal = card.patch_proposal
    proof = card.sandbox_proof
    target_slug = _slugify(card.finding.target_id)
    prop_slug = _slugify(proposal.proposal_id)
    short_id = prop_slug[-8:] if len(prop_slug) > 8 else prop_slug

    branch_name = f"hiveward/remediate-{target_slug}-{short_id}"
    playbook_path = f"remediations/{target_slug}/{proposal.proposal_id}.yml"
    proof_path = f"remediations/{target_slug}/{proposal.proposal_id}.proof.json"

    playbook_yaml = proposal.ansible_playbook_yaml or compile_ansible_playbook(proposal)
    proof_json = json.dumps(proof.model_dump(mode="json"), indent=2, sort_keys=True) + "\n"
    proof_sha256 = compute_proof_sha256(proof)

    ids = ", ".join(card.mitre_attack_ids + card.cve_ids) or "none"
    sec = "PASS" if proof.security_check_passed else "FAIL"
    avail = "PASS" if proof.availability_check_passed else "FAIL"

    body_lines: list[str] = [
        f"## HiveWard Verified Remediation: {card.finding.title}",
        "",
        "> **Zero-Privilege Notice:** HiveWard NEVER modifies live hosts or containers. "
        "This Pull Request was generated from a read-only clone verification run and "
        "**requires human review and approval before merge/apply**.",
        "",
        "### Finding Summary",
        f"- **Alert ID:** `{card.alert_id}`",
        f"- **Target:** `{card.finding.target_id}`",
        f"- **Severity:** `{card.finding.severity.value.upper()}`",
        f"- **ATT&CK / CVE:** `{ids}`",
        f"- **Summary:** {card.summary}",
        "",
        "### Dual Verification Gate Proof",
        f"- **Security Gate:** `{sec}` — {proof.security_check_detail}",
        f"- **Availability Gate:** `{avail}` — {proof.availability_check_detail}",
        f"- **Attempts Used:** `{proof.attempts_used}`",
        f"- **Sandbox Cleaned:** `{proof.sandbox_cleaned}`",
        f"- **Proof SHA-256:** `{proof_sha256}`",
    ]

    if proof.fixed_cve_ids or proof.introduced_cve_ids:
        body_lines.extend(
            [
                "",
                "### CVE Delta",
                f"- **Fixed CVEs ({len(proof.fixed_cve_ids)}):** "
                + (", ".join(f"`{c}`" for c in proof.fixed_cve_ids) or "none"),
                f"- **Introduced CVEs ({len(proof.introduced_cve_ids)}):** "
                + (", ".join(f"`{c}`" for c in proof.introduced_cve_ids) or "none"),
            ]
        )

    if proposal.config_diff:
        body_lines.extend(
            [
                "",
                "### Verified Config Diff",
                "```diff",
                proposal.config_diff.rstrip(),
                "```",
            ]
        )

    runbook = build_operator_runbook(card)
    if runbook is not None:
        body_lines.extend(
            [
                "",
                "### Operator Runbook (Apply Manually After Approval)",
                "```bash",
                "# 1. Backup",
                runbook.backup_cmd,
                "",
                "# 2. Apply",
                runbook.apply_cmd,
                "",
                "# 3. Validate & Reload",
                runbook.validate_and_reload_cmd,
                "",
                "# 4. Ansible Alternative",
                runbook.ansible_check_cmd,
                runbook.ansible_apply_cmd,
                "```",
            ]
        )

    commit_message = (
        f"chore(remediation): add verified playbook for {card.finding.target_id} "
        f"({proposal.proposal_id})"
    )
    pr_title = f"[HiveWard] Remediate {card.finding.target_id}: {card.finding.title}"[:256]

    return GitOpsBundle(
        alert_id=card.alert_id,
        proposal_id=proposal.proposal_id,
        target_id=card.finding.target_id,
        branch_name=branch_name,
        base_branch=base_branch,
        playbook_path=playbook_path,
        playbook_yaml=playbook_yaml,
        proof_path=proof_path,
        proof_json=proof_json,
        proof_sha256=proof_sha256,
        commit_message=commit_message,
        pr_title=pr_title,
        pr_body_markdown="\n".join(body_lines) + "\n",
    )


class GitHubPRPublisher:
    """Writes dry-run GitOps bundles locally or publishes a human-reviewed PR via GitHub API."""

    def __init__(
        self,
        *,
        timeout_seconds: float = 30.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._timeout_seconds = timeout_seconds
        self._transport = transport

    def write_dry_run_bundle(self, bundle: GitOpsBundle, out_dir: Path) -> Path:
        """Write playbook, proof JSON, PR body Markdown, and manifest JSON without network I/O."""
        out_dir.mkdir(parents=True, exist_ok=True)
        playbook_file = out_dir / bundle.playbook_path
        proof_file = out_dir / bundle.proof_path
        playbook_file.parent.mkdir(parents=True, exist_ok=True)
        proof_file.parent.mkdir(parents=True, exist_ok=True)

        playbook_file.write_text(bundle.playbook_yaml, encoding="utf-8")
        proof_file.write_text(bundle.proof_json, encoding="utf-8")
        (out_dir / "pr_body.md").write_text(bundle.pr_body_markdown, encoding="utf-8")
        bundle_path = out_dir / "bundle.json"
        bundle_path.write_text(bundle.model_dump_json(indent=2) + "\n", encoding="utf-8")
        return bundle_path

    def publish_github_pr(
        self,
        bundle: GitOpsBundle,
        *,
        repo: str,
        token: str,
        api_base: str = "https://api.github.com",
    ) -> str:
        """Create branch, commit playbook + proof via Contents API, and open a GitHub PR."""
        base = api_base.rstrip("/")
        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        with httpx.Client(timeout=self._timeout_seconds, transport=self._transport) as client:
            # 1. Resolve base branch SHA.
            ref_resp = client.get(
                f"{base}/repos/{repo}/git/ref/heads/{bundle.base_branch}",
                headers=headers,
            )
            ref_resp.raise_for_status()
            base_sha = str(ref_resp.json()["object"]["sha"])

            # 2. Create remediation branch ref.
            create_ref_resp = client.post(
                f"{base}/repos/{repo}/git/refs",
                headers=headers,
                json={"ref": f"refs/heads/{bundle.branch_name}", "sha": base_sha},
            )
            create_ref_resp.raise_for_status()

            # 3. Commit playbook and proof files via Contents API.
            for file_path, content in (
                (bundle.playbook_path, bundle.playbook_yaml),
                (bundle.proof_path, bundle.proof_json),
            ):
                encoded = base64.b64encode(content.encode("utf-8")).decode("ascii")
                put_resp = client.put(
                    f"{base}/repos/{repo}/contents/{file_path}",
                    headers=headers,
                    json={
                        "message": bundle.commit_message,
                        "content": encoded,
                        "branch": bundle.branch_name,
                    },
                )
                put_resp.raise_for_status()

            # 4. Open Pull Request for human review.
            pr_resp = client.post(
                f"{base}/repos/{repo}/pulls",
                headers=headers,
                json={
                    "title": bundle.pr_title,
                    "head": bundle.branch_name,
                    "base": bundle.base_branch,
                    "body": bundle.pr_body_markdown,
                },
            )
            pr_resp.raise_for_status()
            return str(pr_resp.json()["html_url"])
