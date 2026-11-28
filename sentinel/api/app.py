"""FastAPI application exposing all 3 entry points into the single SentinelAgent."""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from sentinel.factory import SentinelRuntime, create_sentinel_runtime
from sentinel.models.domain import (
    ApprovalStatus,
    EventSource,
    SecurityEvent,
    utc_now,
)

app = FastAPI(
    title="Sentinel AI — Autonomous AI Security Engineer",
    version="1.0.0",
    description="Single unified security agent with DAO-backed memory and policy-gated tools.",
)

_runtime: SentinelRuntime | None = None


def get_runtime() -> SentinelRuntime:
    global _runtime
    if _runtime is None:
        _runtime = create_sentinel_runtime()
    return _runtime


class LiveCodeEventRequest(BaseModel):
    service: str = "orders-service"
    repository: str = "acme/orders-service"
    file_path: str
    code_snippet: str
    developer: str = "vscode-user"


class GitHubPREventRequest(BaseModel):
    service: str = "orders-service"
    repository: str = "acme/orders-service"
    pr_number: int
    commit_sha: str
    changed_files: list[str] = Field(default_factory=list)
    diff_summary: str = ""


class RuntimeAlertRequest(BaseModel):
    service: str = "orders-service"
    repository: str = "acme/orders-service"
    alert_title: str
    log_excerpt: str = ""
    source_ip: str | None = None


class ApprovalDecisionRequest(BaseModel):
    approved: bool
    decided_by: str = "security-lead"
    note: str = ""


@app.get("/health")
def health() -> dict[str, str]:
    rt = get_runtime()
    return {
        "status": "ok",
        "llm_mode": rt.settings.sentinel_llm_mode,
        "model": rt.settings.gpt_model,
        "dao_backend": rt.settings.dao_backend,
    }


@app.post("/api/v1/events/live-code")
def handle_live_code(req: LiveCodeEventRequest) -> dict[str, Any]:
    rt = get_runtime()
    event = SecurityEvent(
        source=EventSource.VSCODE_LIVE_CODE,
        service=req.service,
        repository=req.repository,
        payload=req.model_dump(),
    )
    inv = rt.agent.handle_event(event)
    return inv.model_dump(mode="json")


@app.post("/api/v1/events/github-pr")
def handle_github_pr(req: GitHubPREventRequest) -> dict[str, Any]:
    rt = get_runtime()
    event = SecurityEvent(
        source=EventSource.GITHUB_PR,
        service=req.service,
        repository=req.repository,
        payload=req.model_dump(),
    )
    inv = rt.agent.handle_event(event)
    return inv.model_dump(mode="json")


@app.post("/api/v1/events/runtime-alert")
def handle_runtime_alert(req: RuntimeAlertRequest) -> dict[str, Any]:
    rt = get_runtime()
    event = SecurityEvent(
        source=EventSource.RUNTIME_ALERT,
        service=req.service,
        repository=req.repository,
        payload=req.model_dump(),
    )
    inv = rt.agent.handle_event(event)
    return inv.model_dump(mode="json")


@app.get("/api/v1/investigations/{investigation_id}")
def get_investigation(investigation_id: str) -> dict[str, Any]:
    rt = get_runtime()
    inv = rt.daos.investigations.get(investigation_id)
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    return inv.model_dump(mode="json")


@app.get("/api/v1/findings")
def list_findings() -> list[dict[str, Any]]:
    rt = get_runtime()
    return [f.model_dump(mode="json") for f in rt.daos.findings.list_all()]


@app.get("/api/v1/approvals/pending")
def list_pending_approvals() -> list[dict[str, Any]]:
    rt = get_runtime()
    return [a.model_dump(mode="json") for a in rt.daos.approvals.list_pending()]


@app.post("/api/v1/approvals/{approval_id}/decide")
def decide_approval(approval_id: str, req: ApprovalDecisionRequest) -> dict[str, Any]:
    rt = get_runtime()
    approval = rt.daos.approvals.get(approval_id)
    if not approval:
        raise HTTPException(status_code=404, detail="Approval request not found")
    if approval.status != ApprovalStatus.PENDING_APPROVAL:
        raise HTTPException(status_code=400, detail=f"Already decided: {approval.status.value}")

    approval.decided_by = req.decided_by
    approval.decision_note = req.note
    approval.decided_at = utc_now()

    if req.approved:
        approval.status = ApprovalStatus.APPROVED
        approval.execution_result = rt.tools.execute_approved_action(approval)
    else:
        approval.status = ApprovalStatus.REJECTED

    rt.daos.approvals.save(approval)
    return approval.model_dump(mode="json")


@app.get("/api/v1/audit-logs")
def list_audit_logs() -> list[dict[str, Any]]:
    rt = get_runtime()
    return [log.model_dump(mode="json") for log in rt.daos.action_logs.list_all()]
