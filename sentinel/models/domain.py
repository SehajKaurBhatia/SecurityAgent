"""Core Pydantic domain models for Sentinel AI."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid4().hex[:10]}"


class EventSource(str, Enum):
    VSCODE_LIVE_CODE = "vscode_live_code"
    GITHUB_PR = "github_pr"
    RUNTIME_ALERT = "runtime_alert"


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class RiskTier(str, Enum):
    READ_ONLY = "read_only"
    ANALYSIS = "analysis"
    REMEDIATION_SAFE = "remediation_safe"
    CONSEQUENTIAL_APPROVAL_REQUIRED = "consequential_approval_required"


class ApprovalStatus(str, Enum):
    NOT_REQUIRED = "not_required"
    PENDING_APPROVAL = "pending_approval"
    APPROVED = "approved"
    REJECTED = "rejected"


class SecurityEvent(BaseModel):
    """Unified incoming event from VS Code, GitHub, or Runtime Monitoring."""

    event_id: str = Field(default_factory=lambda: new_id("evt"))
    source: EventSource
    service: str = "orders-service"
    repository: str = "acme/orders-service"
    timestamp: datetime = Field(default_factory=utc_now)
    payload: dict[str, Any] = Field(default_factory=dict)


class Finding(BaseModel):
    """Evidence-backed security finding stored via FindingDAO."""

    finding_id: str = Field(default_factory=lambda: new_id("fnd"))
    investigation_id: str
    title: str
    category: str
    severity: Severity
    file_path: str | None = None
    line_number: int | None = None
    commit_sha: str | None = None
    evidence: str
    recommended_fix: str
    regression_test: str | None = None
    verified: bool = False
    status: str = "open"
    created_at: datetime = Field(default_factory=utc_now)


class ToolStep(BaseModel):
    """Single tool execution step inside an investigation."""

    step_number: int
    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    risk_tier: RiskTier
    policy_decision: str
    output_summary: str
    timestamp: datetime = Field(default_factory=utc_now)


class Investigation(BaseModel):
    """Full reasoning and evidence record of one SentinelAgent run."""

    investigation_id: str = Field(default_factory=lambda: new_id("inv"))
    event_id: str
    source: EventSource
    service: str
    status: str = "in_progress"
    risk_assessment: str = ""
    summary: str = ""
    recommended_actions: list[str] = Field(default_factory=list)
    correlated_finding_ids: list[str] = Field(default_factory=list)
    tool_steps: list[ToolStep] = Field(default_factory=list)
    pending_approval_ids: list[str] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=utc_now)
    completed_at: datetime | None = None


class Incident(BaseModel):
    """Security incident record created when runtime/critical threats are confirmed."""

    incident_id: str = Field(default_factory=lambda: new_id("inc"))
    investigation_id: str
    title: str
    severity: Severity
    service: str
    evidence_summary: str
    related_commit_sha: str | None = None
    containment_actions: list[str] = Field(default_factory=list)
    status: str = "open"
    created_at: datetime = Field(default_factory=utc_now)


class ActionLog(BaseModel):
    """Immutable audit log entry for every tool call, policy check, or approval."""

    log_id: str = Field(default_factory=lambda: new_id("log"))
    investigation_id: str
    actor: str = "sentinel-agent"
    action_type: str
    tool_name: str
    risk_tier: RiskTier
    approval_status: ApprovalStatus = ApprovalStatus.NOT_REQUIRED
    details: dict[str, Any] = Field(default_factory=dict)
    timestamp: datetime = Field(default_factory=utc_now)


class ApprovalRequest(BaseModel):
    """Pending consequential action awaiting human authorization."""

    approval_id: str = Field(default_factory=lambda: new_id("apr"))
    investigation_id: str
    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    reason: str
    status: ApprovalStatus = ApprovalStatus.PENDING_APPROVAL
    decided_by: str | None = None
    decision_note: str | None = None
    execution_result: dict[str, Any] | None = None
    created_at: datetime = Field(default_factory=utc_now)
    decided_at: datetime | None = None
