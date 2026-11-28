"""Controlled ToolRegistry for Sentinel AI.

All 4 tool categories from the architecture live here:
1. Code Analysis Tools (retrieve_code, scan_code, inspect_dependencies)
2. Investigation Tools (query_logs, inspect_commits, correlate_events, search_prior_findings)
3. Remediation Tools (propose_patch, run_isolated_tests)
4. Response Tools (create_incident, send_alert) -> policy-gated!
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from sentinel.agent.policy import PolicyEngine
from sentinel.agent.scanner import inspect_requirements, scan_source_code
from sentinel.dao.memory_json_dao import DAOContainer
from sentinel.models.domain import (
    ActionLog,
    ApprovalRequest,
    ApprovalStatus,
    Finding,
    Incident,
    RiskTier,
    Severity,
)


@dataclass
class ToolDefinition:
    name: str
    description: str
    risk_tier: RiskTier
    parameters: dict[str, Any]
    handler: Callable[[str, dict[str, Any]], dict[str, Any]]

    def to_openai_schema(self) -> dict[str, Any]:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": f"[{self.risk_tier.value}] {self.description}",
                "parameters": self.parameters,
            },
        }


class ToolRegistry:
    """Single controlled registry of tools shared across all entry points."""

    def __init__(self, daos: DAOContainer, policy: PolicyEngine) -> None:
        self.daos = daos
        self.policy = policy
        self._tools: dict[str, ToolDefinition] = {}
        self._register_all()

    def openai_tools(self) -> list[dict[str, Any]]:
        return [t.to_openai_schema() for t in self._tools.values()]

    def execute(self, investigation_id: str, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        tool = self._tools.get(tool_name)
        if not tool:
            return {"status": "error", "error": f"Unknown tool '{tool_name}'."}

        decision = self.policy.evaluate(tool_name, tool.risk_tier)

        if decision.requires_approval:
            approval = ApprovalRequest(
                investigation_id=investigation_id,
                tool_name=tool_name,
                arguments=arguments,
                reason=decision.reason,
            )
            self.daos.approvals.save(approval)
            self.daos.action_logs.append(
                ActionLog(
                    investigation_id=investigation_id,
                    action_type="approval_requested",
                    tool_name=tool_name,
                    risk_tier=tool.risk_tier,
                    approval_status=ApprovalStatus.PENDING_APPROVAL,
                    details={"approval_id": approval.approval_id, "arguments": arguments},
                )
            )
            return {
                "status": "pending_approval",
                "approval_id": approval.approval_id,
                "policy_decision": decision.reason,
                "message": (
                    f"Action '{tool_name}' queued for human approval (id={approval.approval_id}). "
                    "Report this pending approval to engineering."
                ),
            }

        if not decision.allowed:
            self.daos.action_logs.append(
                ActionLog(
                    investigation_id=investigation_id,
                    action_type="policy_denied",
                    tool_name=tool_name,
                    risk_tier=tool.risk_tier,
                    details={"reason": decision.reason},
                )
            )
            return {"status": "denied", "policy_decision": decision.reason}

        result = tool.handler(investigation_id, arguments)
        self.daos.action_logs.append(
            ActionLog(
                investigation_id=investigation_id,
                action_type="tool_executed",
                tool_name=tool_name,
                risk_tier=tool.risk_tier,
                details={"arguments": arguments, "status": result.get("status", "ok")},
            )
        )
        return result

    def execute_approved_action(self, approval: ApprovalRequest) -> dict[str, Any]:
        """Execute a previously gated tool once a human approves it."""
        tool = self._tools.get(approval.tool_name)
        if not tool:
            return {"status": "error", "error": f"Unknown tool '{approval.tool_name}'."}
        result = tool.handler(approval.investigation_id, approval.arguments)
        self.daos.action_logs.append(
            ActionLog(
                investigation_id=approval.investigation_id,
                actor=approval.decided_by or "human-approver",
                action_type="approved_tool_executed",
                tool_name=approval.tool_name,
                risk_tier=tool.risk_tier,
                approval_status=ApprovalStatus.APPROVED,
                details={"approval_id": approval.approval_id, "result": result},
            )
        )
        return result

    def _register_all(self) -> None:
        defs = [
            # --- 1. Code Analysis Tools ---
            ToolDefinition(
                name="retrieve_code",
                description="Retrieve source code of a repository file (wrapped as untrusted evidence).",
                risk_tier=RiskTier.READ_ONLY,
                parameters={
                    "type": "object",
                    "properties": {"file_path": {"type": "string"}},
                    "required": ["file_path"],
                },
                handler=self._retrieve_code,
            ),
            ToolDefinition(
                name="scan_code",
                description="Run deterministic static security analysis on code or a repository file.",
                risk_tier=RiskTier.ANALYSIS,
                parameters={
                    "type": "object",
                    "properties": {
                        "file_path": {"type": "string"},
                        "code": {"type": "string", "description": "Optional inline code snippet to scan."},
                    },
                    "required": ["file_path"],
                },
                handler=self._scan_code,
            ),
            ToolDefinition(
                name="inspect_dependencies",
                description="Inspect requirements.txt for known vulnerable package versions (CVEs).",
                risk_tier=RiskTier.ANALYSIS,
                parameters={
                    "type": "object",
                    "properties": {"file_path": {"type": "string", "default": "requirements.txt"}},
                },
                handler=self._inspect_dependencies,
            ),
            # --- 2. Investigation Tools ---
            ToolDefinition(
                name="query_logs",
                description="Query runtime application/security logs by service and keyword.",
                risk_tier=RiskTier.READ_ONLY,
                parameters={
                    "type": "object",
                    "properties": {
                        "service": {"type": "string"},
                        "keyword": {"type": "string"},
                        "limit": {"type": "integer", "default": 20},
                    },
                },
                handler=self._query_logs,
            ),
            ToolDefinition(
                name="inspect_commits",
                description="Inspect recent commits and deployments for a service or specific commit SHA.",
                risk_tier=RiskTier.READ_ONLY,
                parameters={
                    "type": "object",
                    "properties": {
                        "service": {"type": "string"},
                        "commit_sha": {"type": "string"},
                    },
                },
                handler=self._inspect_commits,
            ),
            ToolDefinition(
                name="search_prior_findings",
                description="Search historical security findings in FindingDAO to detect duplicates or prior PR issues.",
                risk_tier=RiskTier.READ_ONLY,
                parameters={
                    "type": "object",
                    "properties": {
                        "file_path": {"type": "string"},
                        "category": {"type": "string"},
                    },
                },
                handler=self._search_prior_findings,
            ),
            ToolDefinition(
                name="record_finding",
                description="Persist an evidence-backed security finding into FindingDAO.",
                risk_tier=RiskTier.ANALYSIS,
                parameters={
                    "type": "object",
                    "properties": {
                        "title": {"type": "string"},
                        "category": {"type": "string"},
                        "severity": {"type": "string", "enum": ["low", "medium", "high", "critical"]},
                        "file_path": {"type": "string"},
                        "line_number": {"type": "integer"},
                        "commit_sha": {"type": "string"},
                        "evidence": {"type": "string"},
                        "recommended_fix": {"type": "string"},
                        "regression_test": {"type": "string"},
                    },
                    "required": ["title", "category", "severity", "evidence", "recommended_fix"],
                },
                handler=self._record_finding,
            ),
            # --- 3. Remediation Tools ---
            ToolDefinition(
                name="propose_patch",
                description="Propose a minimal security patch and regression test (does not mutate production).",
                risk_tier=RiskTier.REMEDIATION_SAFE,
                parameters={
                    "type": "object",
                    "properties": {
                        "file_path": {"type": "string"},
                        "patched_code": {"type": "string"},
                        "regression_test_code": {"type": "string"},
                        "explanation": {"type": "string"},
                    },
                    "required": ["file_path", "patched_code", "regression_test_code", "explanation"],
                },
                handler=self._propose_patch,
            ),
            ToolDefinition(
                name="run_isolated_tests",
                description="Execute a regression test in an isolated temporary directory to verify a proposed fix.",
                risk_tier=RiskTier.REMEDIATION_SAFE,
                parameters={
                    "type": "object",
                    "properties": {
                        "test_code": {"type": "string"},
                        "target_code": {"type": "string"},
                    },
                    "required": ["test_code"],
                },
                handler=self._run_isolated_tests,
            ),
            # --- 4. Response Tools (Policy-Gated!) ---
            ToolDefinition(
                name="create_incident",
                description="Create a formal security incident in IncidentDAO (requires human approval).",
                risk_tier=RiskTier.CONSEQUENTIAL_APPROVAL_REQUIRED,
                parameters={
                    "type": "object",
                    "properties": {
                        "title": {"type": "string"},
                        "severity": {"type": "string", "enum": ["low", "medium", "high", "critical"]},
                        "service": {"type": "string"},
                        "evidence_summary": {"type": "string"},
                        "related_commit_sha": {"type": "string"},
                        "containment_actions": {"type": "array", "items": {"type": "string"}},
                    },
                    "required": ["title", "severity", "service", "evidence_summary"],
                },
                handler=self._create_incident,
            ),
            ToolDefinition(
                name="send_alert",
                description="Send an engineering security alert to Slack/Teams (requires human approval).",
                risk_tier=RiskTier.CONSEQUENTIAL_APPROVAL_REQUIRED,
                parameters={
                    "type": "object",
                    "properties": {
                        "channel": {"type": "string"},
                        "severity": {"type": "string"},
                        "message": {"type": "string"},
                    },
                    "required": ["channel", "severity", "message"],
                },
                handler=self._send_alert,
            ),
        ]
        for d in defs:
            self._tools[d.name] = d

    # --- Handler Implementations ---

    def _retrieve_code(self, _inv_id: str, args: dict[str, Any]) -> dict[str, Any]:
        file_path = args["file_path"]
        content = self.daos.repo_context.get_file(file_path)
        if content is None:
            return {
                "status": "not_found",
                "available_files": self.daos.repo_context.list_files(),
            }
        return {
            "status": "ok",
            "file_path": file_path,
            "content": self.policy.wrap_untrusted_data(file_path, content),
        }

    def _scan_code(self, _inv_id: str, args: dict[str, Any]) -> dict[str, Any]:
        file_path = args["file_path"]
        code = args.get("code") or self.daos.repo_context.get_file(file_path) or ""
        if not code:
            return {"status": "not_found", "file_path": file_path, "hits": []}
        hits = scan_source_code(code, file_path=file_path)
        return {"status": "ok", "file_path": file_path, "hit_count": len(hits), "hits": hits}

    def _inspect_dependencies(self, _inv_id: str, args: dict[str, Any]) -> dict[str, Any]:
        file_path = args.get("file_path", "requirements.txt")
        content = self.daos.repo_context.get_file(file_path) or ""
        alerts = inspect_requirements(content)
        return {"status": "ok", "file_path": file_path, "vulnerable_count": len(alerts), "alerts": alerts}

    def _query_logs(self, _inv_id: str, args: dict[str, Any]) -> dict[str, Any]:
        logs = self.daos.repo_context.query_logs(
            service=args.get("service"),
            keyword=args.get("keyword"),
            limit=args.get("limit", 20),
        )
        return {
            "status": "ok",
            "count": len(logs),
            "logs": self.policy.wrap_untrusted_data("runtime_logs", json.dumps(logs, indent=2)),
        }

    def _inspect_commits(self, _inv_id: str, args: dict[str, Any]) -> dict[str, Any]:
        sha = args.get("commit_sha")
        if sha:
            commit = self.daos.repo_context.get_commit(sha)
            return {"status": "ok" if commit else "not_found", "commit": commit}
        service = args.get("service")
        commits = self.daos.repo_context.get_recent_commits(service=service)
        deployments = self.daos.repo_context.get_recent_deployments(service=service)
        return {"status": "ok", "commits": commits, "deployments": deployments}

    def _search_prior_findings(self, _inv_id: str, args: dict[str, Any]) -> dict[str, Any]:
        findings = self.daos.findings.list_all(
            file_path=args.get("file_path"),
            category=args.get("category"),
        )
        return {
            "status": "ok",
            "count": len(findings),
            "findings": [f.model_dump(mode="json") for f in findings],
        }

    def _record_finding(self, inv_id: str, args: dict[str, Any]) -> dict[str, Any]:
        finding = Finding(
            investigation_id=inv_id,
            title=args["title"],
            category=args["category"],
            severity=Severity(args["severity"]),
            file_path=args.get("file_path"),
            line_number=args.get("line_number"),
            commit_sha=args.get("commit_sha"),
            evidence=args["evidence"],
            recommended_fix=args["recommended_fix"],
            regression_test=args.get("regression_test"),
        )
        self.daos.findings.save(finding)
        return {"status": "ok", "finding_id": finding.finding_id}

    def _propose_patch(self, _inv_id: str, args: dict[str, Any]) -> dict[str, Any]:
        return {
            "status": "ok",
            "file_path": args["file_path"],
            "explanation": args["explanation"],
            "patched_code": args["patched_code"],
            "regression_test_code": args["regression_test_code"],
        }

    def _run_isolated_tests(self, _inv_id: str, args: dict[str, Any]) -> dict[str, Any]:
        with tempfile.TemporaryDirectory(prefix="sentinel_sandbox_") as tmpdir:
            tmp = Path(tmpdir)
            if args.get("target_code"):
                (tmp / "patched_module.py").write_text(args["target_code"], encoding="utf-8")
            test_file = tmp / "test_security_regression.py"
            test_file.write_text(args["test_code"], encoding="utf-8")

            proc = subprocess.run(
                [sys.executable, "-m", "pytest", "-q", str(test_file)],
                cwd=tmpdir,
                capture_output=True,
                text=True,
                timeout=15,
            )
            return {
                "status": "passed" if proc.returncode == 0 else "failed",
                "returncode": proc.returncode,
                "stdout": proc.stdout.strip(),
                "stderr": proc.stderr.strip(),
            }

    def _create_incident(self, inv_id: str, args: dict[str, Any]) -> dict[str, Any]:
        incident = Incident(
            investigation_id=inv_id,
            title=args["title"],
            severity=Severity(args["severity"]),
            service=args["service"],
            evidence_summary=args["evidence_summary"],
            related_commit_sha=args.get("related_commit_sha"),
            containment_actions=args.get("containment_actions", []),
        )
        self.daos.incidents.save(incident)
        return {"status": "ok", "incident_id": incident.incident_id}

    def _send_alert(self, _inv_id: str, args: dict[str, Any]) -> dict[str, Any]:
        return {
            "status": "sent",
            "channel": args["channel"],
            "severity": args["severity"],
            "message": args["message"],
        }
