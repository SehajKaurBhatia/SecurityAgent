"""End-to-end tests for Sentinel AI single-agent runtime, DAOs, PolicyEngine, and API."""

from __future__ import annotations

from fastapi.testclient import TestClient

from sentinel.agent.policy import PolicyEngine
from sentinel.agent.scanner import inspect_requirements, scan_source_code
from sentinel.api.app import app
from sentinel.config import Settings
from sentinel.factory import create_sentinel_runtime
from sentinel.models.domain import EventSource, RiskTier, SecurityEvent


def test_scanner_detects_sqli_and_cmd_injection() -> None:
    sqli = 'cursor.execute(f"SELECT * FROM orders WHERE id = {order_id}")'
    hits = scan_source_code(sqli, "app/orders_repo.py")
    assert any(h["rule_id"] == "PY-SQL-INJECTION" for h in hits)

    cmd = 'subprocess.run(f"cat {path}", shell=True)'
    hits2 = scan_source_code(cmd, "app/export_controller.py")
    assert any(h2["rule_id"] == "PY-CMD-INJECTION" for h2 in hits2)

    deps = inspect_requirements("pyyaml==5.3.1\nrequests==2.25.0\n")
    assert len(deps) == 2


def test_policy_engine_gates_consequential_tools() -> None:
    policy = PolicyEngine(require_approval_for_consequential=True)
    read_dec = policy.evaluate("retrieve_code", RiskTier.READ_ONLY)
    assert read_dec.allowed and not read_dec.requires_approval

    inc_dec = policy.evaluate("create_incident", RiskTier.CONSEQUENTIAL_APPROVAL_REQUIRED)
    assert not inc_dec.allowed and inc_dec.requires_approval


def test_unified_agent_scenarios_and_dao_correlation() -> None:
    settings = Settings(sentinel_llm_mode="demo", dao_backend="memory")
    rt = create_sentinel_runtime(settings)

    # Scenario A: Live Code
    inv_a = rt.agent.handle_event(
        SecurityEvent(
            source=EventSource.VSCODE_LIVE_CODE,
            payload={"file_path": "app/orders_repo.py", "code_snippet": 'cursor.execute(f"SELECT * FROM orders WHERE id = {order_id}")'},
        )
    )
    assert inv_a.status == "completed"
    assert len(inv_a.tool_steps) >= 3

    # Scenario B: GitHub PR #42
    inv_b = rt.agent.handle_event(
        SecurityEvent(
            source=EventSource.GITHUB_PR,
            payload={"pr_number": 42, "commit_sha": "a1b2c3d"},
        )
    )
    assert inv_b.status == "completed"
    assert any(s.tool_name == "run_isolated_tests" for s in inv_b.tool_steps)

    # Scenario C: Runtime Alert -> gated create_incident & send_alert
    inv_c = rt.agent.handle_event(
        SecurityEvent(
            source=EventSource.RUNTIME_ALERT,
            payload={"alert_title": "Outbound curl from /api/export"},
        )
    )
    assert inv_c.status == "completed"
    assert len(inv_c.pending_approval_ids) == 2
    assert len(rt.daos.incidents.list_all()) == 0  # Not created until approved!

    # Approve the pending incident creation
    pending = rt.daos.approvals.list_pending()
    assert len(pending) == 2
    inc_apr = next(a for a in pending if a.tool_name == "create_incident")
    res = rt.tools.execute_approved_action(inc_apr)
    assert res["status"] == "ok"
    assert len(rt.daos.incidents.list_all()) == 1
    assert len(rt.daos.action_logs.list_all()) > 0


def test_fastapi_endpoints() -> None:
    import sentinel.api.app as api_mod

    api_mod._runtime = create_sentinel_runtime(Settings(sentinel_llm_mode="demo", dao_backend="memory"))
    client = TestClient(app)

    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["model"] == "gpt-6.1-terra"

    resp = client.post(
        "/api/v1/events/runtime-alert",
        json={"alert_title": "Suspicious /api/export call", "service": "orders-service"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert len(data["pending_approval_ids"]) == 2

    apr_id = data["pending_approval_ids"][0]
    dec = client.post(
        f"/api/v1/approvals/{apr_id}/decide",
        json={"approved": True, "decided_by": "test-lead"},
    )
    assert dec.status_code == 200
    assert dec.json()["status"] == "approved"
