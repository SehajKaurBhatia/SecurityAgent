"""Interactive CLI Demo for Sentinel AI.

Runs all 3 unified scenarios (Live Code -> GitHub PR -> Runtime Breach Correlation)
against the exact same SentinelAgent runtime and DAO layer.

Usage:
    python demo_cli.py          # Uses .env (switches to demo mode if GPT_API_KEY is unset)
    python demo_cli.py --demo   # Forces offline deterministic demo mode
"""

from __future__ import annotations

import sys

from sentinel.config import Settings
from sentinel.factory import create_sentinel_runtime
from sentinel.models.domain import ApprovalStatus, EventSource, SecurityEvent, utc_now


def print_banner(title: str) -> None:
    print("\n" + "=" * 72)
    print(f"  {title}")
    print("=" * 72)


def main() -> None:
    force_demo = "--demo" in sys.argv
    settings = Settings()
    if force_demo or not settings.gpt_api_key or settings.gpt_api_key == "your_gpt_api_key_here":
        settings.sentinel_llm_mode = "demo"
        settings.dao_backend = "memory"
        print("[Info] Running in offline DEMO mode (set GPT_API_KEY in .env for live gpt-6.1-terra).")
    else:
        print(f"[Info] Running with live model: {settings.gpt_model} @ {settings.gpt_base_url}")

    rt = create_sentinel_runtime(settings)

    # --- Scenario A: Live Code Security (VS Code) ---
    print_banner("SCENARIO A: VS Code Live Code Security")
    event_a = SecurityEvent(
        source=EventSource.VSCODE_LIVE_CODE,
        service="orders-service",
        payload={
            "file_path": "app/orders_repo.py",
            "code_snippet": 'cursor.execute(f"SELECT id, total FROM orders WHERE id = {order_id}")',
        },
    )
    inv_a = rt.agent.handle_event(event_a)
    print(f"Investigation ID: {inv_a.investigation_id} | Steps: {len(inv_a.tool_steps)}")
    print(inv_a.summary)

    # --- Scenario B: GitHub PR Review ---
    print_banner("SCENARIO B: GitHub PR #42 Security Review")
    event_b = SecurityEvent(
        source=EventSource.GITHUB_PR,
        service="orders-service",
        payload={
            "pr_number": 42,
            "commit_sha": "a1b2c3d",
            "changed_files": ["app/export_controller.py", "tests/test_export.py"],
        },
    )
    inv_b = rt.agent.handle_event(event_b)
    print(f"Investigation ID: {inv_b.investigation_id} | Steps: {len(inv_b.tool_steps)}")
    print(inv_b.summary)

    # --- Scenario C: Runtime Breach Correlation (connects back to PR #42!) ---
    print_banner("SCENARIO C: Runtime Threat Detection & Commit Correlation")
    event_c = SecurityEvent(
        source=EventSource.RUNTIME_ALERT,
        service="orders-service",
        payload={
            "alert_title": "Suspicious outbound curl spawned by orders-service",
            "source_ip": "185.220.101.45",
            "path": "/api/export",
        },
    )
    inv_c = rt.agent.handle_event(event_c)
    print(f"Investigation ID: {inv_c.investigation_id} | Steps: {len(inv_c.tool_steps)}")
    print(inv_c.summary)

    # --- Show Policy-Gated Approvals & Approve One ---
    pending = rt.daos.approvals.list_pending()
    print_banner(f"POLICY GATE: {len(pending)} Consequential Action(s) Awaiting Approval")
    for apr in pending:
        print(f"- [{apr.approval_id}] tool={apr.tool_name} | reason={apr.reason}")
        apr.status = ApprovalStatus.APPROVED
        apr.decided_by = "interview-demo-lead"
        apr.decided_at = utc_now()
        apr.execution_result = rt.tools.execute_approved_action(apr)
        rt.daos.approvals.save(apr)
        print(f"  -> Approved & executed! Result: {apr.execution_result}")

    print_banner("DAO SUMMARY (Shared Memory & Audit Trail)")
    print(f"Findings recorded : {len(rt.daos.findings.list_all())}")
    print(f"Incidents created : {len(rt.daos.incidents.list_all())}")
    print(f"Audit log entries : {len(rt.daos.action_logs.list_all())}")


if __name__ == "__main__":
    main()
