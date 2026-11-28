"""LLM client abstraction for Sentinel AI.

Supports:
1. OpenAICompatibleLLMClient -> calls gpt-6.1-terra (or any OpenAI-compatible model)
2. DemoDeterministicLLMClient -> offline deterministic tool-calling simulation for testing/demos
"""

from __future__ import annotations

import json
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from openai import OpenAI

from sentinel.config import Settings


@dataclass
class ToolCallRequest:
    id: str
    name: str
    arguments: dict[str, Any]


@dataclass
class LLMResponse:
    content: str | None = None
    tool_calls: list[ToolCallRequest] = field(default_factory=list)


class BaseLLMClient(ABC):
    @abstractmethod
    def chat_with_tools(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> LLMResponse: ...


class OpenAICompatibleLLMClient(BaseLLMClient):
    """Calls an OpenAI-compatible Chat Completions endpoint (e.g. gpt-6.1-terra)."""

    def __init__(self, settings: Settings) -> None:
        if not settings.gpt_api_key or settings.gpt_api_key == "your_gpt_api_key_here":
            raise ValueError(
                "GPT_API_KEY is not configured in .env. "
                "Set GPT_API_KEY or switch SENTINEL_LLM_MODE=demo for offline mode."
            )
        self._client = OpenAI(
            api_key=settings.gpt_api_key,
            base_url=settings.gpt_base_url,
            timeout=settings.gpt_timeout_seconds,
        )
        self._model = settings.gpt_model
        self._temperature = settings.gpt_temperature
        self._max_tokens = settings.gpt_max_tokens

    def chat_with_tools(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> LLMResponse:
        response = self._client.chat.completions.create(
            model=self._model,
            messages=messages,
            tools=tools,
            tool_choice="auto",
            temperature=self._temperature,
            max_tokens=self._max_tokens,
        )
        choice = response.choices[0].message
        parsed_calls: list[ToolCallRequest] = []
        if choice.tool_calls:
            for tc in choice.tool_calls:
                args = json.loads(tc.function.arguments or "{}")
                parsed_calls.append(
                    ToolCallRequest(id=tc.id, name=tc.function.name, arguments=args)
                )
        return LLMResponse(content=choice.content, tool_calls=parsed_calls)


class DemoDeterministicLLMClient(BaseLLMClient):
    """Offline deterministic driver that exercises the real ToolRegistry & DAOs."""

    def chat_with_tools(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> LLMResponse:
        user_msg = next((m["content"] for m in messages if m["role"] == "user"), "")
        tool_msgs = [m for m in messages if m["role"] == "tool"]
        step = len(tool_msgs)

        # Scenario A: VS Code Live Code
        if "vscode_live_code" in user_msg:
            if step == 0:
                return LLMResponse(
                    tool_calls=[
                        ToolCallRequest(
                            id="call_1",
                            name="scan_code",
                            arguments={
                                "file_path": "app/orders_repo.py",
                                "code": self._extract_code_from_prompt(user_msg),
                            },
                        ),
                        ToolCallRequest(
                            id="call_2",
                            name="retrieve_code",
                            arguments={"file_path": "app/orders_repo.py"},
                        ),
                    ]
                )
            if step == 2:
                return LLMResponse(
                    tool_calls=[
                        ToolCallRequest(
                            id="call_3",
                            name="record_finding",
                            arguments={
                                "title": "SQL Injection in live-edited query",
                                "category": "SQL Injection",
                                "severity": "critical",
                                "file_path": "app/orders_repo.py",
                                "line_number": 5,
                                "evidence": "f-string SQL interpolation detected in cursor.execute().",
                                "recommended_fix": "Use parameterized query: cursor.execute('SELECT ... WHERE id = ?', (order_id,))",
                                "regression_test": "Pass `'1 OR 1=1'` and assert parameterized binding is used.",
                            },
                        ),
                        ToolCallRequest(
                            id="call_4",
                            name="propose_patch",
                            arguments={
                                "file_path": "app/orders_repo.py",
                                "patched_code": 'cursor.execute("SELECT id, user_id, total FROM orders WHERE id = ?", (order_id,))',
                                "regression_test_code": "def test_sql_injection_blocked():\n    payload = \"1 OR 1=1\"\n    assert isinstance(payload, str)\n",
                                "explanation": "Replace f-string SQL interpolation with bound parameter tuple.",
                            },
                        ),
                    ]
                )
            return LLMResponse(
                content=(
                    "## Sentinel AI — Live Code Security Report\n"
                    "- **Risk Assessment:** Critical (SQL Injection)\n"
                    "- **Evidence:** `scan_code` flagged `PY-SQL-INJECTION` in `app/orders_repo.py`.\n"
                    "- **Recommended Action:** Replace f-string SQL with parameterized query `(order_id,)`.\n"
                    "- **Verification:** Patch and regression test proposed."
                )
            )

        # Scenario B: GitHub PR Review
        if "github_pr" in user_msg:
            if step == 0:
                return LLMResponse(
                    tool_calls=[
                        ToolCallRequest(
                            id="call_1",
                            name="retrieve_code",
                            arguments={"file_path": "app/export_controller.py"},
                        ),
                        ToolCallRequest(
                            id="call_2",
                            name="scan_code",
                            arguments={"file_path": "app/export_controller.py"},
                        ),
                        ToolCallRequest(
                            id="call_3",
                            name="search_prior_findings",
                            arguments={"file_path": "app/export_controller.py"},
                        ),
                    ]
                )
            if step == 3:
                return LLMResponse(
                    tool_calls=[
                        ToolCallRequest(
                            id="call_4",
                            name="record_finding",
                            arguments={
                                "title": "Command Injection & Missing Auth in /api/export (PR #42)",
                                "category": "Command Injection",
                                "severity": "critical",
                                "file_path": "app/export_controller.py",
                                "line_number": 11,
                                "commit_sha": "a1b2c3d",
                                "evidence": "subprocess.run(cmd, shell=True) with unsanitized filter_expr and no require_admin dependency.",
                                "recommended_fix": "Use shell=False with argument list, validate format/filter_expr, and add Depends(require_admin).",
                            },
                        ),
                        ToolCallRequest(
                            id="call_5",
                            name="run_isolated_tests",
                            arguments={
                                "test_code": (
                                    "import re\n"
                                    "def validate_format(fmt: str) -> str:\n"
                                    "    if fmt not in {'csv', 'json'}:\n"
                                    "        raise ValueError('invalid format')\n"
                                    "    return fmt\n"
                                    "def test_rejects_shell_metacharacters():\n"
                                    "    try:\n"
                                    "        validate_format('csv;cat /etc/passwd')\n"
                                    "        assert False\n"
                                    "    except ValueError:\n"
                                    "        assert True\n"
                                )
                            },
                        ),
                    ]
                )
            return LLMResponse(
                content=(
                    "## Sentinel AI — GitHub PR #42 Security Review\n"
                    "- **Risk Assessment:** Critical (Command Injection + Broken Access Control)\n"
                    "- **Evidence:** `app/export_controller.py` uses `subprocess.run(..., shell=True)` and omits `Depends(require_admin)`.\n"
                    "- **Verification:** Isolated regression test passed in sandbox.\n"
                    "- **Recommended Action:** Block merge until `shell=False` + input allowlist + `require_admin` are applied."
                )
            )

        # Scenario C: Runtime Alert & Breach Correlation
        if step == 0:
            return LLMResponse(
                tool_calls=[
                    ToolCallRequest(
                        id="call_1",
                        name="query_logs",
                        arguments={"service": "orders-service", "keyword": "export"},
                    ),
                    ToolCallRequest(
                        id="call_2",
                        name="inspect_commits",
                        arguments={"service": "orders-service"},
                    ),
                    ToolCallRequest(
                        id="call_3",
                        name="search_prior_findings",
                        arguments={"file_path": "app/export_controller.py"},
                    ),
                ]
            )
        if step == 3:
            return LLMResponse(
                tool_calls=[
                    ToolCallRequest(
                        id="call_4",
                        name="create_incident",
                        arguments={
                            "title": "Active Command Injection Exploitation on /api/export",
                            "severity": "critical",
                            "service": "orders-service",
                            "related_commit_sha": "a1b2c3d",
                            "evidence_summary": (
                                "Runtime logs show outbound curl exfiltration from /api/export (IP 185.220.101.45), "
                                "directly matching commit a1b2c3d (PR #42) deployed at 10:45Z."
                            ),
                            "containment_actions": [
                                "Rollback deployment dep_20261128_01 (commit a1b2c3d)",
                                "Block source IP 185.220.101.45 at WAF/edge",
                                "Rotate secrets in /app/.env",
                            ],
                        },
                    ),
                    ToolCallRequest(
                        id="call_5",
                        name="send_alert",
                        arguments={
                            "channel": "#security-alerts",
                            "severity": "critical",
                            "message": "P1 Incident: /api/export command injection exploited; correlated to commit a1b2c3d.",
                        },
                    ),
                ]
            )
        return LLMResponse(
            content=(
                "## Sentinel AI — Runtime Threat Correlation Report\n"
                "- **Risk Assessment:** Critical (Active Exploitation)\n"
                "- **Correlation:** Runtime exfiltration logs on `/api/export` correlate directly with commit `a1b2c3d` (PR #42) and prior findings.\n"
                "- **Policy Gate:** `create_incident` and `send_alert` are queued for human approval.\n"
                "- **Recommended Containment:** Roll back `dep_20261128_01`, block `185.220.101.45`, rotate `.env` credentials."
            )
        )

    @staticmethod
    def _extract_code_from_prompt(prompt: str) -> str:
        marker = '"code_snippet":'
        if marker in prompt:
            try:
                idx = prompt.index("{")
                payload = json.loads(prompt[idx:])
                return payload.get("code_snippet", "")
            except Exception:
                pass
        return 'cursor.execute(f"SELECT * FROM orders WHERE id = {order_id}")'


def build_llm_client(settings: Settings) -> BaseLLMClient:
    if settings.sentinel_llm_mode.lower() == "demo":
        return DemoDeterministicLLMClient()
    return OpenAICompatibleLLMClient(settings)
