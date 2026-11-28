"""Dependency wiring for Sentinel AI runtime."""

from __future__ import annotations

from dataclasses import dataclass

from sentinel.agent.llm_client import build_llm_client
from sentinel.agent.policy import PolicyEngine
from sentinel.agent.runtime import SentinelAgent
from sentinel.agent.tools import ToolRegistry
from sentinel.config import Settings, get_settings
from sentinel.dao.memory_json_dao import DAOContainer


@dataclass
class SentinelRuntime:
    settings: Settings
    daos: DAOContainer
    policy: PolicyEngine
    tools: ToolRegistry
    agent: SentinelAgent


def create_sentinel_runtime(settings: Settings | None = None) -> SentinelRuntime:
    cfg = settings or get_settings()
    daos = DAOContainer(backend=cfg.dao_backend, data_dir=cfg.dao_data_dir)
    policy = PolicyEngine(
        require_approval_for_consequential=cfg.policy_require_approval_for_consequential,
        allow_isolated_test_execution=cfg.policy_allow_isolated_test_execution,
    )
    tools = ToolRegistry(daos=daos, policy=policy)
    llm = build_llm_client(cfg)
    agent = SentinelAgent(
        llm=llm,
        tools=tools,
        daos=daos,
        policy=policy,
        max_iterations=cfg.agent_max_iterations,
    )
    return SentinelRuntime(settings=cfg, daos=daos, policy=policy, tools=tools, agent=agent)
