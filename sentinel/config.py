"""Sentinel AI configuration loaded from .env."""

from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings backed by environment variables and .env."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # LLM / GPT API
    sentinel_llm_mode: str = "openai"
    gpt_api_key: str = ""
    gpt_base_url: str = "https://api.openai.com/v1"
    gpt_model: str = "gpt-6.1-terra"
    gpt_temperature: float = 0.1
    gpt_max_tokens: int = 2048
    gpt_timeout_seconds: int = 60

    # Agent runtime
    agent_max_iterations: int = 8
    policy_require_approval_for_consequential: bool = True
    policy_allow_isolated_test_execution: bool = True

    # DAO / Persistence
    dao_backend: str = "json"  # "memory" | "json"
    dao_data_dir: str = "./data"
    database_url: str = ""

    # Integrations (optional)
    github_token: str = ""
    github_webhook_secret: str = ""
    vscode_extension_token: str = ""
    slack_webhook_url: str = ""
    slack_security_channel: str = "#security-alerts"
    teams_webhook_url: str = ""

    # Scanners
    semgrep_enabled: bool = False
    semgrep_config: str = "auto"

    # Server
    app_host: str = "127.0.0.1"
    app_port: int = 8000
    log_level: str = "INFO"


@lru_cache
def get_settings() -> Settings:
    """Return cached Settings instance."""
    return Settings()
