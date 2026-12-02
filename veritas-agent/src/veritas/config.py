from __future__ import annotations

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime configuration. Sensitive values have no insecure development defaults."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    openai_api_key: str = ""
    openai_base_url: str = "https://api.openai.com/v1"
    veritas_model: str = "gpt-4o-mini"

    mcp_server_url: str = "http://127.0.0.1:8001/mcp"
    mcp_db_path: str = "./data/veritas_ops.db"
    mcp_api_token: str = ""
    mcp_bind_host: str = "127.0.0.1"
    mcp_port: int = 8001

    a2a_specialist_url: str = "http://127.0.0.1:8002"
    a2a_public_url: str = "http://127.0.0.1:8002/rpc"
    a2a_task_db_path: str = "./data/veritas_a2a_tasks.db"
    a2a_signing_private_key: str = ""
    a2a_signing_private_key_file: str = ""
    a2a_signing_public_key: str = ""
    a2a_signing_public_key_file: str = ""
    a2a_api_token: str = ""

    veritas_approval_private_key: str = ""
    veritas_approval_private_key_file: str = ""
    veritas_approval_public_key: str = ""
    veritas_approval_public_key_file: str = ""
    veritas_api_tokens_json: str = ""
    veritas_reviewer_identities_json: str = "[]"

    checkpoint_db: str = "./data/veritas_checkpoints.sqlite"
    max_request_chars: int = 2000
    http_timeout_seconds: float = 15.0


settings = Settings()
