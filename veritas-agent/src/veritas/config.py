from __future__ import annotations

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    openai_api_key: str = ""
    openai_base_url: str = "https://api.openai.com/v1"
    veritas_model: str = "gpt-4o-mini"

    veritas_api_token: str = ""
    veritas_approval_secret: str = ""
    mcp_server_url: str = "http://127.0.0.1:8001/mcp"
    a2a_specialist_url: str = "http://127.0.0.1:8002"
    a2a_signing_secret: str = "dev-jws-secret-change-in-prod"
    checkpoint_db: str = "/tmp/veritas_checkpoints.sqlite"


settings = Settings()
