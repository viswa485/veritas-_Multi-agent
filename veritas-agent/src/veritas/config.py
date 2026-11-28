from __future__ import annotations

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    openai_api_key: str = ""
    openai_base_url: str = "https://api.openai.com/v1"
    veritas_model: str = "gpt-4o-mini"

    mcp_server_url: str = "http://localhost:8001/mcp"
    a2a_specialist_url: str = "http://localhost:8002"
    a2a_signing_secret: str = "dev-jws-secret-change-in-prod"
    checkpoint_db: str = "/tmp/veritas_checkpoints.sqlite"


settings = Settings()
