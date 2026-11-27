"""Centralised application configuration using Pydantic Settings."""

import os
from functools import lru_cache
from pathlib import Path
import tempfile

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime configuration loaded from environment variables and optional .env file."""

    model_config = SettingsConfigDict(
        env_prefix="JOBTRUTH_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    env: str = Field(default="development")
    log_level: str = Field(default="INFO")
    db_path: str = Field(default="./jobtruth.db")
    enable_network: bool = Field(default=True)
    request_timeout_s: float = Field(default=3.0, ge=0.5, le=15.0)
    max_description_chars: int = Field(default=50000, ge=100, le=200000)
    max_fetch_bytes: int = Field(default=1_048_576, ge=1024, le=5_242_880)
    rdap_cache_ttl_hours: int = Field(default=24, ge=1, le=720)

    @model_validator(mode="after")
    def _adjust_for_serverless_readonly_fs(self) -> "Settings":
        """Switch local relative DB paths to system temp dir when running on Vercel serverless."""
        if os.getenv("VERCEL") == "1" and not Path(self.db_path).is_absolute():
            self.db_path = str(Path(tempfile.gettempdir()) / "jobtruth.db")
        return self


@lru_cache
def get_settings() -> Settings:
    """Return a cached Settings instance."""
    return Settings()
