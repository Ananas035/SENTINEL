"""Typed, grouped settings loaded from environment variables / a .env file.

Resolution order: real environment > env file (``ENV_FILE`` or backend/.env).
Each group has its own prefix so a variable's owner is obvious.
"""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Literal

from dotenv import load_dotenv
from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parents[2]

KNOWN_FILE_TYPES = {"pe", "elf", "pdf", "office"}
KNOWN_DYNAMIC_PROFILES = {"windows-auto", "windows-manual"}


def _csv(value: str) -> list[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


class _Group(BaseSettings):
    model_config = SettingsConfigDict(extra="ignore")


class AppSettings(_Group):
    model_config = SettingsConfigDict(env_prefix="APP_", extra="ignore")

    name: str = "Sentinel"
    env: Literal["development", "test", "production"] = "development"
    host: str = "127.0.0.1"
    port: int = 8000
    # Empty = no cross-origin access (same-origin via the Vite proxy / reverse proxy).
    cors_origins: str = ""
    log_level: str = "INFO"

    @property
    def cors_origin_list(self) -> list[str]:
        return _csv(self.cors_origins)


class MongoSettings(_Group):
    model_config = SettingsConfigDict(env_prefix="MONGO_", extra="ignore")

    uri: str = "mongodb://127.0.0.1:27017"
    db_name: str = "sentinel"
    server_selection_timeout_ms: int = 5000


class StorageSettings(_Group):
    model_config = SettingsConfigDict(env_prefix="STORAGE_", extra="ignore")

    data_dir: Path = Path("data")
    max_upload_bytes: int = Field(default=50 * 1024 * 1024, gt=0)
    # Only types whose analyzers exist should be enabled.
    allowed_file_types: str = "pe"

    @field_validator("data_dir")
    @classmethod
    def _resolve_data_dir(cls, value: Path) -> Path:
        return value if value.is_absolute() else (BACKEND_DIR / value).resolve()

    @field_validator("allowed_file_types")
    @classmethod
    def _check_types(cls, value: str) -> str:
        unknown = set(_csv(value.lower())) - KNOWN_FILE_TYPES
        if unknown:
            raise ValueError(f"unknown file types: {sorted(unknown)}")
        return value.lower()

    @property
    def allowed_types(self) -> set[str]:
        return set(_csv(self.allowed_file_types))

    @property
    def samples_dir(self) -> Path:
        return self.data_dir / "samples"

    @property
    def tmp_dir(self) -> Path:
        return self.data_dir / "tmp"

    @property
    def artifacts_dir(self) -> Path:
        return self.data_dir / "artifacts"


class AuthSettings(_Group):
    model_config = SettingsConfigDict(env_prefix="AUTH_", extra="ignore")

    # No default on purpose: the app refuses to start without a real secret.
    secret_key: str = Field(min_length=32)
    access_token_minutes: int = Field(default=480, gt=0)
    cookie_name: str = "sentinel_session"
    cookie_secure: bool = False
    allow_registration: bool = True
    min_password_length: int = Field(default=10, ge=8)

    @field_validator("secret_key")
    @classmethod
    def _reject_placeholder(cls, value: str) -> str:
        if value.lower().startswith("change_me") or value.lower().startswith("change-me"):
            raise ValueError("AUTH_SECRET_KEY is still the placeholder from .env.example")
        return value


class JobsSettings(_Group):
    model_config = SettingsConfigDict(env_prefix="JOBS_", extra="ignore")

    runner: Literal["inprocess"] = "inprocess"
    recover_stuck_on_startup: bool = True


class DynamicSettings(_Group):
    """Validation bounds for dynamic-analysis options (the engine arrives in phase 3)."""

    model_config = SettingsConfigDict(env_prefix="DYNAMIC_", extra="ignore")

    observation_seconds_default: int = 120
    observation_seconds_min: int = 30
    observation_seconds_max: int = 600
    enabled_profiles: str = "windows-auto"

    @field_validator("enabled_profiles")
    @classmethod
    def _check_profiles(cls, value: str) -> str:
        unknown = set(_csv(value)) - KNOWN_DYNAMIC_PROFILES
        if unknown:
            raise ValueError(f"unknown dynamic profiles: {sorted(unknown)}")
        return value

    @model_validator(mode="after")
    def _check_bounds(self) -> "DynamicSettings":
        if not (
            self.observation_seconds_min <= self.observation_seconds_default <= self.observation_seconds_max
        ):
            raise ValueError("observation seconds must satisfy min <= default <= max")
        return self

    @property
    def profiles(self) -> list[str]:
        return _csv(self.enabled_profiles)


class StaticSettings(_Group):
    """Static analysis engine: external tools live outside the repo (large binaries)."""

    model_config = SettingsConfigDict(env_prefix="STATIC_", extra="ignore")

    # Folder holding large third-party tools (DIE, capa, ...). Relative paths resolve from backend/.
    external_dir: Path = Path("external")
    # Empty = look inside external_dir / PATH. Explicit values win.
    diec_path: str = ""
    capa_path: str = ""
    # Optional: DIE signature database folder, for provenance hashing. Empty = auto-detect next to diec.
    die_db_dir: str = ""
    # YARA rules (.yar/.yara, searched recursively). Empty = <external_dir>/YARA/rules.
    yara_rules_dir: str = ""
    yara_timeout_seconds: int = Field(default=60, gt=0)
    yara_max_matches: int = Field(default=50, gt=0)
    # capa: rules dir and signatures dir are optional; if empty, capa uses its own defaults.
    capa_rules_dir: str = ""
    capa_signatures_dir: str = ""
    capa_timeout_seconds: int = Field(default=300, gt=0)
    scoring_config_dir: Path = Path("app/engines/static/config")
    scoring_config_version: str = "placeholder-v0"
    analyzer_timeout_seconds: int = Field(default=60, gt=0)
    die_timeout_seconds: int = Field(default=60, gt=0)
    # Bounds for the streaming string extractor (memory-safety caps).
    strings_max_count: int = Field(default=5000, gt=0)
    strings_max_length: int = Field(default=512, gt=0)
    strings_min_length: int = Field(default=5, gt=0)

    @field_validator("external_dir", "scoring_config_dir")
    @classmethod
    def _resolve(cls, value: Path) -> Path:
        return value if value.is_absolute() else (BACKEND_DIR / value).resolve()

    def resolved_yara_rules_dir(self) -> Path:
        if self.yara_rules_dir:
            p = Path(self.yara_rules_dir)
            return p if p.is_absolute() else (BACKEND_DIR / p).resolve()
        return self.external_dir / "YARA" / "rules"

    def resolved_capa_rules_dir(self) -> Path | None:
        """Explicit setting, else <external_dir>/capa/rules if it exists, else None (capa default)."""
        if self.capa_rules_dir:
            p = Path(self.capa_rules_dir)
            return p if p.is_absolute() else (BACKEND_DIR / p).resolve()
        guess = self.external_dir / "capa" / "rules"
        return guess if guess.is_dir() else None


class Settings:
    """Aggregate of all setting groups."""

    def __init__(self) -> None:
        self.app = AppSettings()
        self.mongo = MongoSettings()
        self.storage = StorageSettings()
        self.auth = AuthSettings()  # type: ignore[call-arg]
        self.jobs = JobsSettings()
        self.dynamic = DynamicSettings()
        self.static = StaticSettings()


@lru_cache
def get_settings() -> Settings:
    env_file = os.environ.get("ENV_FILE") or str(BACKEND_DIR / ".env")
    if Path(env_file).is_file():
        load_dotenv(env_file, override=False)
    return Settings()
