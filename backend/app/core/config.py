"""Typed, validated settings for the whole backend, loaded from environment variables.

This is the only place configuration is read. Values come from the real environment first,
then from an env file (the path in `ENV_FILE`, else backend/.env), then from the defaults
below. Nothing secret is hard-coded; see backend/.env.example for every variable.

Settings are split into groups, each with its own prefix so the owner of a variable is obvious:
APP_ (server, CORS, logging), MONGO_ (database), STORAGE_ (upload folder, size, allowed file
types), AUTH_ (secret key, cookie, password rules), JOBS_ (job runner), DYNAMIC_ (limits for
dynamic runs), VMWARE_ (the Windows analysis VM: vmrun path, .vmx path, clean snapshot name,
guest login) and STATIC_ (external tools, YARA/capa, scoring, timeouts). `Settings` bundles
the groups and `get_settings()` returns one cached instance.

Safety checks done at startup (the app refuses to start on bad values):
- AUTH_SECRET_KEY has no default, must be at least 32 characters and cannot be the
  placeholder from .env.example.
- Unknown file types or dynamic profiles are rejected; numeric limits must be positive.
- Relative paths (data folder, tool paths, scoring config) are resolved from backend/.

Other modules read values through these objects (for example `settings.static.diec_path`)
instead of using os.environ directly, so values are typed and easy to replace in tests.
"""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Literal

from dotenv import load_dotenv
from pydantic import Field, SecretStr, field_validator, model_validator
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
    """Validation bounds for dynamic-analysis options."""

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


class VmwareSettings(_Group):
    """The Windows analysis VM, controlled with VMware's `vmrun` command-line tool.

    Every value comes from `.env` and nothing is searched for. If a required value is empty or
    wrong, the dynamic engine reports it at startup and dynamic runs fail with a message that
    names the missing setting. Relative paths are resolved from the backend/ folder.
    """

    model_config = SettingsConfigDict(env_prefix="VMWARE_", extra="ignore")

    vmrun_path: str = ""  # vmrun / vmrun.exe from VMware Workstation
    win_vmx_path: str = ""  # the Windows VM's .vmx file
    win_snapshot: str = ""  # name of the clean snapshot the VM is restored to before every run
    guest_user: str = ""  # the dedicated guest account SENTINEL launches the sample as
    guest_password: SecretStr = SecretStr("")
    # The account's configured role. The preflight verifies account membership in the local
    # Administrators group, not just the filtered UAC token of the launcher process.
    guest_privilege: Literal["standard", "administrator"] | None = None
    guest_sample_dir: str = ""  # folder inside the guest for the sample; empty = the guest user's Desktop
    start_mode: Literal["gui", "nogui"] = "gui"  # gui shows the VM window on the host
    command_timeout_seconds: int = Field(default=180, gt=0)  # one vmrun command (revert, start, copy)
    tools_timeout_seconds: int = Field(default=180, gt=0)  # waiting for VMware Tools after power-on
    # The single manual inspection window. It opens only after the automated execution and its
    # bounded observation have finished, and it keeps the VM running so the operator can inspect
    # the guest. Expiry, "finish inspection" and "stop analysis" all lead to telemetry + cleanup.
    inspection_seconds: int = Field(default=600, gt=0)
    # Controlled automatic sample execution inside the isolated Windows guest.
    # MUST stay False until real-VM network isolation, guest tooling, and cleanup/recovery
    # have been verified with concrete evidence.
    execution_enabled: bool = False
    guest_script_timeout_seconds: int = Field(default=60, gt=0)
    # How long the host waits for an explicit guest UAC approval before treating the elevation
    # prompt as timed out, terminating the pending launcher, and cleaning up.
    uac_timeout_seconds: int = Field(default=60, gt=0)
    # After a confirmed launch, how long to wait for the sample's interactive application window
    # to become available before reporting that it never appeared and cleaning up safely.
    window_timeout_seconds: int = Field(default=60, gt=0)
    process_poll_seconds: int = Field(default=3, gt=0)
    guest_tools_dir: str = "C:\\Sentinel"
    guest_preflight_script: str = ""
    guest_collector_script: str = ""
    guest_launcher_script: str = ""
    guest_work_dir: str = ""
    expected_vm_name: str = ""
    expected_vm_uuid: str = ""
    require_powered_off_snapshot: bool = True
    # Legacy switch kept so existing .env files still parse. When VMWARE_GUEST_PRIVILEGE is set
    # it wins; otherwise True means "standard" and False means "administrator".
    require_non_admin_guest: bool = True
    host_isolation_probe_targets: str = ""
    # Optional guest event telemetry. The reviewed guest collector writes a Sysmon JSONL export
    # to this path; empty disables import. Sentinel only reads the file, it never runs it.
    guest_telemetry_path: str = ""
    telemetry_max_bytes: int = Field(default=32 * 1024 * 1024, gt=0)
    telemetry_max_events: int = Field(default=10_000, gt=0)

    @property
    def expected_guest_privilege(self) -> Literal["standard", "administrator"]:
        """The configured guest role, resolved from the new setting or the legacy switch."""
        if self.guest_privilege is not None:
            return self.guest_privilege
        return "standard" if self.require_non_admin_guest else "administrator"

    @field_validator("guest_telemetry_path", "expected_vm_name", "expected_vm_uuid", "host_isolation_probe_targets")
    @classmethod
    def _clean_guest_path(cls, value: str) -> str:
        return value.strip()

    @field_validator("vmrun_path", "win_vmx_path")
    @classmethod
    def _resolve_path(cls, value: str) -> str:
        value = value.strip()
        if not value:
            return ""
        path = Path(value)
        return str(path if path.is_absolute() else (BACKEND_DIR / path).resolve())

    @field_validator(
        "guest_sample_dir",
        "guest_tools_dir",
        "guest_preflight_script",
        "guest_collector_script",
        "guest_launcher_script",
        "guest_work_dir",
    )
    @classmethod
    def _clean_guest_dir(cls, value: str) -> str:
        return value.strip().rstrip("\\/")

    @property
    def sample_dir(self) -> str:
        """Where the sample is copied inside the guest: the setting, else the guest user's Desktop."""
        return self.guest_sample_dir or f"C:\\Users\\{self.guest_user}\\Desktop"

    @property
    def tools_dir(self) -> str:
        return self.guest_tools_dir or "C:\\Sentinel"

    @property
    def preflight_script_path(self) -> str:
        return self.guest_preflight_script or f"{self.tools_dir}\\collector\\preflight-check.ps1"

    @property
    def collector_script_path(self) -> str:
        return self.guest_collector_script or f"{self.tools_dir}\\collector\\export-sysmon.ps1"

    @property
    def launcher_script_path(self) -> str:
        return self.guest_launcher_script or f"{self.tools_dir}\\collector\\launch-sample.ps1"

    @property
    def work_dir(self) -> str:
        return self.guest_work_dir or f"{self.tools_dir}\\run"

    @property
    def probe_targets_list(self) -> list[str]:
        return _csv(self.host_isolation_probe_targets)


class StaticSettings(_Group):
    """Static analysis engine. Every external tool is configured by an explicit path.

    A tool whose path is empty or wrong is not searched for anywhere else: its analyzer is
    reported as unavailable and skipped. Relative paths are resolved from the backend/ folder.
    """

    model_config = SettingsConfigDict(env_prefix="STATIC_", extra="ignore")

    # --- External tools (all optional at startup; see the startup tool check in the log)
    diec_path: str = ""  # Detect It Easy command-line executable (diec / diec.exe)
    die_db_dir: str = ""  # optional DIE signature folder, only used to record its hash
    capa_path: str = ""  # capa executable
    capa_rules_dir: str = ""  # optional, passed to capa with -r
    capa_signatures_dir: str = ""  # optional, passed to capa with -s (needed by the pip capa)
    yara_rules_dir: str = ""  # folder of .yar / .yara files (searched recursively)

    # --- Limits
    yara_timeout_seconds: int = Field(default=60, gt=0)
    yara_max_matches: int = Field(default=50, gt=0)
    capa_timeout_seconds: int = Field(default=600, gt=0)
    die_timeout_seconds: int = Field(default=60, gt=0)
    analyzer_timeout_seconds: int = Field(default=60, gt=0)
    # Bounds for the streaming string extractor (memory-safety caps).
    strings_max_count: int = Field(default=200000, gt=0)
    strings_max_length: int = Field(default=512, gt=0)
    strings_min_length: int = Field(default=5, gt=0)

    # --- Scoring policy
    scoring_config_dir: Path = Path("app/engines/static/config")
    scoring_config_version: str = "placeholder-v0"

    @field_validator("diec_path", "die_db_dir", "capa_path", "capa_rules_dir", "capa_signatures_dir", "yara_rules_dir")
    @classmethod
    def _resolve_tool_path(cls, value: str) -> str:
        value = value.strip()
        if not value:
            return ""
        path = Path(value)
        return str(path if path.is_absolute() else (BACKEND_DIR / path).resolve())

    @field_validator("scoring_config_dir")
    @classmethod
    def _resolve_dir(cls, value: Path) -> Path:
        return value if value.is_absolute() else (BACKEND_DIR / value).resolve()


class LlmSettings(_Group):
    """Local LLM narration settings for the AI reporting engine (never cloud, off by default)."""

    model_config = SettingsConfigDict(env_prefix="LLM_", extra="ignore")

    enabled: bool = False
    provider: Literal["ollama"] = "ollama"
    base_url: str = "http://127.0.0.1:11434"
    model: str = "qwen2.5:7b-instruct"
    timeout_seconds: int = Field(default=60, gt=0)
    max_retries: int = Field(default=2, ge=0, le=5)

    @field_validator("base_url")
    @classmethod
    def _clean_url(cls, value: str) -> str:
        return value.strip().rstrip("/")


class Settings:
    """Aggregate of all setting groups."""

    def __init__(self) -> None:
        self.app = AppSettings()
        self.mongo = MongoSettings()
        self.storage = StorageSettings()
        self.auth = AuthSettings()  # type: ignore[call-arg]
        self.jobs = JobsSettings()
        self.dynamic = DynamicSettings()
        self.vmware = VmwareSettings()
        self.static = StaticSettings()
        self.llm = LlmSettings()


@lru_cache
def get_settings() -> Settings:
    env_file = os.environ.get("ENV_FILE") or str(BACKEND_DIR / ".env")
    if Path(env_file).is_file():
        load_dotenv(env_file, override=False)
    return Settings()