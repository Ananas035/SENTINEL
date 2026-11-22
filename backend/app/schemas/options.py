"""Per-mode analysis options. Each mode has its own model; there is no shared 'both' mode."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class _Options(BaseModel):
    model_config = ConfigDict(extra="forbid")

    generate_report: bool = True


class StaticOptions(_Options):
    """Static analysis has no tunable detection settings: required analyzers always run."""


class DynamicOptions(_Options):
    execution_profile: Literal["windows-auto", "windows-manual"] = "windows-auto"
    # Bounds are enforced against env-configured limits in the service layer.
    observation_seconds: int | None = Field(default=None, gt=0)
