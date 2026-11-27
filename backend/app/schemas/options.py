"""The options a user can send when starting an analysis, one model per mode.

- `StaticOptions`: has no detection settings. The required analyzers always run, so the user
  cannot switch checks off to get a friendlier result.
- `DynamicOptions`: the execution profile (`windows-auto` or `windows-manual`) and an optional
  observation time in seconds. This model only checks that the time is positive; the allowed
  range comes from the DYNAMIC_ settings and is enforced in the analysis service.

Both accept `generate_report`, and both reject unknown fields (`extra="forbid"`), so a typo or
an unexpected option causes a validation error instead of being ignored. There is no combined
"both" mode.
"""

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
