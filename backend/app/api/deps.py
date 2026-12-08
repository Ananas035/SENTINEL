"""FastAPI dependencies: gives each request its settings, services and the signed-in user.

The endpoints never build repositories or services themselves; they declare one of the
`...Dep` types from this file and FastAPI supplies it. Everything is created per request from
the shared objects stored on `app.state` at startup (settings, database, sample storage, job
runner).

Provides:
- `SettingsDep`: the loaded settings.
- `AuthServiceDep` and `AnalysisServiceDep`: services wired to their repositories.
- `CurrentUser`: the authenticated user, or a 401 `not_authenticated` error.

Authentication: the session token is read from an `Authorization: Bearer ...` header if one is
present, otherwise from the httpOnly session cookie. The token is checked by the auth service;
this file only extracts it.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import Depends, Request

from app.core.config import Settings
from app.core.errors import AppError
from app.engines.dynamic.engine import DynamicEngine
from app.repositories.analysis_repository import AnalysisRepository
from app.repositories.dynamic_vm_repository import DynamicVmRepository
from app.repositories.result_repository import ResultRepository
from app.repositories.sample_repository import SampleRepository
from app.repositories.user_repository import UserRepository
from app.schemas.common import AnalysisMode
from app.services.analysis_service import AnalysisService
from app.services.auth_service import AuthService


def get_settings_dep(request: Request) -> Settings:
    return request.app.state.settings


SettingsDep = Annotated[Settings, Depends(get_settings_dep)]


def get_auth_service(request: Request, settings: SettingsDep) -> AuthService:
    return AuthService(UserRepository(request.app.state.db), settings.auth)


AuthServiceDep = Annotated[AuthService, Depends(get_auth_service)]


def get_analysis_service(request: Request, settings: SettingsDep) -> AnalysisService:
    state = request.app.state
    engine = state.engines.get(AnalysisMode.DYNAMIC)
    return AnalysisService(
        settings=settings,
        analyses=AnalysisRepository(state.db),
        samples=SampleRepository(state.db),
        results=ResultRepository(state.db),
        storage=state.storage,
        runner=state.runner,
        dynamic_engine=engine if isinstance(engine, DynamicEngine) else None,
        reporting_engine=getattr(state, "reporting", None),
        vm_state=DynamicVmRepository(state.db),
    )


AnalysisServiceDep = Annotated[AnalysisService, Depends(get_analysis_service)]


def _token_from_request(request: Request, cookie_name: str) -> str | None:
    header = request.headers.get("authorization", "")
    if header.lower().startswith("bearer "):
        return header[7:].strip() or None
    return request.cookies.get(cookie_name)


async def get_current_user(
    request: Request, settings: SettingsDep, auth: AuthServiceDep
) -> dict:
    user = await auth.user_from_token(_token_from_request(request, settings.auth.cookie_name))
    if user is None:
        raise AppError("not_authenticated", 401, "Sign in to continue")
    return user


CurrentUser = Annotated[dict, Depends(get_current_user)]
