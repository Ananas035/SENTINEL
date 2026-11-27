"""Authentication endpoints: register, login, logout and the current user.

Routes (under /api/auth): POST /register, POST /login, POST /logout, GET /me.

Sessions: after a successful register or login the server sets the session token in a cookie.
The cookie is httpOnly (JavaScript cannot read it), SameSite=Lax, has the configured lifetime
and is marked Secure when AUTH_COOKIE_SECURE is on (turn it on whenever the site uses HTTPS).
Logout deletes the cookie.

The password checks, hashing and token creation are done by `AuthService`; this file only
turns the result into HTTP responses. Responses use `UserOut`, which never includes the
password hash.
"""

from __future__ import annotations

from fastapi import APIRouter, Response

from app.api.deps import AuthServiceDep, CurrentUser, SettingsDep
from app.core.config import AuthSettings
from app.schemas.user import LoginIn, RegisterIn, UserOut

router = APIRouter(prefix="/auth", tags=["auth"])


def _set_session(response: Response, token: str, settings: AuthSettings) -> None:
    response.set_cookie(
        settings.cookie_name,
        token,
        max_age=settings.access_token_minutes * 60,
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
        path="/",
    )


@router.post("/register", response_model=UserOut, status_code=201)
async def register(body: RegisterIn, response: Response, auth: AuthServiceDep, settings: SettingsDep):
    user, token = await auth.register(body)
    _set_session(response, token, settings.auth)
    return user


@router.post("/login", response_model=UserOut)
async def login(body: LoginIn, response: Response, auth: AuthServiceDep, settings: SettingsDep):
    user, token = await auth.login(body)
    _set_session(response, token, settings.auth)
    return user


@router.post("/logout", status_code=204)
async def logout(response: Response, settings: SettingsDep) -> None:
    response.delete_cookie(settings.auth.cookie_name, path="/")


@router.get("/me", response_model=UserOut)
async def me(user: CurrentUser):
    return user
