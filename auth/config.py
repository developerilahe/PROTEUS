"""Authentication configuration from environment variables.

No secrets are stored here. Cookie names and flags are derived from the
deployment environment; production must set an explicit origin allowlist.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


class AuthConfigurationError(RuntimeError):
    pass


def _bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return default
    if raw in {"1", "true", "yes", "on"}:
        return True
    if raw in {"0", "false", "no", "off"}:
        return False
    raise AuthConfigurationError(f"{name} must be a boolean")


def _int(name: str, default: int, *, minimum: int = 1) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise AuthConfigurationError(f"{name} must be an integer") from exc
    if value < minimum:
        raise AuthConfigurationError(f"{name} must be >= {minimum}")
    return value


@dataclass(frozen=True)
class AuthSettings:
    environment: str
    cookie_secure: bool
    session_cookie: str
    csrf_cookie: str
    same_site: str
    session_idle_minutes: int
    session_absolute_days: int
    allowed_origins: tuple[str, ...]
    public_base_url: str
    mailer: str
    dev_mail_dir: Path

    @classmethod
    def from_env(cls) -> "AuthSettings":
        environment = os.environ.get("PROTEUS_ENV", "development").strip().lower()
        secure_default = environment == "production"
        cookie_secure = _bool("PROTEUS_COOKIE_SECURE", secure_default)
        same_site = os.environ.get("PROTEUS_COOKIE_SAMESITE", "lax").strip().lower()
        if same_site not in {"lax", "strict", "none"}:
            raise AuthConfigurationError("PROTEUS_COOKIE_SAMESITE must be lax, strict, or none")
        if same_site == "none" and not cookie_secure:
            raise AuthConfigurationError("SameSite=None requires a Secure cookie")

        session_cookie = os.environ.get(
            "PROTEUS_SESSION_COOKIE_NAME",
            "__Host-proteus_session" if cookie_secure else "proteus_session",
        ).strip()
        csrf_cookie = os.environ.get(
            "PROTEUS_CSRF_COOKIE_NAME",
            "__Host-proteus_csrf" if cookie_secure else "proteus_csrf",
        ).strip()
        if not session_cookie or not csrf_cookie:
            raise AuthConfigurationError("cookie names must not be empty")
        if (session_cookie.startswith("__Host-") or csrf_cookie.startswith("__Host-")) and not cookie_secure:
            raise AuthConfigurationError("__Host- cookies require Secure")

        raw_origins = os.environ.get(
            "PROTEUS_ALLOWED_ORIGINS",
            "http://127.0.0.1:3000,http://localhost:3000,http://127.0.0.1:8000,http://localhost:8000",
        )
        origins = tuple(
            origin.strip().rstrip("/")
            for origin in raw_origins.split(",")
            if origin.strip()
        )
        if not origins:
            raise AuthConfigurationError("PROTEUS_ALLOWED_ORIGINS must not be empty")

        mailer = os.environ.get("PROTEUS_MAILER", "unconfigured").strip().lower()
        if mailer not in {"unconfigured", "file"}:
            raise AuthConfigurationError("PROTEUS_MAILER must be 'unconfigured' or 'file'")
        dev_mail_dir = Path(
            os.environ.get("PROTEUS_DEV_MAIL_DIR", str(REPO_ROOT / "data" / "dev-mail"))
        )

        return cls(
            environment=environment,
            cookie_secure=cookie_secure,
            session_cookie=session_cookie,
            csrf_cookie=csrf_cookie,
            same_site=same_site,
            session_idle_minutes=_int("PROTEUS_SESSION_IDLE_MINUTES", 480),
            session_absolute_days=_int("PROTEUS_SESSION_ABSOLUTE_DAYS", 30),
            allowed_origins=origins,
            public_base_url=os.environ.get(
                "PROTEUS_PUBLIC_BASE_URL", "http://127.0.0.1:3000"
            ).rstrip("/"),
            mailer=mailer,
            dev_mail_dir=dev_mail_dir,
        )
