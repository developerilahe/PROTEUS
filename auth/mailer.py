"""Email delivery abstraction.

CP2 does not claim production email delivery. The default mailer is
``UnconfiguredMailer``; development can opt into a file outbox that is not
served by the API and is excluded from Git. Reset tokens are never logged or
returned by HTTP responses.
"""
from __future__ import annotations

import secrets
from pathlib import Path
from typing import Protocol

from .config import AuthSettings


class MailerUnavailable(RuntimeError):
    pass


class Mailer(Protocol):
    def send(self, *, to: str, subject: str, body: str) -> None: ...


class UnconfiguredMailer:
    def send(self, *, to: str, subject: str, body: str) -> None:
        raise MailerUnavailable("Email delivery is not configured")


class FileMailer:
    """Development-only outbox. Never used to claim delivery in production."""

    def __init__(self, directory: Path) -> None:
        self.directory = directory

    def send(self, *, to: str, subject: str, body: str) -> None:
        self.directory.mkdir(parents=True, exist_ok=True)
        name = f"{secrets.token_hex(8)}.txt"
        path = self.directory / name
        path.write_text(
            f"To: {to}\nSubject: {subject}\n\n{body}\n", encoding="utf-8"
        )
        try:
            path.chmod(0o600)
        except OSError:
            pass


def get_mailer(settings: AuthSettings) -> Mailer:
    if settings.mailer == "file":
        return FileMailer(settings.dev_mail_dir)
    return UnconfiguredMailer()
