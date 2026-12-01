"""Create a single-use invitation (administrative CLI).

Usage:
    python scripts/invite_user.py --email person@example.com [--expires-hours 168]

Requires PROTEUS_DATABASE_URL (application role). The raw token is printed once
to stdout for the administrator to deliver out-of-band; only its hash is stored.
"""
from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sqlalchemy.exc import IntegrityError

from auth.config import AuthSettings
from auth.service import create_invitation
from db.config import DatabaseConfigurationError, DatabaseSettings
from db.engine import DatabaseManager


async def _run(email: str, expires_hours: int) -> int:
    try:
        settings = DatabaseSettings.from_env(required=True)
    except DatabaseConfigurationError as exc:
        print(f"Database configuration error: {exc}", file=sys.stderr)
        return 2
    manager = DatabaseManager(settings)
    await manager.startup()
    if not manager.available:
        print("Database is unavailable", file=sys.stderr)
        await manager.shutdown()
        return 2
    try:
        async with manager.session() as db:
            invitation, token = await create_invitation(
                db, email=email, expires_in_hours=expires_hours
            )
            await db.commit()
            print(f"Invitation created for {invitation.email}")
            print(f"Expires at: {invitation.expires_at.isoformat()}")
            print("Raw token (deliver once, out-of-band):")
            print(token)
            base = AuthSettings.from_env().public_base_url
            print(f"Registration page: {base}/register#invite={token}")
    except IntegrityError:
        await db.rollback()
        print("An active invitation already exists for that email", file=sys.stderr)
        return 1
    finally:
        await manager.shutdown()
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Create a PROTEUS invitation")
    parser.add_argument("--email", required=True)
    parser.add_argument("--expires-hours", type=int, default=168)
    args = parser.parse_args()
    if args.expires_hours < 1 or args.expires_hours > 24 * 30:
        parser.error("--expires-hours must be between 1 and 720")
    return asyncio.run(_run(args.email, args.expires_hours))


if __name__ == "__main__":
    raise SystemExit(main())
