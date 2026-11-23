"""PROTEUS database package.

CP1 intentionally contains no business models. The package provides
configuration, declarative metadata, asynchronous engine/session management,
and a reserved FastAPI dependency.
"""
from .base import Base
from .config import DatabaseConfigurationError, DatabaseSettings
from .engine import DatabaseManager, DatabaseUnavailableError

__all__ = [
    "Base",
    "DatabaseConfigurationError",
    "DatabaseManager",
    "DatabaseSettings",
    "DatabaseUnavailableError",
]
