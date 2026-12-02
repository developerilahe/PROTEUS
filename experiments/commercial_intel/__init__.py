"""Standalone proof-of-concept clients for validated commercial intelligence APIs.

All modules in this package are strictly isolated from PROTEUS's production
FastAPI runtime, scoring pipeline, and database layer. They rely exclusively on
the Python standard library (with optional ``certifi`` CA bundle support when
installed) and read credentials solely from environment variables or an
explicitly provided ``.env`` file.
"""
from __future__ import annotations

PRODUCTION_INTEGRATED = False
PACKAGE_VERSION = "0.1.0"

__all__ = ["PACKAGE_VERSION", "PRODUCTION_INTEGRATED"]
