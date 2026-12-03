"""Task 3 alternative domain discovery (research PoC).

Run ``python -m alt_discovery --help`` from the repository root.
"""
from .models import TOOL_NAME, TOOL_VERSION
from .pipeline import run_discovery

__all__ = ["TOOL_NAME", "TOOL_VERSION", "run_discovery"]
