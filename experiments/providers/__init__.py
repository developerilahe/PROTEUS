"""Experimental provider clients (isolated from production code paths).

Nothing in this package is imported by the running application. Providers here
are bounded, offline-by-default and must never spend credits or call a live API
from tests/CI.
"""
