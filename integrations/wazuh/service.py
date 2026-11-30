"""Fail-open async worker hooks; filesystem operations run off the event loop."""
import asyncio
import logging

from .config import WazuhConfig
from .events import failure_event, scan_events
from .exporter import JsonlExporter

logger = logging.getLogger(__name__)


def _export(results, scan_id, organization_id):
    try:
        config = WazuhConfig.from_env()
        if not config.enabled:
            return 0
        events = (scan_events(results, organization_id) if results is not None else
                  [failure_event(scan_id, organization_id)])
        return JsonlExporter(config).write(events)
    except Exception:
        logger.warning("PROTEUS SIEM event generation unavailable; scan execution continues")
        return 0


async def export_scan(results, organization_id):
    return await asyncio.to_thread(_export, results, results.scan_id, organization_id)


async def export_failure(scan_id, organization_id):
    return await asyncio.to_thread(_export, None, scan_id, organization_id)
