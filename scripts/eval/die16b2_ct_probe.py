"""Probe CT log pagination to find a working batch strategy."""
from __future__ import annotations

import json
import ssl
import urllib.request

ctx = ssl.create_default_context()
base = "https://ct.googleapis.com/logs/us1/argon2026h2/ct/v1/get-entries"
for start in (0, 100, 1000, 10000, 100000):
    url = "%s?start=%d&end=%d" % (base, start, start + 99)
    try:
        with urllib.request.urlopen(url, timeout=30, context=ctx) as r:
            d = json.loads(r.read())
        print("start=%d: %d entries" % (start, len(d.get("entries", []))))
    except Exception as e:
        print("start=%d: ERROR %s" % (start, e))
