"""Test direct Kilo API call using urllib."""
from __future__ import annotations

import asyncio
import json
import os
import sys
import urllib.request
import urllib.error

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

KILO_API_KEY = os.environ.get("KILO_API_KEY", "")
KILO_BASE_URL = "https://ai-gateway.kilo.ai/api/v1/chat/completions"


def main():
    if not KILO_API_KEY:
        print("KILO_API_KEY not set")
        return
    
    print(f"KILO_API_KEY: {KILO_API_KEY[:20]}...")
    
    payload = {
        "model": "nvidia/nemotron-3.5-super-vl:free",
        "messages": [
            {"role": "system", "content": "You are a helpful assistant."},
            {"role": "user", "content": "Say hello in exactly 5 words."}
        ],
        "temperature": 0.2,
        "max_tokens": 100,
    }
    
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        KILO_BASE_URL,
        data=data,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {KILO_API_KEY}",
        },
        method="POST",
    )
    
    try:
        with urllib.request.urlopen(req, timeout=30.0) as response:
            body = response.read().decode("utf-8")
            print(f"Status: {response.status}")
            print(f"Response: {body[:1000]}")
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8")
        print(f"HTTP Error: {exc.code}")
        print(f"Response: {body[:1000]}")
    except Exception as exc:
        print(f"Error: {type(exc).__name__}: {exc}")


main()
