"""Disposable-only API launcher; verifies configuration before importing app."""
import json
import os
from pathlib import Path
import time

from scripts.eval.peep04_final_preflight import validate_environment
from db_safety import verify_test_database


def main():
    validate_environment(os.environ)
    if verify_test_database() != "B":
        raise ValueError("disposable_database_required")
    receipt = Path(os.environ["PROTEUS_ACCEPTANCE_RECEIPT"] + ".backend")
    receipt.write_text(json.dumps({
        "nonce": os.environ["PROTEUS_ACCEPTANCE_NONCE"], "backend_pid": os.getpid(),
        "database_verified": True, "created": time.time(),
    }), encoding="utf-8")
    import uvicorn
    uvicorn.run("app:app", host="127.0.0.1", port=8000, proxy_headers=False)


if __name__ == "__main__":
    main()
