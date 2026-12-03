import pytest

from scripts.eval.peep04_final_preflight import validate_environment, validate_receipt
from db_safety import ALL_DB_VARS


def environment():
    env = {k: "postgresql+asyncpg://fixture:fixture@127.0.0.1:55440/proteus" for k in ALL_DB_VARS}
    env.update(PROTEUS_ENV="development", PROTEUS_ACCEPTANCE_MODE="disposable-local",
               PROTEUS_API_TARGET="http://127.0.0.1:8000",
               PROTEUS_ACCEPTANCE_ORIGIN="http://127.0.0.1:3000",
               PROTEUS_ENABLE_EXPERIMENTAL_DISCOVERY="1",
               PROTEUS_ENABLE_EXPERIMENTAL_DETECTION="1",
               PYTHON_DOTENV_DISABLED="1", PROTEUS_ACCEPTANCE_NONCE="a"*32)
    return env


@pytest.mark.parametrize("key,value", [
    ("PROTEUS_API_TARGET", "https://proteus.up.railway.app"),
    ("PROTEUS_API_TARGET", ""),
    ("PROTEUS_ACCEPTANCE_ORIGIN", "http://localhost:3000"),
    ("PROTEUS_ENV", "production"),
    ("PYTHON_DOTENV_DISABLED", ""),
    ("HTTPS_PROXY", "http://proxy.test"),
    ("VITE_API_BASE_URL", "https://hosted.test"),
    ("NEON_DATABASE_URL", "redacted"),
    ("PROTEUS_DATABASE_URL", "postgresql://u:p@external.test/proteus"),
    ("PROTEUS_TEST_DATABASE_URL", "postgresql://u:p@127.0.0.1:55440/proteus?host=external.test"),
])
def test_unsafe_acceptance_environment_rejected(key, value):
    env = environment()
    env[key] = value
    with pytest.raises(ValueError):
        validate_environment(env)


def test_running_proxy_receipt_and_socket_owners_required():
    env = environment()
    validate_environment(env)
    receipt = dict(nonce=env["PROTEUS_ACCEPTANCE_NONCE"], created=100,
                   frontend=env["PROTEUS_ACCEPTANCE_ORIGIN"], api=env["PROTEUS_API_TARGET"],
                   host="127.0.0.1", proxy_count=1, pid=10, backend_pid=20, database_verified=True)
    validate_receipt(receipt, env, {3000: 10, 8000: 20}, 101)
    for key, value in [("api", "https://hosted.test"), ("pid", 99),
                       ("backend_pid", 99), ("nonce", "stale"), ("database_verified", False),
                       ("proxy_count", 2), ("created", -4000)]:
        with pytest.raises(ValueError):
            validate_receipt({**receipt, key: value}, env, {3000: 10, 8000: 20}, 101)
