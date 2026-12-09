"""Ensures repo root is on sys.path so `import core` works under pytest."""
import sys
from pathlib import Path

_ROOT = Path(__file__).parent
sys.path.insert(0, str(_ROOT))

# DDI-02B.4: tests/evaluation is itself a package named "evaluation". When both
# test trees are collected in one pytest run, pytest inserts `tests/` at
# sys.path[0] and that package shadows the repository's evaluation package.
# Pin the real package first, then expose the test package as an additional
# submodule search path so `evaluation.test_baseline` still imports. This keeps
# both suites working without adding tests/__init__.py (which would break the
# many bare `import test_<name>` statements in tests/).
import evaluation as _evaluation

_TEST_EVALUATION = _ROOT / "tests" / "evaluation"
if _TEST_EVALUATION.is_dir():
    _test_path = str(_TEST_EVALUATION)
    if _test_path not in list(_evaluation.__path__):
        _evaluation.__path__.append(_test_path)
