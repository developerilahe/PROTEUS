import sys
from pathlib import Path
import pytest
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from evaluation.generation_learning import fit_patterns


def profiles():
    return {b: {"dns_representations": [b]} for b in ("alpha", "bravo", "charlie")}


def test_supported_structure_generalizes_without_retaining_identities():
    rows = [{"brand": b, "hostname": f"{b}-account-update.net", "partition": "development", "label": "phish"}
            for b in profiles()]
    model = fit_patterns(rows, profiles())
    assert "{brand}-account-update" in model["compositions"]
    assert model["support"]["context"] == 3
    assert all(b not in str(model) for b in profiles())


def test_sparse_and_arbitrary_suffixes_cannot_be_memorized():
    rows = [{"brand": b, "hostname": f"{b}-secretunique.net", "partition": "development", "label": "phish"}
            for b in profiles()]
    assert not fit_patterns(rows, profiles())["compositions"]
    rows = [{"brand": "alpha", "hostname": "alpha-login.net", "partition": "development", "label": "phish"}] * 20
    assert not fit_patterns(rows, profiles())["compositions"]


def test_validation_and_acceptance_never_fit():
    for partition in ("validation", "acceptance"):
        with pytest.raises(ValueError, match="development"):
            fit_patterns([{"partition": partition}], profiles())


def test_benign_and_unlabelled_rows_never_support_patterns():
    for label in ("benign", None):
        rows = [{"brand": b, "hostname": f"{b}-account-update.net",
                 "partition": "development", "label": label} for b in profiles()]
        assert not fit_patterns(rows, profiles())["support"]
