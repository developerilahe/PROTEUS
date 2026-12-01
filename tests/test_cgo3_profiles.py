from copy import deepcopy
import sys
from pathlib import Path
import pytest
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts.eval.peep02_cgo3_profiles import validate_registry
from evaluation.generation_patterns import expand
from evaluation.generation_allocation_guarded import allocate_guarded


def registry():
    return {"schema": "cgo3-brand-registry-v1", "profiles": [{
        "id": "example", "official_name": "Example & Co.",
        "official_primary_domain": "example.co.uk", "dns_representations": ["example"],
        "provenance": [{"url": "https://example.co.uk/about", "sha256": "a"*64}],
    }]}


def test_independent_punctuation_representation_and_provenance():
    assert validate_registry(registry())["profiles"][0]["dns_representations"] == ["example"]
    bad = deepcopy(registry())
    bad["profiles"][0]["provenance"] = []
    with pytest.raises(ValueError, match="provenance"):
        validate_registry(bad)


def test_invalid_dns_alias_rejected():
    bad = registry()
    bad["profiles"][0]["dns_representations"] = ["example&co"]
    with pytest.raises(ValueError, match="DNS"):
        validate_registry(bad)


def test_real_expansion_keeps_tld_family_with_duplicate_prefix():
    rows, trace = expand("example", 500, verified_alias=True,
                         allocator=allocate_guarded, base_domain="example.co.uk")
    assert len(rows) == 500
    assert trace["accepted"]["tld"] >= 50
    assert all(v >= 50 for v in trace["accepted"].values())


def test_verified_short_alias_is_valid_without_weakening_default():
    rows, _ = expand("bt", 50, verified_alias=True, base_domain="bt.com")
    assert rows
    with pytest.raises(ValueError):
        expand("bt", 50)
