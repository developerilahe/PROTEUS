from core.permutations import generate
from core.discovery.deduplication import deduplicate_candidates


def test_no_duplicate_ascii_domains():
    candidates = generate("acmecorp.com")

    result = deduplicate_candidates(candidates)

    domains = [c.ascii_form for c in result]

    assert len(domains) == len(set(domains))


def test_provenance_is_preserved():
    candidates = generate("acmecorp.com")

    result = deduplicate_candidates(candidates)

    assert all(c.provenance for c in result)
