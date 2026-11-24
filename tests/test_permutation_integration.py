from core.permutations import COMBO_TOKENS, generate
from core.lures import LURE_WORDS
from core.normalize import to_ascii


def test_lure_words_are_used_in_combosquatting():
    assert all(word in COMBO_TOKENS for word in LURE_WORDS)


def test_combo_generation_uses_localized_keywords():
    original_tokens = {
        "security", "verification", "support", "billing", "payment",
        "login", "account", "wallet", "recovery", "portal", "help",
        "auth", "safe", "trust",
    }
    localized_tokens = [word for word in LURE_WORDS if word not in original_tokens]
    assert localized_tokens

    token = localized_tokens[0]
    expected_domain = to_ascii(f"pashabank{token}.az")
    candidates = generate("pashabank.az", max_candidates=5000)

    assert any(
        candidate.ascii_form == expected_domain
        and candidate.technique == "combosquatting"
        for candidate in candidates
    )


def test_generated_candidates_are_unique():
    candidates = generate("pashabank.az", max_candidates=5000)
    domains = [candidate.ascii_form for candidate in candidates]
    assert len(domains) == len(set(domains))


def test_candidate_limit_is_preserved():
    assert len(generate("pashabank.az", max_candidates=100)) <= 100


def test_candidate_provenance_is_preserved():
    candidates = generate("pashabank.az", max_candidates=5000)
    assert candidates
    assert all(candidate.provenance for candidate in candidates)


def test_generator_is_deterministic():
    assert generate("pashabank.az", max_candidates=500) == generate(
        "pashabank.az", max_candidates=500
    )
