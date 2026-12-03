from experiments.detection.visual import identify_text


def test_brand_aliases_are_normalized_and_boundary_matched():
    aliases = {"paypal": ["PayPal"], "microsoft": ["Microsoft"]}
    assert identify_text("PAYPAL sign in", aliases)["brand"] == "paypal"
    assert identify_text("notpaypal unrelated", aliases)["status"] == "UNKNOWN"


def test_common_word_and_unknown_rejection():
    aliases = {"apple": ["Apple", "Apple ID"]}
    assert identify_text("fresh apple", aliases, ["apple"])["status"] == "UNKNOWN"
    assert identify_text("Apple ID", aliases, ["apple"])["brand"] == "apple"


def test_multiple_provider_names_do_not_force_target_or_verdict():
    result = identify_text("Microsoft login, PayPal checkout",
                           {"paypal": ["PayPal"], "microsoft": ["Microsoft"]})
    assert result["status"] == "AMBIGUOUS"
    assert result["authorization"] == "UNKNOWN"
    assert result["phishing_classification"] == "NOT_COMPUTABLE"
