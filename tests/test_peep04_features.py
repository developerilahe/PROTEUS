"""Offline feature contracts: target-independent and bounded."""
import socket

import pytest

from core.experimental.detection_features import extract


def test_static_context_and_destinations_without_network(monkeypatch):
    def blocked(*args, **kwargs):
        raise AssertionError("archived extraction attempted network")
    monkeypatch.setattr(socket.socket, "connect", blocked)
    result = extract("https://example.test/login", """
      <title>Account verification</title><script>steal_secret()</script>
      <h1>Confirm your account</h1><form action="https://other.test/post">
      <input type="password" name="password"><input name="credit_card">
      </form>""")
    assert "account verification" in result["text"]
    assert "steal_secret" not in result["text"]
    assert result["html_features"]["cross_origin_forms"] == 1
    assert result["html_features"]["password_inputs"] == 1
    assert result["html_features"]["sensitive_inputs"] >= 1
    assert result["html_status"] == "AVAILABLE"


def test_missing_and_blocked_are_not_benign():
    assert extract("https://example.test", None)["html_status"] == "MISSING"
    assert extract("https://example.test", "")["html_status"] == "EMPTY"
    assert extract("https://example.test", "<title>Access denied</title>")["html_status"] == "BLOCKED"


def test_bounded_input_and_unknown_url():
    assert extract("https://example.test", "a" * 2_000_001)["html_status"] == "OVERSIZE"
    with pytest.raises(ValueError, match="URL"):
        extract("javascript:alert(1)", "")


def test_feature_reproducibility_and_target_exclusion():
    first = extract("https://example.test/a?x=2", "<p>Welcome</p>")
    assert first == extract("https://example.test/a?x=2", "<p>Welcome</p>")
    with pytest.raises(TypeError):
        extract("https://example.test", "", target="PayPal")


def test_password_presence_is_evidence_not_a_verdict():
    result = extract("https://official.test", "<form><input type=password></form>")
    assert result["html_features"]["password_inputs"] == 1
    assert "classification" not in result
    assert "authorization" not in result


def test_inserted_text_separators_cannot_exceed_model_limit():
    result = extract("https://example.test", "<p>word</p>" * 30000)
    assert len(result["text"]) <= 100_000
