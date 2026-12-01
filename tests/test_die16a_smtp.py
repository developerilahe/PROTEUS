"""DIE-16A: constrained SMTP delivery through a controlled TLS receiver."""
from __future__ import annotations

import os
import socket
import ssl
import uuid

import pytest
from tests.die16a_smtp_receiver import SMTPReceiver


@pytest.fixture
def smtp_env(monkeypatch, tmp_path):
    state = {}
    rx = SMTPReceiver(host="smtp.example", state=state, cert_dir=tmp_path)
    rx.start()
    original_connect = socket.create_connection
    original_resolve = None
    monkeypatch.setenv("PROTEUS_SMTP_HOST", "smtp.example")
    monkeypatch.setenv("PROTEUS_SMTP_SENDER", "proteus@example.com")
    monkeypatch.setenv("PROTEUS_SMTP_USERNAME", "controlled-user")
    monkeypatch.setenv("PROTEUS_SMTP_ALLOWED_DOMAINS", "example.com")
    monkeypatch.setenv("SSL_CERT_FILE", str(rx.cert))
    from core.integrations import smtp as smtp_mod
    original_resolve = smtp_mod.validated_addresses
    monkeypatch.setattr(smtp_mod, "validated_addresses",
                        lambda _h: [(socket.AF_INET, "93.184.216.34", "93.184.216.34")])
    monkeypatch.setattr(socket, "create_connection",
                        lambda address, *a, **k: original_connect(("127.0.0.1", rx.port), *a, **k))
    yield rx, state
    monkeypatch.undo()
    rx.stop()


def test_constrained_smtp_delivery_and_restrictions(smtp_env):
    from core.integrations.smtp import send_email, validate_recipient
    from core.integrations.protocol import DeliveryPolicyError
    rx, state = smtp_env
    delivery_id = str(uuid.uuid4())
    status = send_email("soc@example.com", b'{"event":"controlled"}',
                        "controlled-password-32bytes", delivery_id)
    assert status == 202
    assert "proteus@example.com" in state.get("mail_from", "")
    assert any("soc@example.com" in value for value in state.get("rcpt_to", []))
    assert "controlled-user" in state.get("auth_login", "") or "controlled-user" in state.get("auth_plain", "")
    assert any("proteus-event.json" in line for line in state.get("data", []))
    assert not any("controlled-password" in line for line in state.get("data", []))

    with pytest.raises(DeliveryPolicyError):
        validate_recipient("soc@elsewhere.example")

    state["reject_rcpt"] = True
    failed = send_email("soc@example.com", b"{}", "controlled-password-32bytes", str(uuid.uuid4()))
    assert failed == 400 or failed == 503
