"""Administrator-constrained, pinned implicit-TLS SMTP transport."""
import os
import smtplib
import socket
import ssl
import time
import uuid

from core.discovery.secure_http import validated_addresses
from core.inspection.network import NavigationBlocked
from .protocol import DeliveryPolicyError
from .transport import email_message


def _domains():
    return {item.strip().lower() for item in os.environ.get("PROTEUS_SMTP_ALLOWED_DOMAINS", "").split(",")
            if item.strip()}


def validate_recipient(recipient):
    domains = _domains()
    sender = os.environ.get("PROTEUS_SMTP_SENDER", "")
    if not domains or not sender:
        raise DeliveryPolicyError("smtp_not_configured")
    email_message(sender, recipient, b"{}", str(uuid.uuid4()), allowed_domains=domains)


class _PinnedSMTP(smtplib.SMTP_SSL):
    def _get_socket(self, host, port, timeout):
        self.deadline = time.monotonic() + 15
        try:
            approved = validated_addresses(host)
        except NavigationBlocked:
            raise DeliveryPolicyError("smtp_destination_blocked") from None
        raw = socket.create_connection((approved[0][1], port), timeout=3)
        try:
            return self.context.wrap_socket(raw, server_hostname=host)
        except BaseException:
            raw.close()
            raise

    def getreply(self):
        # Bound the entire SMTP exchange, including slow multiline responses.
        total, line, last_code = 0, bytearray(), None
        messages = []
        while total < 16384:
            remaining = self.deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("smtp_timeout")
            self.sock.settimeout(min(3, remaining))
            byte = self.sock.recv(1)
            if not byte:
                raise smtplib.SMTPServerDisconnected("smtp_disconnected")
            total += 1
            line.extend(byte)
            if byte != b"\n":
                continue
            if len(line) < 5 or not line[:3].isdigit() or line[3] not in (32, 45):
                raise DeliveryPolicyError("invalid_smtp_response")
            code = int(line[:3])
            if last_code is not None and code != last_code:
                raise DeliveryPolicyError("invalid_smtp_response")
            last_code = code
            messages.append(bytes(line[4:]).strip())
            if line[3] == 32:
                return code, b"\n".join(messages)
            line.clear()
        raise DeliveryPolicyError("smtp_response_too_large")


def send_email(recipient, body, secret, delivery_id):
    validate_recipient(recipient)
    host = os.environ.get("PROTEUS_SMTP_HOST", "")
    username = os.environ.get("PROTEUS_SMTP_USERNAME", "")
    if not host or not username or any(ord(c) < 32 for c in username):
        raise DeliveryPolicyError("smtp_not_configured")
    message = email_message(os.environ["PROTEUS_SMTP_SENDER"], recipient, body,
                            delivery_id, allowed_domains=_domains())
    try:
        with _PinnedSMTP(host, 465, timeout=3, context=ssl.create_default_context()) as smtp:
            smtp.login(username, secret)
            refused = smtp.send_message(message)
            if refused:
                return 400
    except smtplib.SMTPResponseException as exc:
        return 503 if 400 <= exc.smtp_code < 500 else 400
    except smtplib.SMTPException:
        return 503
    return 202
