"""Controlled local SOC receiver for PROTEUS webhook validation.

Runs an HTTPS server on 127.0.0.1 that verifies PROTEUS signatures and logs
events. Use this to observe real delivery without any external service.

Usage:
  python scripts/dev/soc_receiver.py --port 9443 --secret "your-32-byte-secret"
Then configure a PROTEUS integration with destination:
  https://soc.example/events  (or use --host to match)

This tool performs NO external network access and stores NO secrets.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import ssl
import threading
import uuid
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

SIGNATURE_WINDOW = 300


def generate_cert(host: str, out_dir: Path):
    out_dir.mkdir(parents=True, exist_ok=True)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(datetime.now(timezone.utc) - timedelta(minutes=1))
            .not_valid_after(datetime.now(timezone.utc) + timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True,
                                         crl_sign=True, content_commitment=False,
                                         data_encipherment=False, key_encipherment=False,
                                         key_agreement=False, encipher_only=False,
                                         decipher_only=False), critical=True)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
            .sign(key, hashes.SHA256()))
    cert_path = out_dir / f"{host}.crt"
    key_path = out_dir / f"{host}.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                         serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption()))
    return cert_path, key_path


class Receiver(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        if length > 262144:
            self.send_response(413); self.end_headers(); return
        body = self.rfile.read(length)
        delivery_id = self.headers.get("X-Proteus-Delivery-Id", "")
        timestamp = self.headers.get("X-Proteus-Timestamp", "")
        signature = self.headers.get("X-Proteus-Signature", "")
        now = int(datetime.now(timezone.utc).timestamp())
        verified = False
        try:
            ts = int(timestamp)
            if abs(now - ts) <= SIGNATURE_WINDOW:
                prefix = f"v1.{ts}.{delivery_id}.".encode()
                expected = "v1=" + hmac.new(self.server.secret, prefix + body,
                                           hashlib.sha256).hexdigest()
                verified = hmac.compare_digest(expected, signature)
        except (ValueError, TypeError):
            pass
        try:
            event = json.loads(body)
        except json.JSONDecodeError:
            event = {"_raw": body.decode("utf-8", "replace")}
        record = {
            "received_at": datetime.now(timezone.utc).isoformat(),
            "path": self.path,
            "verified_signature": verified,
            "delivery_id": delivery_id,
            "timestamp": timestamp,
            "event_id": event.get("event_id"),
            "event_type": event.get("event_type"),
            "organization_id": event.get("organization_id"),
            "canonical_entities": event.get("canonical_entities"),
            "observed_at": event.get("observed_at"),
            "category": event.get("category"),
            "downstream_incident_created": event.get("downstream_incident_created"),
            "restrictions": event.get("restrictions"),
            "body_bytes": len(body),
        }
        self.server.records.append(record)
        self.server.log_path.parent.mkdir(parents=True, exist_ok=True)
        with self.server.log_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, sort_keys=True) + "\n")
        print(json.dumps(record, indent=2, sort_keys=True))
        self.send_response(202)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="soc.example", help="TLS SNI hostname")
    parser.add_argument("--port", type=int, default=9443)
    parser.add_argument("--secret", required=True, help="Shared signing secret (>=32 bytes)")
    parser.add_argument("--log", default="soc_events.jsonl", help="JSONL output path")
    args = parser.parse_args()
    if len(args.secret.encode()) < 32:
        raise SystemExit("Secret must be at least 32 bytes")
    out_dir = Path(tempfile_dir := __import__("tempfile").gettempdir()) / "proteus-soc"
    cert_path, key_path = generate_cert(args.host, out_dir)
    log_path = Path(args.log).resolve()
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Receiver)
    server.secret = args.secret.encode()
    server.records = []
    server.log_path = log_path
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert_path, key_path)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    print(f"SOC receiver listening on https://127.0.0.1:{args.port}")
    print(f"TLS SNI hostname: {args.host}")
    print(f"Log file: {log_path}")
    print("Configure PROTEUS integration destination: https://{host}/events".format(host=args.host))
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
