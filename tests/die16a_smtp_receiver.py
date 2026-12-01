"""Controlled loopback TLS SMTP receiver for DIE-16A SMTP validation."""
from __future__ import annotations

import base64
import socket
import socketserver
import ssl
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


def make_cert(host: str, out_dir: Path):
    out_dir.mkdir(parents=True, exist_ok=True)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(datetime.now(timezone.utc) - timedelta(minutes=1))
            .not_valid_after(datetime.now(timezone.utc) + timedelta(hours=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                         content_commitment=False, data_encipherment=False,
                                         key_encipherment=False, key_agreement=False,
                                         encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
            .sign(key, hashes.SHA256()))
    crt, k = out_dir / f"{host}.crt", out_dir / f"{host}.key"
    crt.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    k.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                   serialization.PrivateFormat.PKCS8,
                                   serialization.NoEncryption()))
    return crt, k


class SMTPReceiver:
    def __init__(self, host="smtp.example", port=0, state=None, cert_dir=None):
        self.host = host
        self.state = state if state is not None else {}
        cert_dir = Path(cert_dir) if cert_dir else Path(__import__("tempfile").gettempdir()) / "proteus-smtp"
        self.cert, self.key = make_cert(host, cert_dir)
        server = self
        class Handler(socketserver.StreamRequestHandler):
            def send(self, line):
                self.wfile.write((line + "\r\n").encode()); self.wfile.flush()
            def handle(self):
                self.send("220 proteus-controlled ESMTP")
                data_mode = False
                while True:
                    raw = self.rfile.readline()
                    if not raw:
                        break
                    line = raw.decode("utf-8", "replace").rstrip("\r\n")
                    if data_mode:
                        if line == ".":
                            data_mode = False
                            self.send("250 2.0.0 accepted")
                        else:
                            server.state.setdefault("data", []).append(line)
                        continue
                    upper = line.upper()
                    if upper.startswith("EHLO") or upper.startswith("HELO"):
                        self.send("250-proteus-controlled")
                        self.send("250-AUTH PLAIN LOGIN")
                        self.send("250 SIZE 262144")
                    elif upper.startswith("AUTH PLAIN"):
                        try:
                            payload = base64.b64decode(line.split()[-1]).decode()
                            server.state["auth_plain"] = payload.replace("\x00", "|")
                        except Exception:
                            pass
                        self.send("235 2.7.0 authenticated")
                    elif upper.startswith("AUTH LOGIN"):
                        self.send("334 VXNlcm5hbWU6")
                        user = base64.b64decode(self.rfile.readline().strip()).decode()
                        self.send("334 UGFzc3dvcmQ6")
                        pw = base64.b64decode(self.rfile.readline().strip()).decode()
                        server.state["auth_login"] = f"{user}|{pw}"
                        self.send("235 2.7.0 authenticated")
                    elif upper.startswith("MAIL FROM"):
                        server.state["mail_from"] = line
                        self.send("250 2.1.0 ok")
                    elif upper.startswith("RCPT TO"):
                        server.state.setdefault("rcpt_to", []).append(line)
                        if server.state.get("reject_rcpt"):
                            self.send("550 5.1.1 rejected")
                        else:
                            self.send("250 2.1.5 ok")
                    elif upper == "DATA":
                        data_mode = True
                        self.send("354 End with <CRLF>.<CRLF>")
                    elif upper == "QUIT":
                        self.send("221 2.0.0 bye")
                        break
                    elif upper.startswith("NOOP") or upper.startswith("RSET"):
                        self.send("250 2.0.0 ok")
                    else:
                        self.send("500 5.5.2 unrecognized")
        class Server(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True
        self.server = Server(("127.0.0.1", port), Handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(self.cert), str(self.key))
        self.server.socket = ctx.wrap_socket(self.server.socket, server_side=True)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @property
    def port(self):
        return self.server.server_address[1]

    def start(self):
        self.thread.start()

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        assert not self.thread.is_alive(), "SMTP receiver thread leaked"
