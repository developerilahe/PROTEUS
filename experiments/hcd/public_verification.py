"""Bounded HCD5 public transport: fixed destinations, durable attempts, no retries.

DNS uses Quad9 (9.9.9.9) over standard UDP/53 via dnspython. Google/Cloudflare/
Quad9 DoH (TCP/443) is egress-blocked in this environment (TLS handshake dropped),
so DoH is not used; UDP/53 to 9.9.9.9 is reachable and documented as a free public
resolver. HTTPS transport is retained only for the fixed IANA bootstrap and the
qualified Verisign RDAP bases. No connection is ever made to a resolved target.
"""
import hashlib
import http.client
import ipaddress
import json
from pathlib import Path
import socket
import ssl
from threading import Lock
import time
from urllib.parse import urlsplit

import dns.exception
import dns.flags
import dns.message
import dns.query

from core.inspection.network import is_prohibited_address
from core.mail_security.dns_client import validate_query_name
from .retention import RetentionStore, retained_json
from .verification import normalize_dns, normalize_rdap, TYPES

REPO = Path(__file__).resolve().parents[2]
BOOTSTRAP = "https://data.iana.org/rdap/dns.json"
# Services must be independently qualified before adding to this set.
RDAP_BASES = {"https://rdap.verisign.com/com/v1/", "https://rdap.verisign.com/net/v1/"}
# Qualified free public resolver; UDP/53 only (DoH/443 is egress-blocked here).
QUAD9_IP = "9.9.9.9"
QUAD9_PACE_HOST = "quad9-udp"


def quad9_udp(name, kind, timeout=6):
    """One bounded UDP DNS query to Quad9, shaped for normalize_dns.

    Returns (status, headers, payload, byte_length, error). NXDOMAIN/NODATA/
    SERVFAIL/REFUSED are conveyed as DoH-style Status codes so the existing
    normalizer classifies them without change. A timeout raises TimeoutError.
    """
    query = dns.message.make_query(name, TYPES[kind])
    try:
        response = dns.query.udp(query, QUAD9_IP, timeout=timeout)
    except dns.exception.Timeout:
        raise TimeoutError("quad9 udp timeout") from None
    except dns.exception.DNSException:
        return 0, {}, None, 0, "INVALID_RESPONSE"
    answers = []
    for rrset in response.answer:
        for rdata in rrset:
            answers.append({"name": rrset.name.to_text(),
                            "type": int(rrset.rdtype),
                            "TTL": rrset.ttl, "data": rdata.to_text()})
    authority = []
    for rrset in response.authority:
        for rdata in rrset:
            authority.append({"name": rrset.name.to_text(),
                              "type": int(rrset.rdtype),
                              "TTL": rrset.ttl, "data": rdata.to_text()})
    payload = {"Status": int(response.rcode()),
               "Question": [{"name": name + ".", "type": TYPES[kind]}],
               "Answer": answers, "Authority": authority,
               "TC": bool(response.flags & dns.flags.TC)}
    return 200, {}, payload, len(response.to_wire()), None


def rdap_route(domain, bootstrap, qualified=RDAP_BASES):
    tld = domain.rsplit(".", 1)[-1]
    for suffixes, bases in bootstrap.get("services", []):
        if tld in suffixes:
            return next((b for b in bases if b in qualified), None)
    return None


def validate_destination(url):
    p = urlsplit(url)
    if p.scheme != "https" or p.username or p.password or p.port not in (None, 443) or p.fragment:
        raise ValueError("unsafe public verification destination")
    permitted = (url == BOOTSTRAP or
                 p.hostname == "dns.google" and p.path == "/resolve" or
                 any(url.startswith(base + "domain/") or url == base + "help" for base in RDAP_BASES))
    if not permitted or ".." in p.path:
        raise ValueError("unqualified verification destination")
    return p


def pinned_json(url, timeout=8, max_bytes=262144):
    """TLS hostname validation with a vetted, pinned public service IP."""
    p = validate_destination(url)
    addresses = list(dict.fromkeys(i[4][0] for i in socket.getaddrinfo(
        p.hostname, 443, type=socket.SOCK_STREAM)))
    if not addresses or any(is_prohibited_address(ipaddress.ip_address(ip)) for ip in addresses):
        raise ValueError("prohibited service destination")
    conn = http.client.HTTPSConnection(p.hostname, timeout=timeout, context=ssl.create_default_context())
    sock = socket.create_connection((addresses[0], 443), timeout=timeout)
    try:
        conn.sock = conn._context.wrap_socket(sock, server_hostname=p.hostname)
        conn.request("GET", p.path + ("?" + p.query if p.query else ""),
                     headers={"Accept": "application/json, application/rdap+json",
                              "User-Agent": "PROTEUS-HCD5-Research/1.0"})
        response = conn.getresponse()
        body = response.read(max_bytes)
        headers = {k.lower(): v for k, v in response.getheaders()
                   if k.lower() in {"retry-after", "content-type"} or "ratelimit" in k.lower()}
        if len(body) >= max_bytes:
            return response.status, headers, None, len(body), "RESPONSE_LIMIT"
        try:
            payload = json.loads(body)
        except ValueError:
            payload = None
        return response.status, headers, payload, len(body), None
    finally:
        conn.close()
        sock.close()


class PublicVerification:
    """One cross-process execution owner; threads share this single instance."""
    def __init__(self, root, transport=pinned_json, dns_transport=quad9_udp):
        self.root = Path(root)
        self.store = RetentionStore(self.root)
        self.store.purge()
        self.dns_transport = dns_transport
        cohort = retained_json(self.root / "cohort.json")
        self.identities = {r["identity"] for r in cohort["candidates"]}
        self.domains = set(cohort["rdap_domains"])
        if len(self.identities) > 750 or len(self.domains) > 250:
            raise ValueError("cohort exceeds unique-identity ceiling")
        self.allowed_queries = {(name, kind) for name in self.identities for kind in TYPES}
        self.allowed_queries |= {("_dmarc." + r[key], "TXT") for r in cohort["candidates"]
                                 for key in ("identity", "registrable_domain")}
        self.expiry = self.store.deadline("cohort.json")
        self.path = self.root / "public-ledger.json"
        self.ledger = (retained_json(self.path) if self.path.exists() else
                       {"entries": {}, "bytes": 0, "blocked": [], "cache_hits": 0})
        self.lock = Lock()
        self.transport = transport
        self.reserved_bytes = 0
        self.next_time = {}
        self.cache = {}
        self._dirty = 0
        journal = self.root / "public-evidence.jsonl"
        if journal.exists():
            self.store.deadline(journal.name)
            for line in journal.read_text(encoding="utf-8").splitlines():
                row = json.loads(line)
                self.cache[row["key"]] = row["evidence"]
                # Reconstruct accounting for entries not yet flushed to the ledger.
                if row["key"] not in self.ledger["entries"]:
                    e = row.get("entry")
                    if not e:
                        ev = row["evidence"]
                        op = ("DNS" if "name" in ev and "type" in ev else
                              "BOOTSTRAP" if "sha256" in ev else "RDAP_HELP")
                        e = {"operation": op, "state": ev.get("state"),
                             "bytes": ev.get("bytes", 0), "seconds": ev.get("seconds", 0)}
                    self.ledger["entries"][row["key"]] = e
                    self.ledger["bytes"] += e.get("bytes", 0)
        self.store.register("public-evidence.jsonl", expires=self.expiry, parents=["cohort.json"])

    def save(self):
        self.store.write("public-ledger.json", self.ledger, expires=self.expiry, parents=["cohort.json"])
        self._dirty = 0
        counts = {}
        for e in self.ledger["entries"].values():
            counts[e["operation"]] = counts.get(e["operation"], 0) + 1
        public = {"checkpoint": "HCD5", "public_attempts": counts, "response_bytes": self.ledger["bytes"],
                  "cache_hits": self.ledger["cache_hits"], "blocked_services": self.ledger["blocked"],
                  "ceilings": {"DNS": 6000, "RDAP_HTTP": 350, "BYTES": 100_000_000},
                  "retries": 0, "redirects_followed": 0,
                  "latencies": {op: [e.get("seconds", 0) for e in self.ledger["entries"].values()
                                    if e["operation"] == op] for op in counts}}
        (REPO / "docs/peep/manifests/peep02_hcd5_verification_ledger.json").write_text(
            json.dumps(public, indent=2) + "\n", encoding="utf-8", newline="\n")

    def request(self, operation, url, normalize):
        p = validate_destination(url)
        key = hashlib.sha256(url.encode()).hexdigest()
        return self._execute(operation, key, p.hostname, lambda: self.transport(url), normalize)

    def _execute(self, operation, key, pace_host, call, normalize):
        with self.lock:
            if key in self.cache:
                self.ledger["cache_hits"] += 1
                return {**self.cache[key], "cache_reused": True}
            if key in self.ledger["entries"]:
                return {"state": "UNAVAILABLE", "reason": "previous attempted request; no implicit retry"}
            if pace_host in self.ledger["blocked"]:
                return {"state": "UNAVAILABLE", "reason": "service circuit open"}
            count = sum(e["operation"] == operation for e in self.ledger["entries"].values())
            rdap_count = sum(e["operation"] != "DNS" for e in self.ledger["entries"].values())
            if (operation == "DNS" and count >= 6000 or operation != "DNS" and rdap_count >= 350
                    or self.ledger["bytes"] + self.reserved_bytes + 262144 > 90_000_000):
                return {"state": "UNAVAILABLE", "reason": "public budget reserve reached"}
            if sum(f.stat().st_size for f in self.root.rglob("*") if f.is_file()) > 240_000_000:
                return {"state": "UNAVAILABLE", "reason": "storage reserve reached"}
            self.ledger["entries"][key] = {"operation": operation, "state": "ATTEMPT_RESERVED"}
            self.reserved_bytes += 262144
            # At most 5 QPS to public DNS and 0.2 QPS per RDAP registry.
            start_at = max(time.monotonic(), self.next_time.get(pace_host, 0))
            self.next_time[pace_host] = start_at + (.2 if operation == "DNS" else 5)
        delay = start_at - time.monotonic()
        if delay > 0:
            time.sleep(delay)  # documented rate pacing, never job polling
        started = time.monotonic()
        stamp = time.time()
        length = 0
        status = None
        headers = {}
        try:
            status, headers, payload, length, error = call()
            if status in (429, 401, 403) or status >= 500:
                with self.lock:
                    if pace_host not in self.ledger["blocked"]:
                        self.ledger["blocked"].append(pace_host)
            if status == 200 and payload is not None and not error:
                evidence = normalize(payload, stamp)
            else:
                evidence = {"state": error or {404: "NOT_FOUND", 429: "RATE_LIMITED",
                                               403: "REFUSED"}.get(status, "UNAVAILABLE"),
                            "http_status": status, "observed_epoch": stamp}
        except (TimeoutError, socket.timeout):
            evidence = {"state": "TIMEOUT", "observed_epoch": stamp}
        except (OSError, ValueError, http.client.HTTPException):
            evidence = {"state": "INVALID_RESPONSE", "observed_epoch": stamp}
        seconds = time.monotonic() - started
        with self.lock:
            self.reserved_bytes -= 262144
            self.ledger["bytes"] += length
            entry = self.ledger["entries"][key]
            entry.update(state=evidence["state"], seconds=seconds,
                         bytes=length, http_status=status, headers=headers)
            evidence.update(seconds=seconds, request_key=key, cache_reused=False)
            self.cache[key] = evidence
            with (self.root / "public-evidence.jsonl").open("a", encoding="utf-8", newline="\n") as f:
                f.write(json.dumps({"key": key, "evidence": evidence, "entry": entry}) + "\n")
            self._dirty += 1
            if self._dirty >= 40:
                self.save()
        return evidence

    def dns(self, name, kind):
        name = validate_query_name(name)
        if (name, kind) not in self.allowed_queries:
            raise ValueError("query outside frozen cohort")
        key = hashlib.sha256(("quad9-udp:" + name + "|" + kind).encode()).hexdigest()
        return self._execute("DNS", key, QUAD9_PACE_HOST,
                             lambda: self.dns_transport(name, kind),
                             lambda payload, stamp: normalize_dns(name, kind, payload, stamp))

    def bootstrap(self):
        return self.request("BOOTSTRAP", BOOTSTRAP, lambda p, t: {
            "state": "FOUND", "payload": p, "observed_epoch": t,
            "sha256": hashlib.sha256(json.dumps(p, sort_keys=True).encode()).hexdigest()})

    def rdap(self, domain, bootstrap):
        if domain not in self.domains:
            raise ValueError("RDAP domain outside frozen cohort")
        base = rdap_route(domain, bootstrap)
        if not base:
            return {"state": "UNSUPPORTED_OR_UNQUALIFIED", "domain": domain}
        return self.request("RDAP", base + "domain/" + domain,
                            lambda p, t: normalize_rdap(p, domain, base, t))
