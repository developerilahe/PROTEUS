"""Experimental bounded URL/HTML features; no scripts or remote assets execute."""
from __future__ import annotations

import math
import re
from collections import Counter
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

VERSION = "peep04-static-v2"
MAX_HTML_BYTES = 2_000_000
MAX_TEXT_CHARS = 100_000
TERMS = ("account", "verify", "confirm", "password", "login", "signin",
         "payment", "card", "wallet", "urgent", "suspended", "security")
SENSITIVE = re.compile(r"password|credit.?card|card.?number|cvv|ssn|social.?security|seed|mnemonic", re.I)
BLOCKED = re.compile(r"access denied|403 forbidden|just a moment|checking your browser", re.I)


class StaticPage(HTMLParser):
    def __init__(self, url: str):
        super().__init__(convert_charrefs=True)
        self.url = url
        self.host = urlsplit(url).hostname
        self.hidden_depth = 0
        self.chars = 0
        self.parts: list[str] = []
        self.counts = Counter({
            "forms": 0, "cross_origin_forms": 0, "password_inputs": 0,
            "sensitive_inputs": 0, "hidden_inputs": 0, "inputs": 0,
            "static_redirects": 0, "iframes": 0, "encoded_indicators": 0,
        })

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag in ("script", "style", "noscript"):
            self.hidden_depth += 1
        if tag == "form":
            self.counts["forms"] += 1
            action = attrs.get("action") or ""
            try:
                destination = urlsplit(urljoin(self.url, action))
                if destination.hostname and destination.hostname != self.host:
                    self.counts["cross_origin_forms"] += 1
            except ValueError:
                self.counts["invalid_form_actions"] += 1
        if tag == "input":
            self.counts["inputs"] += 1
            kind = (attrs.get("type") or "text").lower()
            self.counts["password_inputs"] += int(kind == "password")
            self.counts["hidden_inputs"] += int(kind == "hidden")
            semantic = " ".join(attrs.get(k) or "" for k in ("type", "name", "id", "placeholder", "autocomplete"))
            self.counts["sensitive_inputs"] += int(bool(SENSITIVE.search(semantic)))
        if tag == "iframe":
            self.counts["iframes"] += 1
        if tag == "meta":
            self.counts["static_redirects"] += int((attrs.get("http-equiv") or "").lower() == "refresh")
            if (attrs.get("name") or "").lower() in ("description", "keywords"):
                self._text(attrs.get("content") or "")

    def handle_endtag(self, tag):
        if tag in ("script", "style", "noscript") and self.hidden_depth:
            self.hidden_depth -= 1

    def _text(self, text: str):
        remaining = MAX_TEXT_CHARS - self.chars
        if remaining > 0:
            bounded = text[:remaining]
            self.parts.append(bounded)
            self.chars += len(bounded)

    def handle_data(self, data):
        if not self.hidden_depth:
            self._text(data)


def extract(url: str, html: str | None) -> dict:
    if not isinstance(url, str) or len(url) > 8192:
        raise ValueError("invalid or oversized URL")
    try:
        parsed = urlsplit(url)
        host = parsed.hostname
    except ValueError as exc:
        raise ValueError("invalid URL") from exc
    if parsed.scheme not in ("http", "https") or not host:
        raise ValueError("HTTP URL with hostname required")
    url = url.lower()
    counts = Counter(host)
    entropy = -sum((n / len(host)) * math.log2(n / len(host)) for n in counts.values())
    url_features = {
        "length": len(url), "host_length": len(host),
        "host_depth": host.count("."), "hyphens": host.count("-"),
        "digit_fraction": sum(c.isdigit() for c in host) / len(host),
        "host_entropy": entropy, "path_length": len(parsed.path),
        "query_length": len(parsed.query), "query_pairs": parsed.query.count("&") + bool(parsed.query),
        "at_signs": url.count("@"), "percent_encoding": url.count("%"),
        "punycode": int("xn--" in host), "https": int(parsed.scheme == "https"),
    }
    for term in TERMS:
        url_features[f"term_{term}"] = int(term in url)
    result = {"version": VERSION, "url": url, "url_features": url_features,
              "text": "", "html_features": {}, "html_status": "MISSING"}
    if html is None:
        return result
    if not isinstance(html, str):
        raise ValueError("archived HTML must be text or None")
    if not html.strip():
        result["html_status"] = "EMPTY"
        return result
    if len(html) > MAX_HTML_BYTES or len(html.encode("utf-8")) > MAX_HTML_BYTES:
        result["html_status"] = "OVERSIZE"
        return result
    parser = StaticPage(url)
    try:
        parser.feed(html)
        parser.close()
    except (ValueError, AssertionError):
        result["html_status"] = "MALFORMED"
        return result
    text = re.sub(r"\s+", " ", " ".join(parser.parts)).strip().lower()[:MAX_TEXT_CHARS]
    features = dict(parser.counts)
    features["text_length"] = len(text)
    features["encoded_indicators"] = len(re.findall(r"atob\s*\(|fromcharcode|\\x[0-9a-f]{2}", html.lower()))
    for term in TERMS:
        features[f"term_{term}"] = len(re.findall(rf"\b{term}\b", text))
    result.update(text=text, html_features=features,
                  html_status="BLOCKED" if len(text) < 1500 and BLOCKED.search(text) else "AVAILABLE")
    return result
