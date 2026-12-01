"""Freeze minimal brand facts from pinned official-source responses only."""
import argparse
from datetime import datetime, timezone
import hashlib
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import sys
from urllib.parse import urljoin, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from core.identity import parse_domain_identity


class Evidence(HTMLParser):
    def __init__(self):
        super().__init__()
        self.title = ""
        self.in_title = False
        self.links = []
        self.lang = None
        self.text = []
        self.hidden = 0

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "title":
            self.in_title = True
        if tag in ("script", "style"):
            self.hidden += 1
        if tag == "a" and "href" in attrs:
            self.links.append(attrs["href"])
        if tag == "html":
            self.lang = attrs.get("lang")

    def handle_endtag(self, tag):
        if tag == "title":
            self.in_title = False
        if tag in ("script", "style"):
            self.hidden = max(0, self.hidden-1)

    def handle_data(self, data):
        if self.in_title:
            self.title += data
        if not self.hidden:
            self.text.append(data)


PRIMARY = {
    "facebook": "facebook.com", "meta": "meta.com", "naver": "naver.com",
    "amazon": "amazon.com", "allegro": "allegro.pl", "outlook": "outlook.com",
    "netflix": "netflix.com", "instagram": "instagram.com",
    "stanleypmi": "stanley1913.com", "google": "google.com",
}


def validate_registry(registry):
    if registry["schema"] != "cgo3-brand-registry-v1":
        raise ValueError("registry version")
    ids = set()
    for p in registry["profiles"]:
        if p["id"] in ids:
            raise ValueError("duplicate brand")
        ids.add(p["id"])
        identity = parse_domain_identity(p["official_primary_domain"])
        if not identity.registrable_domain or identity.canonical_hostname != p["official_primary_domain"]:
            raise ValueError("invalid official domain")
        if not p["official_name"] or not p["dns_representations"]:
            raise ValueError("missing brand representation")
        if any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", s)
               for s in p["dns_representations"]):
            raise ValueError("invalid DNS representation")
        for evidence in p["provenance"]:
            if not evidence["url"].startswith("https://") or not re.fullmatch("[a-f0-9]{64}", evidence["sha256"]):
                raise ValueError("invalid provenance")
        if not p["provenance"]:
            raise ValueError("missing provenance")
    return registry


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--external", required=True)
    parser.add_argument("--sources", required=True)
    parser.add_argument("--ledger", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    ledger = json.loads(Path(args.ledger).read_text())
    sources = json.loads(Path(args.sources).read_text())["sources"]
    profiles, rejected = {}, []
    for index, (brand, name, proposed_url) in enumerate(sources):
        filename = "official-" + brand.replace(" ", "-") + ("-additional" if index >= 38 else "") + ".html"
        p = Path(args.external) / filename
        entries = [r for r in ledger["requests"] if r.get("local_file") == filename and r["status"] == 200]
        if not p.exists() or not entries:
            rejected.append({"id": brand, "reason": "no successful official response"})
            continue
        entry = entries[-1]
        raw = p.read_bytes()
        if hashlib.sha256(raw).hexdigest() != entry["sha256"]:
            raise ValueError("official evidence changed")
        evidence = Evidence()
        evidence.feed(raw.decode("utf-8", errors="replace"))
        text = " ".join(" ".join(evidence.text).split())
        title = " ".join(evidence.title.split())
        if any(s in title.lower() for s in ("blocked", "error", "unsupported client", "access denied")):
            rejected.append({"id": brand, "reason": "error/challenge page"})
            continue
        if not title or name.casefold() not in text.casefold():
            rejected.append({"id": brand, "reason": "official name not evidenced"})
            continue
        source_domain = parse_domain_identity(urlsplit(entry["url"]).hostname).registrable_domain
        official = PRIMARY.get(brand, source_domain)
        linked = {urlsplit(urljoin(entry["url"], link)).hostname for link in evidence.links}
        domain_link = official == source_domain or any(
            host and (host == official or host.endswith("." + official)) for host in linked)
        if not domain_link:
            rejected.append({"id": brand, "reason": "primary domain not evidenced by source links"})
            continue
        position = text.casefold().find(name.casefold())
        profiles[brand] = {
            "id": brand, "official_name": name, "official_primary_domain": official,
            "official_regional_domains": [], "alternate_representations": [name],
            "verified_products_services": [],
            "dns_representations": [official.split(".")[0]],
            "language_region": {"html_language": evidence.lang, "region": "not established"},
            "punctuation_normalization": "use evidenced official domain label; no target-derived aliases",
            "alias_ambiguity": "short_or_generic_review_required" if len(official.split(".")[0]) < 4
                               or brand in {"meta", "apple", "booking", "chase", "zoom"}
                               else "not_independently_disambiguated",
            "verified_at": entry["date"],
            "association": "official source self-identification and same-domain or linked primary domain",
            "provenance": [{"url": entry["url"], "sha256": entry["sha256"],
                            "title": title, "quote": text[max(0, position-30):position+len(name)+100]}],
        }
    result = validate_registry({
        "schema": "cgo3-brand-registry-v1", "frozen_at": datetime.now(timezone.utc).isoformat(),
        "source_policy": "Official source brand/domain facts only; not an ownership or deployment authorization.",
        "retention": "Raw source responses external, 30-day research retention; attributed factual definitions in Git.",
        "profiles": list(profiles.values()), "unverified_sources": rejected,
    })
    Path(args.output).write_text(json.dumps(result, indent=2, ensure_ascii=True) + "\n")
    print("Verified minimal profiles:", len(profiles))
    print("Profiles:", ", ".join(profiles))
    print("Unverified:", json.dumps(rejected))


if __name__ == "__main__":
    main()
