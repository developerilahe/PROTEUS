"""License and approval manifest for CP9.2A evaluation sources.

Nothing in this module grants approval by itself: a source is usable by the
benchmark only when ``decision == APPROVED`` and its license evidence has been
recorded from the publisher's own terms. UNKNOWN is never treated as approved.
"""
from __future__ import annotations

from dataclasses import dataclass

APPROVED = "APPROVED FOR EVALUATION"
CONDITIONAL = "CONDITIONAL"
RESTRICTED = "RESTRICTED"
UNKNOWN = "UNKNOWN"

EVALUATION_CUTOFF = "2023-07-02T00:00:00+00:00"


@dataclass(frozen=True)
class SourceRecord:
    source_id: str
    name: str
    url: str
    dataset_type: str
    labels: str
    license: str
    license_evidence: str
    access: str
    accessed_on: str
    freshness: str
    domain_coverage: str
    brand_relevance: str
    false_positive_risk: str
    reproducibility: str
    operational_limits: str
    decision: str
    decision_reason: str


SOURCES: tuple[SourceRecord, ...] = (
    SourceRecord(
        source_id="zenodo-8041387",
        name="Phishing Website Dataset (Putra, 2023)",
        url="https://zenodo.org/records/8041387",
        dataset_type="Phishing and legitimate websites with named target brands",
        labels="Per-row folder/label class (phishing vs not-phishing); brands.csv "
               "gives the named target brand per phishing sample",
        license="CC BY 4.0",
        license_evidence="Zenodo API record 8041387: metadata.license.id == "
                         "'cc-by-4.0', metadata.access_right == 'open', "
                         "publication_date 2023-07-02 (fetched 2026-11-26)",
        access="Open download, no registration or API key",
        accessed_on="2026-11-26",
        freshness="scan_date spans 2018-12-08..2023-05-08; snapshot published "
                  "2023-07-02 and frozen at version 1",
        domain_coverage="Full URLs; 1,651 phishing rows are registrable domains, "
                        "3,500 are subdomains of shared hosting/IPFS",
        brand_relevance="Explicit target-brand field for all 5,151 phishing rows; "
                        "86 brands in brands.csv. Most labelled domains are "
                        "compromised hosts, not lexical lookalikes.",
        false_positive_risk="Publisher labels are single-source; benign set is "
                            "a collection of real websites and may contain "
                            "compromised pages. Label noise is not quantified "
                            "by the publisher.",
        reproducibility="DOI 10.5281/zenodo.8041387, version 1, MD5 file "
                        "checksums published in the record; derived snapshot hash "
                        "is recorded in benchmark output.",
        operational_limits="Historical content only; never navigate contained "
                           "URLs; evaluation uses domain strings and metadata "
                           "columns, not page bodies or screenshots.",
        decision=APPROVED,
        decision_reason="Explicit CC BY 4.0 grant permits use and redistribution "
                        "with attribution; named brands and timestamps allow "
                        "task-scoped, leakage-controlled evaluation.",
    ),
    SourceRecord(
        source_id="phishtank",
        name="PhishTank (Cisco Talos)",
        url="https://phishtank.net/terms.php",
        dataset_type="Community-reported phishing URLs",
        labels="Community verification of a URL as a phish",
        license="Archived terms: Data available for commercial use; Content "
                "personal/non-commercial; CC BY-SA 2.5 notice. Current terms "
                "point to the Cisco EULA.",
        license_evidence="Terms page fetched 2026-11-26 states 'For current "
                         "Cisco terms of service applicable to Phishtank please "
                         "see: Cisco End User License Agreement'.",
        access="API key and rate limits",
        accessed_on="2026-11-26",
        freshness="Continuously updated; no frozen labeled snapshot without "
                  "a local copy",
        domain_coverage="Full URLs, not domains; no protected brand field",
        brand_relevance="Phishing URL reports are not brand-impersonation labels",
        false_positive_risk="Community reports can be wrong or stale",
        reproducibility="No immutable snapshot without local retention",
        operational_limits="API rate limits, descriptive User-Agent required",
        decision=CONDITIONAL,
        decision_reason="Current governing terms were not verified and the data "
                        "lacks brand ground truth; no data downloaded.",
    ),
    SourceRecord(
        source_id="openphish",
        name="OpenPhish community feed",
        url="https://openphish.com/terms.html",
        dataset_type="Phishing intelligence feed",
        labels="Vendor-classified phishing URLs, some brand metadata",
        license="Terms prohibit commercial use, detection, enrichment, product "
                "development and redistribution without written consent",
        license_evidence="Terms of Use fetched 2026-11-26: 'You agree not to use "
                         "any part of the Services for any commercial purposes, "
                         "including ... detection, enrichment, product "
                         "development'. Academic Use page requires attribution, "
                         "61-day access and prohibits third-party sharing.",
        access="Feed / registration; academic programme by application",
        accessed_on="2026-11-26",
        freshness="Continuous feed",
        domain_coverage="Full URLs",
        brand_relevance="Targeted-brand statistics exist but per-sample brand "
                        "ground truth is not in the free community feed",
        false_positive_risk="Vendor-curated, no published label noise estimate",
        reproducibility="No frozen snapshot in the community feed",
        operational_limits="Non-commercial only; no product-evaluation use",
        decision=RESTRICTED,
        decision_reason="Explicit prohibition on commercial detection/evaluation "
                        "use; no data downloaded.",
    ),
    SourceRecord(
        source_id="urlhaus",
        name="URLhaus (abuse.ch)",
        url="https://urlhaus.abuse.ch/api/",
        dataset_type="Malware-distribution URLs",
        labels="abuse.ch moderation: URLs used to distribute malware",
        license="Community API free under abuse.ch fair use; commercial or "
                "for-profit use may require paid commercial API; governed by "
                "abuse.ch Terms of Use",
        license_evidence="API documentation fetched 2026-11-26: 'available free "
                         "of charge under the fair use principles. Use ... by "
                         "companies ... with commercial or for-profit needs may "
                         "require a paid subscription'.",
        access="Free Auth-Key required",
        accessed_on="2026-11-26",
        freshness="Dumps regenerated every 5 minutes",
        domain_coverage="Full URLs; hostnames in RPZ/hostfile exports",
        brand_relevance="Submission policy explicitly excludes phishing: "
                        "'Phishing and Phishing kits ... should not be "
                        "submitted' — not a brand-impersonation dataset",
        false_positive_risk="Low for malware URLs, but irrelevant to phishing "
                            "labels",
        reproducibility="Dated dumps with Auth-Key; no immutable historical "
                        "ground truth for brand impersonation",
        operational_limits="Auth-Key, fair-use limits, possible paid tier",
        decision=RESTRICTED,
        decision_reason="Wrong label class and unresolved commercial terms; no "
                        "data downloaded or credentials requested.",
    ),
    SourceRecord(
        source_id="tranco",
        name="Tranco top-sites ranking",
        url="https://tranco-list.eu/",
        dataset_type="Popularity ranking, not a label set",
        labels="None; a popular-domain list is not proof of benignity",
        license="Tranco aggregates sources including Cloudflare Radar (CC BY-NC "
                "4.0) and CrUX (CC BY-SA 4.0); the aggregated list's own reuse "
                "terms are not stated unambiguously on the site",
        license_evidence="Attribution section fetched 2026-11-26 lists upstream "
                         "licenses including CC BY-NC 4.0.",
        access="Open daily list, API key for custom lists",
        accessed_on="2026-11-26",
        freshness="Daily, with permanent citable list IDs",
        domain_coverage="Domains, with and without subdomains",
        brand_relevance="No impersonation ground truth",
        false_positive_risk="Ranking can be manipulated and can contain "
                            "compromised/malicious domains",
        reproducibility="Permanent list IDs",
        operational_limits="Attribution to upstream providers required",
        decision=CONDITIONAL,
        decision_reason="Non-commercial upstream component and absence of "
                        "benign labels; usable only as an unlabeled auxiliary "
                        "source, not as negative ground truth.",
    ),
    SourceRecord(
        source_id="phishvn",
        name="PhishVN v4 (Mendeley Data)",
        url="https://data.mendeley.com/datasets/b97hxbxtpd/4",
        dataset_type="Time-stamped Vietnamese phishing URLs with confidence tiers",
        labels="Gold/silver verified, bronze feed-sourced; impersonation "
               "scenario inferred from brand tokens",
        license="CC BY 4.0 for published files; gated HTML/screenshots require "
                "a research-only data-use agreement",
        license_evidence="Repository metadata fetched 2026-11-26: 'Licence CC "
                         "BY 4.0'; description notes gated tier under a "
                         "research-only agreement and upstream credits.",
        access="Open published CSV files",
        accessed_on="2026-11-26",
        freshness="Published 2026-08-18, v4; contains 2026 observations — after "
                  "the frozen CP9.2A evaluation cutoff",
        domain_coverage="URLs with lexical feature schema",
        brand_relevance="Impersonation scenario labels are inferred from URL "
                        "brand tokens, not independently verified brands",
        false_positive_risk="Publisher audit: positive-arm label noise 12.1% "
                            "(95% CI 7.1-20.0%), concentrated in bronze stratum",
        reproducibility="MANIFEST with SHA-256 checksums",
        operational_limits="Upstream OpenPhish/Tranco-derived rows inherit "
                           "their terms; brand inference is not ground truth",
        decision=CONDITIONAL,
        decision_reason="Temporally inconsistent with the frozen cutoff and "
                        "brand labels are rule-derived; not used in this baseline.",
    ),
)

BY_ID = {source.source_id: source for source in SOURCES}


def approved(source_id: str) -> bool:
    """Return True only for sources explicitly approved for evaluation."""
    record = BY_ID.get(source_id)
    return bool(record and record.decision == APPROVED)
