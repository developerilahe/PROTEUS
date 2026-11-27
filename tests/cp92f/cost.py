"""Explicit-assumption MVP cost model. Estimates are not quotes."""
from __future__ import annotations

BRANDS_PER_ORG = 5
SCANS_PER_MONTH = 4.3  # weekly
WEEKS_PER_MONTH = 4.3
CT_FULL_DOMAIN_QUERIES_PER_HOUR_FREE = 10
CT_FREE_MONTHLY_COST = 0
CT_MEDIUM_MONTHLY_COST = 50
CT_LARGE_MONTHLY_COST = 500
CZDS_MONTHLY_FEE = 0  # no published fee; agreement required
UNKNOWN_PRICE = "UNKNOWN"

SIZE_ASSUMPTIONS = {
    "small_pilot": {"organizations": 5, "brands_per_org": BRANDS_PER_ORG},
    "early_mvp": {"organizations": 25, "brands_per_org": BRANDS_PER_ORG},
    "growing_mvp": {"organizations": 100, "brands_per_org": BRANDS_PER_ORG},
}


def model() -> dict:
    result: dict[str, dict] = {}
    for name, values in SIZE_ASSUMPTIONS.items():
        brands = values["organizations"] * values["brands_per_org"]
        monthly_ct = brands * SCANS_PER_MONTH
        hourly_ct = monthly_ct / (WEEKS_PER_MONTH * 168 / WEEKS_PER_MONTH) / 24
        # Simpler: monthly queries / (30 days * 24 hours).
        hourly_ct = monthly_ct / (30 * 24)
        result[name] = {
            "organizations": values["organizations"],
            "protected_brands": brands,
            "assumed_scans_per_brand_per_month": SCANS_PER_MONTH,
            "estimated_ct_queries_per_month": round(monthly_ct, 1),
            "estimated_ct_queries_per_hour_average": round(hourly_ct, 2),
            "ct_free_tier_query_limit_per_hour": CT_FULL_DOMAIN_QUERIES_PER_HOUR_FREE,
            "ct_free_tier_sufficient_on_average": hourly_ct <= CT_FULL_DOMAIN_QUERIES_PER_HOUR_FREE,
            "estimated_verification_requests_per_month": (
                brands * SCANS_PER_MONTH * 8
            ),
            "verification_budget_per_scan": 8,
            "ct_monthly_cost_usd": CT_FREE_MONTHLY_COST,
            "czds_monthly_fee_usd": CZDS_MONTHLY_FEE,
            "czds_storage_processing_cost": UNKNOWN_PRICE,
            "passive_dns_monthly_cost": UNKNOWN_PRICE,
            "brand_monitoring_monthly_cost": UNKNOWN_PRICE,
            "maintenance_effort": "UNKNOWN — no team-size assumption provided",
            "notes": [
                "Average hourly rate does not prove burst compliance; throttle required.",
                "Verification requests are bounded by the existing 8-request cap.",
                "No candidate storage sizing is asserted without measured record volume.",
                "Free evaluation tier is not assumed suitable for production.",
            ],
        }
    return {
        "schema_version": "cp92f-cost-1",
        "assumptions": {
            "brands_per_organization": BRANDS_PER_ORG,
            "scans_per_month": SCANS_PER_MONTH,
            "ct_full_domain_queries_per_hour_free": CT_FULL_DOMAIN_QUERIES_PER_HOUR_FREE,
        },
        "sizes": result,
        "published_option_costs_usd_per_month": {
            "sslmate_ct_search_free": CT_FREE_MONTHLY_COST,
            "sslmate_ct_search_medium": CT_MEDIUM_MONTHLY_COST,
            "sslmate_ct_search_large": CT_LARGE_MONTHLY_COST,
            "sslmate_firehose": 1000,
            "securitytrails_professional": 500,
            "securitytrails_business": 1500,
            "whoisxml_brand_alert_credits": "DRS from 129; 10 credits/request, "
                                            "300 with typos",
            "icann_czds": CZDS_MONTHLY_FEE,
            "farsight_dnsdb": UNKNOWN_PRICE,
            "circl_passive_dns": "partner-only; no published price",
        },
        "fixed_vs_variable": {
            "fixed": ["provider account administration", "ownership inventory maintenance"],
            "variable": ["CT queries", "zone-file downloads", "verification requests",
                         "stored observations"],
        },
        "pricing_sources": [
            "https://sslmate.com/ct_search_api/",
            "https://czds.icann.org/",
            "https://securitytrails.com/corp/pricing",
        ],
        "claims": {"prices_are_publisher_listed_or_unknown": True},
    }
