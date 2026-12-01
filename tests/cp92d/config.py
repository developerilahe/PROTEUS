"""Frozen CP9.2D experimental configuration.

Allocations were chosen from CP9.2A–CP9.2C diagnostic cohorts only. They are
exploratory and must not be interpreted as tuned on independent data.
"""
from __future__ import annotations

# Fraction of a candidate budget reserved per CP9.2B experimental technique.
FAMILY_ALLOCATION: dict[str, float] = {
    "exp_tld_swap": 0.12,
    "exp_letter_substitution": 0.20,
    "exp_adjacent_affix": 0.20,
    "exp_token_composition": 0.16,
    "exp_composed_tld": 0.32,
}

# Redundant-family suppression: at most this many TLD variants of one identical
# brand label are retained, in a fixed priority order.
MAX_TLD_VARIANTS_PER_LABEL = 6
TLD_PRIORITY = (
    "com", "net", "org", "io", "co", "info", "biz", "cc", "cn", "fr",
    "top", "xyz", "shop", "live", "icu", "buzz",
)

RANKING_STRATEGY = "family_balanced"
GLOBAL_CANDIDATE_CAP = 2000
EVALUATION_BUDGETS = (50, 100, 250, 500, 1000, 2000)
MAX_OPTIMIZED_POOL = 900
RANDOM_SEED = 42
VERIFICATION_REQUEST_CAP = 8

# Category definitions used by the taxonomy module.
CATEGORY_DESCRIPTIONS = {
    "A": "lexical impersonation (typos, homoglyph, insertion/deletion, TLD swap, token combination)",
    "B": "semantic impersonation (brand or credential/security token without close lexical match)",
    "C": "infrastructure-based impersonation (shared hosting, subdomain, cloud or compromised host)",
    "D": "content-based impersonation (logo, login form, page title, credential collection)",
    "E": "external-intelligence discovery (CT, passive DNS, registration feed, licensed report)",
}

HOSTING_MARKERS = (
    "blogspot", "github.io", "pages.dev", "vercel.app", "netlify.app",
    "cloudfront.net", "azurewebsites.net", "blob.core.windows.net",
    "dweb.link", "ipfs", "firebaseapp.com", "webflow.io", "weebly.com",
    "000webhostapp.com", "sites.google.com", "wixsite.com",
)
LURE_TOKENS = (
    "login", "signin", "verify", "secure", "account", "wallet",
    "support", "billing", "payment", "recovery", "portal", "auth",
)
