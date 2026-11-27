"""Frozen external brand reference for CP9.2C.

Brand labels come from the independent dataset's `target` field. The official
domains below are a small, manually curated public reference map, recorded
before any independent evaluation metrics were computed. They are not inferred
from malicious sample strings and are not derived from measured outcomes.

Brands already used in CP9.2A/CP9.2B (microsoft, facebook, paypal, ebay,
amazon, netflix, whatsapp, coinbase, metamask, trustwallet, usps, square,
adobe, google, instagram, dhl, ups) are deliberately excluded.
"""
from __future__ import annotations

BRAND_OFFICIAL: dict[str, str] = {
    "betwinner": "betwinner.com",
    "ledger": "ledger.com",
    "robinhood": "robinhood.com",
    "naver": "naver.com",
    "kleinanzeigen": "kleinanzeigen.de",
    "trezor": "trezor.io",
    "roblox": "roblox.com",
    "pointum_dk": "punktum.dk",
    "sbi_securities_japan": "sbisec.co.jp",
    "epicgames": "epicgames.com",
    "canva": "canva.com",
    "bybit": "bybit.com",
    "bitget": "bitget.com",
    "kraken": "kraken.com",
    "gateio": "gate.io",
    "kucoin": "kucoin.com",
    "spotify": "spotify.com",
    "telegrammessenger": "telegram.org",
    "disney": "disney.com",
    "airbnb": "airbnb.com",
    "costco": "costco.com",
    "ikea": "ikea.com",
    "nike": "nike.com",
    "adidas": "adidas.com",
    "temu": "temu.com",
    "aliexpress": "aliexpress.com",
    "vinted": "vinted.com",
    "fiverr": "fiverr.com",
}

CP92A_BRANDS = frozenset({
    "microsoft", "facebook", "paypal", "ebay", "amazon", "netflix",
    "whatsapp", "coinbase", "metamask", "trustwallet", "usps", "square",
    "adobe", "google", "instagram", "dhl", "ups",
    "1and1ionos", "absa", "alibaba", "anzbank", "aruba", "auid",
    "bancaintesasanpaolo", "bancoindustrial", "bancoitau", "banquepostale",
    "bantrab", "bdobank", "bperbanca", "citibank", "commonwealthbank",
    "creditagricole", "govau", "hdfcbank", "impotsgouv", "madeinchina",
    "mtbank", "nfcu", "office365", "onedrive", "posteitaliane", "rakuten",
    "sbbch", "sfrfr", "steam", "swisspost", "yamatotransport",
})


def unseen(brand: str) -> bool:
    return brand not in CP92A_BRANDS
