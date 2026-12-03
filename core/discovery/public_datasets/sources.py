"""Approved public source endpoints and acquisition bounds."""


SOURCES = {
    "majestic": ("https://downloads.majestic.com/majestic_million.csv", 8_000_000, 86400),
    "cert-polska": ("https://hole.cert.pl/domains/v2/domains.txt", 16_000_000, 300),
}


SOURCE_POLICY = {
    "majestic": {
        "provider": "Majestic",
        "license": "CC BY 3.0",
        "terms_url": "https://blog.majestic.com/development/majestic-million-csv-daily/",
        "scope": "first-8000000-provider-bytes",
    },
    "cert-polska": {
        "provider": "CERT Polska / NASK",
        "license": "CERT Polska Warning List use terms",
        "terms_url": "https://cert.pl/lista-ostrzezen/",
        "scope": "active-warning-list",
    },
}
