#!/usr/bin/env python3
"""Reproducible live verification suite for all 7 isolated QuantEdge Telegraph V2 miners."""
import json
import urllib.request

BASE = "https://stylefuse.top/x402"
YAML_BASE = "https://stylefuse.top/telegraph"

YAMLS = [
    "quantedge-ssl-cert.yaml",
    "quantedge-crypto-usd.yaml",
    "quantedge-weather-temp.yaml",
    "quantedge-us-equity.yaml",
    "quantedge-dns-doh.yaml",
    "quantedge-email-sec.yaml",
    "quantedge-cve-cvss.yaml",
]

TESTS = [
    ("SSL_VERIFICATION_CERT", "/telegraph/ssl-check?host=google.com", lambda d: d.get("certificate_valid") is True),
    ("CRYPTO_PRICE_USD", "/telegraph/crypto-price?symbol=BTC", lambda d: float(d.get("price_usd", 0)) > 1000),
    ("WEATHER_CHECK_TEMPERATURE", "/telegraph/weather?location=Tokyo", lambda d: isinstance(d.get("temperature_c"), (int, float))),
    ("STOCK_PRICE_US_EQUITY", "/telegraph/stock-price?ticker=AAPL", lambda d: float(d.get("price_usd", 0)) > 20),
    ("DNS_RECORD_LOOKUP_GENERAL", "/telegraph/dns-lookup?name=stripe.com&record_type=MX", lambda d: d.get("has_record") is True and d.get("count", 0) >= 1 and bool(d.get("answer"))),
    ("EMAIL_SECURITY_GENERAL", "/telegraph/email-security?domain=stripe.com&record_type=SPF", lambda d: d.get("lookup_ok") is True and d.get("has_spf") is True and "v=spf1" in str(d.get("spf_record", ""))),
    ("CVE_LOOKUP_CVSS", "/telegraph/cve-lookup?cve_id=CVE-2024-3094", lambda d: d.get("found") is True and float(d.get("cvss_score", 0)) == 10.0),
]


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "QuantEdge-MinerTest/1.0"})
    with urllib.request.urlopen(req, timeout=15) as r:
        return r.status, r.read().decode("utf-8")


def main():
    for y in YAMLS:
        code, body = fetch(f"{YAML_BASE}/{y}")
        assert code == 200 and "kind: miner" in body, f"YAML check failed for {y}"
        print(f"PASS YAML {y} (HTTP {code})")

    for intent, path, check in TESTS:
        code, body = fetch(f"{BASE}{path}")
        data = json.loads(body)
        assert code == 200 and check(data), f"Endpoint check failed for {intent}: {data}"
        print(f"PASS LIVE {intent} -> {json.dumps(data)[:140]}")

    print(f"\nALL {len(YAMLS)} YAMLs + {len(TESTS)} LIVE MINERS PASSED.")


if __name__ == "__main__":
    main()
