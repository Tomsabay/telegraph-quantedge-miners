#!/usr/bin/env python3
"""Reproducible live verification suite for all 17 isolated QuantEdge Telegraph V2 miners."""
import json
import urllib.request

BASE = "https://stylefuse.top/x402"
YAML_BASE = "https://stylefuse.top/telegraph"

YAMLS = [
    "quantedge-ssl-cert.yaml",
    "quantedge-crypto-usd.yaml",
    "quantedge-weather-temp.yaml",
    "quantedge-us-equity.yaml",
    "quantedge-fx-eur.yaml",
    "quantedge-fx-cad.yaml",
    "quantedge-fx-sek.yaml",
    "quantedge-fx-convert.yaml",
    "quantedge-dns-doh.yaml",
    "quantedge-email-sec.yaml",
    "quantedge-cve-cvss.yaml",
    "quantedge-ip-geo.yaml",
    "quantedge-gas-price.yaml",
    "quantedge-weather-forecast.yaml",
    "quantedge-air-quality.yaml",
    "quantedge-storm-alert.yaml",
    "quantedge-academic-search.yaml",
]

TESTS = [
    ("SSL_VERIFICATION_CERT", "/telegraph/ssl-check?host=google.com", lambda d: d.get("certificate_valid") is True),
    ("CRYPTO_PRICE_USD", "/telegraph/crypto-price?symbol=BTC", lambda d: float(d.get("price_usd", 0)) > 1000),
    ("WEATHER_CHECK_TEMPERATURE", "/telegraph/weather?location=Tokyo", lambda d: isinstance(d.get("temperature_c"), (int, float))),
    ("STOCK_PRICE_US_EQUITY", "/telegraph/stock-price?ticker=AAPL", lambda d: float(d.get("price_usd", 0)) > 20),
    ("FX_NOW_EUR", "/telegraph/fx-rate?currency=EUR", lambda d: 0.5 < float(d.get("rate", 0)) < 1.5),
    ("FX_NOW_CAD", "/telegraph/fx-rate?currency=CAD", lambda d: 0.8 < float(d.get("rate", 0)) < 2.2),
    ("FX_NOW_SEK", "/telegraph/fx-rate?currency=SEK", lambda d: 5.0 < float(d.get("rate", 0)) < 18.0),
    ("CURRENCY_EXCHANGE_CONVERT", "/telegraph/fx-convert?from_currency=USD&to_currency=EUR&amount=100", lambda d: 50.0 < float(d.get("converted_amount", 0)) < 150.0),
    ("DNS_RECORD_LOOKUP_GENERAL", "/telegraph/dns-lookup?name=stripe.com&record_type=MX", lambda d: d.get("has_record") is True and d.get("count", 0) >= 1 and bool(d.get("answer"))),
    ("EMAIL_SECURITY_GENERAL", "/telegraph/email-security?domain=stripe.com&record_type=SPF", lambda d: d.get("lookup_ok") is True and d.get("has_spf") is True and "v=spf1" in str(d.get("spf_record", ""))),
    ("CVE_LOOKUP_CVSS", "/telegraph/cve-lookup?cve_id=CVE-2024-3094", lambda d: d.get("found") is True and float(d.get("cvss_score", 0)) == 10.0),
    ("IP_GEOLOCATION_GENERAL", "/telegraph/ip-geo?ip=8.8.8.8", lambda d: d.get("ip") == "8.8.8.8" and bool(d.get("country")) and bool(d.get("isp"))),
    ("GAS_PRICE_GENERAL", "/telegraph/gas-price?chain=ethereum", lambda d: float(d.get("gas_price_gwei", 0)) > 0),
    ("WEATHER_FORECAST_GENERAL", "/telegraph/weather-forecast?location=Reykjavik&window_hours=24", lambda d: float(d.get("temp_max_c", -999)) >= float(d.get("temp_min_c", 999)) and bool(d.get("condition"))),
    ("AIR_QUALITY_INDEX_GENERAL", "/telegraph/air-quality?location=Tokyo", lambda d: d.get("us_aqi") is not None and d.get("pm2_5_ug_m3") is not None and bool(d.get("answer"))),
    ("STORM_ALERT_GENERAL", "/telegraph/storm-alert?location=Miami&window_hours=24", lambda d: 0.0 <= float(d.get("risk_score", -1)) <= 1.0 and bool(d.get("risk_level")) and d.get("peak_gust_kmh") is not None),
    ("ACADEMIC_SEARCH_GENERAL", "/telegraph/academic-search?query=FlashAttention&limit=3", lambda d: int(d.get("total_matches", 0)) >= 1 and len(d.get("paper_titles", [])) >= 1 and bool(d.get("dois"))),
]


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "QuantEdge-MinerTest/1.2"})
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
        print(f"PASS LIVE {intent} -> {json.dumps(data)[:120]}")

    print(f"\nALL {len(YAMLS)} YAMLs + {len(TESTS)} LIVE MINERS PASSED.")


if __name__ == "__main__":
    main()
