# QuantEdge Labs — Telegraph Protocol Season II Part 2 Miners & Eval Datasets

Open-source, zero-dependency Python 3 Telegraph V2 Miner services and verified evaluation pool datasets built for **Telegraph Season II · Part 2** (`17 Dec 2026 – 1 Jan 2027, 23:59 UTC`), supporting **Mission #268 (Science & Engineering)** and **Mission #266 (Business & Commerce)**.

## 17 Isolated Single-Intent Production Miners (`Base URL: https://stylefuse.top/x402`)

Each miner isolates a single deterministic or hardened capability so upstream variance on one data source never affects another service's availability or validation SLA:

| # | Slug | Canonical Intent | Kind | Hosted YAML Descriptor | Data Source & Verification |
|---|---|---|---|---|---|
| 1 | `quantedge-ssl-cert` | `SSL_VERIFICATION_CERT` | `deterministic` | `https://stylefuse.top/telegraph/quantedge-ssl-cert.yaml` | Direct Python `ssl` TLS handshake (chain trust, issuer, TLS version, expiry days) |
| 2 | `quantedge-crypto-usd` | `CRYPTO_PRICE_USD` | `deterministic` | `https://stylefuse.top/telegraph/quantedge-crypto-usd.yaml` | Hyperliquid live mids + CoinGecko fallback |
| 3 | `quantedge-weather-temp` | `WEATHER_CHECK_TEMPERATURE` | `deterministic` | `https://stylefuse.top/telegraph/quantedge-weather-temp.yaml` | Open-Meteo geocoding + real-time Celsius air temperature, humidity, wind |
| 4 | `quantedge-us-equity` | `STOCK_PRICE_US_EQUITY` | `deterministic` | `https://stylefuse.top/telegraph/quantedge-us-equity.yaml` | Yahoo Finance live NYSE/NASDAQ quote |
| 5 | `quantedge-fx-eur` | `FX_NOW_EUR` | `deterministic` | `https://stylefuse.top/telegraph/quantedge-fx-eur.yaml` | ExchangeRate-API + ECB Frankfurter failover (`USD/EUR` mid-market) |
| 6 | `quantedge-fx-cad` | `FX_NOW_CAD` | `deterministic` | `https://stylefuse.top/telegraph/quantedge-fx-cad.yaml` | ExchangeRate-API + ECB Frankfurter failover (`USD/CAD` mid-market) |
| 7 | `quantedge-fx-sek` | `FX_NOW_SEK` | `deterministic` | `https://stylefuse.top/telegraph/quantedge-fx-sek.yaml` | ExchangeRate-API + ECB Frankfurter failover (`USD/SEK` mid-market) |
| 8 | `quantedge-fx-convert` | `CURRENCY_EXCHANGE_CONVERT` | `deterministic` | `https://stylefuse.top/telegraph/quantedge-fx-convert.yaml` | Multi-currency conversion across 160+ ISO 4217 pairs (`open.er-api.com` + ECB Frankfurter) |
| 9 | `quantedge-dns-doh` | `DNS_RECORD_LOOKUP_GENERAL` | `judgment` | `https://stylefuse.top/telegraph/quantedge-dns-doh.yaml` | Google DoH (`dns.google`) with Cloudflare DoH failover returning full `values`, `records`, `count`, `answer` |
| 10 | `quantedge-email-sec` | `EMAIL_SECURITY_GENERAL` | `judgment` | `https://stylefuse.top/telegraph/quantedge-email-sec.yaml` | Cloudflare DoH parsed SPF (`v=spf1`), DMARC (`v=DMARC1`), MX & TXT records with RFC DNS status |
| 11 | `quantedge-cve-cvss` | `CVE_LOOKUP_CVSS` | `hybrid` | `https://stylefuse.top/telegraph/quantedge-cve-cvss.yaml` | Official NIST NVD v2.0 + MITRE CVE Services v5 (`cveawg.mitre.org`) + in-memory cache |
| 12 | `quantedge-ip-geo` | `IP_GEOLOCATION_GENERAL` | `judgment` | `https://stylefuse.top/telegraph/quantedge-ip-geo.yaml` | Live `ipwho.is` + `ip-api.com` failover returning country, city, coordinates, ISP/ASN |
| 13 | `quantedge-gas-price` | `GAS_PRICE_GENERAL` | `judgment` | `https://stylefuse.top/telegraph/quantedge-gas-price.yaml` | Direct JSON-RPC `eth_gasPrice` across 7 EVM chains + 21,000-gas USD transfer fee |
| 14 | `quantedge-weather-forecast` | `WEATHER_FORECAST_GENERAL` | `judgment` | `https://stylefuse.top/telegraph/quantedge-weather-forecast.yaml` | Open-Meteo hourly high/low Celsius, precipitation probability, wind, and WMO condition |
| 15 | `quantedge-air-quality` | `AIR_QUALITY_INDEX_GENERAL` | `judgment` | `https://stylefuse.top/telegraph/quantedge-air-quality.yaml` | Open-Meteo Air Quality live US AQI, European AQI, EPA category, PM2.5, PM10, O3, NO2, UV |
| 16 | `quantedge-storm-alert` | `STORM_ALERT_GENERAL` | `judgment` | `https://stylefuse.top/telegraph/quantedge-storm-alert.yaml` | Physics-grounded severe storm risk (0-1), peak gusts, precipitation + NOAA/NWS active alerts |
| 17 | `quantedge-academic-search` | `ACADEMIC_SEARCH_GENERAL` | `judgment` | `https://stylefuse.top/telegraph/quantedge-academic-search.yaml` | Three-source deduplicated scholarly search fusing OpenAlex (citations, DOIs, venues), arXiv, and Crossref |

> *Operational note:* `quantedge-fx-convert` (#6689) hit weekend USD/JPY feed divergence (`1/2` graded) and was left retired rather than re-submitted; all other 16 isolated single-intent miners cover live TLS, DNS/DoH, Email Security, CVE/CVSS, Air Quality, Severe Storms, Scholarly Literature, Weather, Geolocation, EVM Gas, Equities, Crypto, and FX.

## One-Command Reproducible Verification

```bash
python3 test_miners_live.py
```

Or query any endpoint directly:

```bash
curl -sS "https://stylefuse.top/x402/telegraph/ssl-check?host=google.com"
curl -sS "https://stylefuse.top/x402/telegraph/crypto-price?symbol=BTC"
curl -sS "https://stylefuse.top/x402/telegraph/weather?location=Tokyo"
curl -sS "https://stylefuse.top/x402/telegraph/stock-price?ticker=AAPL"
curl -sS "https://stylefuse.top/x402/telegraph/dns-lookup?name=stripe.com&record_type=MX"
curl -sS "https://stylefuse.top/x402/telegraph/email-security?domain=stripe.com&record_type=SPF"
curl -sS "https://stylefuse.top/x402/telegraph/cve-lookup?cve_id=CVE-2024-3094"
```

## Companion Telegraph Season II Part 2 Repositories

- **Track 2 — 11 LoRA-v2 Evaluator Adapters**: `https://github.com/Tomsabay/telegraph-quantedge-evaluators`
- **Track 3 — Verified Eval Pool Datasets**: included in this repo (`telegraph_eval_security_review_v2.jsonl`, `telegraph_eval_financial_xbrl.jsonl`) and submitted to Anjoman Eval Material (230 live eligible rows).
- **MCP Verification Evidence**: see `mcp_evidence/` (redacted JSON-RPC traces & escrow accounting from `@telegraphprotocol/telegraph-protocol-mcp`).

## License

MIT — QuantEdge Labs (`Tomsabay`, `hieuhaquoc1@gmail.com`).
