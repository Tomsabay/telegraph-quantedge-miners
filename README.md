# QuantEdge Labs — Telegraph Protocol Season II Part 2 Miners & Eval Datasets

Open-source, zero-dependency Python 3 Telegraph V2 Miner services and verified evaluation pool datasets built for **Telegraph Season II · Part 2** (`17 Dec 2026 – 1 Jan 2027, 23:59 UTC`), supporting **Mission #268 (Science & Engineering)** and **Mission #266 (Business & Commerce)**.

## 7 Isolated Single-Intent Production Miners (`Base URL: https://stylefuse.top/x402`)

Each miner isolates a single deterministic capability so upstream variance on one data source never affects another service's availability or validation SLA:

| # | Slug | Canonical Intent | Hosted YAML Descriptor | Data Source & Verification |
|---|---|---|---|---|
| 1 | `quantedge-ssl-cert` | `SSL_VERIFICATION_CERT` | `https://stylefuse.top/telegraph/quantedge-ssl-cert.yaml` | Direct Python `ssl` TLS handshake (chain trust, issuer, TLS version, expiry days) |
| 2 | `quantedge-crypto-usd` | `CRYPTO_PRICE_USD` | `https://stylefuse.top/telegraph/quantedge-crypto-usd.yaml` | Hyperliquid live mids + CoinGecko fallback |
| 3 | `quantedge-weather-temp` | `WEATHER_CHECK_TEMPERATURE` | `https://stylefuse.top/telegraph/quantedge-weather-temp.yaml` | Open-Meteo geocoding + real-time Celsius air temperature, humidity, wind |
| 4 | `quantedge-us-equity` | `STOCK_PRICE_US_EQUITY` | `https://stylefuse.top/telegraph/quantedge-us-equity.yaml` | Yahoo Finance live NYSE/NASDAQ quote |
| 5 | `quantedge-dns-doh` | `DNS_RECORD_LOOKUP_GENERAL` | `https://stylefuse.top/telegraph/quantedge-dns-doh.yaml` | Google DoH (`dns.google`) with Cloudflare DoH failover returning full `values`, `records`, `count`, `answer` |
| 6 | `quantedge-email-sec` | `EMAIL_SECURITY_GENERAL` | `https://stylefuse.top/telegraph/quantedge-email-sec.yaml` | Cloudflare DoH parsed SPF (`v=spf1`), DMARC (`v=DMARC1`), MX & TXT records with RFC DNS status |
| 7 | `quantedge-cve-cvss` | `CVE_LOOKUP_CVSS` | `https://stylefuse.top/telegraph/quantedge-cve-cvss.yaml` | Official NIST NVD v2.0 + MITRE CVE Services v5 (`cveawg.mitre.org`) + in-memory cache |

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
