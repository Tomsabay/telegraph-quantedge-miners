# QuantEdge Labs — Telegraph Protocol Multi-Domain Intelligence Miners

Open-source, zero-dependency Python 3 Telegraph V2 Miner provider (`slug: quantedge-labs-multi`) serving **5 canonical intents** across Institutional Markets, Legal/Regulatory Compliance, DeFi Yields, Email Security, and Global Weather with deterministic `intent_mapping` paths.

## Live Endpoints & YAML Descriptor
- **Hosted Telegraph V2 YAML**: https://stylefuse.top/telegraph/quantedge-miner.yaml
- **Base URL**: `https://stylefuse.top/x402`
- **All 5 Canonical Intents (Validated HTTP 200 on Anjoman)**:
  1. `WEATHER_CHECK_TEMPERATURE` — `GET /telegraph/weather?location=London` (Open-Meteo live geocoding + current `°C`)
  2. `EMAIL_SECURITY_GENERAL` — `GET /telegraph/email-security?domain=google.com&record_type=MX` (Cloudflare DoH RFC DNS status + `lookup_ok` + SPF/DMARC)
  3. `CRYPTO_YIELD_RATE_GENERAL` — `GET /telegraph/crypto-yield?project=aave-v3&symbol=USDC&chain=Ethereum` (DeFiLlama live pools -> exact `supply_apy` in basis points)
  4. `REGULATORY_FILING_MONITOR_GENERAL` — `GET /telegraph/regulatory-filings?entity=Apple%20Inc&period=last%2012%20months` (SEC EDGAR CIK submissions + EFTS + openFDA enforcement recalls)
  5. `FINANCIAL_DATA_GENERAL` — `GET /telegraph/financial-data?asset=AAPL` (CoinGecko native crypto + Yahoo Finance live price + SEC EDGAR XBRL shares outstanding -> live `market_cap_usd`)

## Reproducible Verification
```bash
curl -sS "https://stylefuse.top/x402/telegraph/weather?location=Tokyo"
curl -sS "https://stylefuse.top/x402/telegraph/email-security?domain=google.com&record_type=MX"
curl -sS "https://stylefuse.top/x402/telegraph/crypto-yield?project=aave-v3&symbol=USDC&chain=Ethereum"
curl -sS "https://stylefuse.top/x402/telegraph/regulatory-filings?entity=Apple%20Inc&period=last%2012%20months"
curl -sS "https://stylefuse.top/x402/telegraph/financial-data?asset=AAPL"
```

## Companion QuantEdge Labs Services
- Official MCP Registry (`top.stylefuse/quantedge-labs`): `POST https://stylefuse.top/x402/mcp`
- Live Free Terminals: [Polymarket Arb](https://stylefuse.top/quant-arb/) · [Perp Funding](https://stylefuse.top/funding/) · [SEC Form 4 Insiders](https://stylefuse.top/insiders/) · [Grants & FDA](https://stylefuse.top/grants/) · [Website Auditor](https://stylefuse.top/audit/)


## Miner #2 (`slug: quantedge-labs-markets`) — Real-Time Markets & DeFi TVL
- **Hosted Telegraph V2 YAML**: https://stylefuse.top/telegraph/quantedge-markets-miner.yaml
- **3 Canonical Intents**:
  1. `CRYPTO_PRICE_USD` — `GET /telegraph/crypto-price?symbol=BTC` (Hyperliquid live mids + CoinGecko fallback)
  2. `STOCK_PRICE_US_EQUITY` — `GET /telegraph/stock-price?ticker=AAPL` (Yahoo Finance live market feed)
  3. `TVL_LOOKUP_GENERAL` — `GET /telegraph/tvl-lookup?protocol=Aave` (DeFiLlama live protocol & chain TVL)
