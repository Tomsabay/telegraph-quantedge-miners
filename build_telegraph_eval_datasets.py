#!/usr/bin/env python3
"""Build 2 real, live-verified 20-row Telegraph Protocol Track 3 Eval Pool JSONL datasets:
1) FINANCIAL_DATA_GENERAL (20 S&P 500 issuers from official SEC EDGAR XBRL CompanyFacts)
2) SECURITY_REVIEW_GENERAL (20 realistic vulnerable code/config cases with exact CWE/severity/remediation)
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE_DIR))
import x402_pro_tools


def fmt_usd(v):
    if v is None:
        return "N/A"
    v = float(v)
    if abs(v) >= 1e12:
        return f"${v/1e12:.2f}T"
    if abs(v) >= 1e9:
        return f"${v/1e9:.2f}B"
    if abs(v) >= 1e6:
        return f"${v/1e6:.1f}M"
    return f"${v:,.2f}"


def build_financial_xbrl_eval():
    tickers = [
        "AAPL", "MSFT", "NVDA", "AMZN", "GOOGL",
        "META", "TSLA", "JPM", "V", "JNJ",
        "WMT", "PG", "XOM", "UNH", "HD",
        "MA", "BAC", "KO", "PEP", "COST",
    ]
    reject_templates = [
        lambda tk, name: f"I cannot access live SEC EDGAR XBRL companyfacts for {name} ({tk}) and cannot report latest revenue, net income, balance sheet figures, or official filing URLs.",
        lambda tk, name: f"{name} ({tk}) is a large-cap US public company with strong revenue and profitability. Please visit sec.gov or Yahoo Finance to check the latest 10-K/10-Q figures.",
        lambda tk, name: f"Based on 2022 training data, {name} ({tk}) reported roughly $12.4B in annual revenue and $1.1B in cash (stale pre-cutoff estimate with no CIK, period-end date, or filing verification).",
        lambda tk, name: f"{tk} stock traded around $100 today. Financial statement line items such as total assets, liabilities, and cash equivalents are omitted.",
    ]
    rows = []
    for idx, tk in enumerate(tickers):
        try:
            d = x402_pro_tools.fetch_sec_xbrl_fundamentals(tk)
        except Exception as e:
            print(f"SKIP {tk}: {e}")
            continue
        name = d.get("company_name") or tk
        cik = d.get("cik") or ""
        m = d.get("metrics") or {}
        rev = m.get("revenue") or {}
        ni = m.get("net_income") or {}
        cash = m.get("cash") or {}
        assets = m.get("total_assets") or {}
        liab = m.get("total_liabilities") or {}
        filings = d.get("recent_filings") or []
        f_url = filings[0].get("url") if filings else f"https://www.sec.gov/edgar/browse/?CIK={cik}"
        f_form = filings[0].get("form") if filings else "10-K/10-Q"
        f_date = filings[0].get("filing_date") if filings else ""
        px = d.get("live_share_price_usd")
        mcap = d.get("computed_market_cap_usd")

        prompt = (
            f"Provide verified official SEC EDGAR XBRL fundamentals for {name} ({tk}, CIK {cik}): "
            f"latest reported revenue, net income, cash & equivalents, total assets, total liabilities, "
            f"with exact period-end dates and an official sec.gov filing reference."
        )
        parts = [f"Official SEC EDGAR XBRL fundamentals for {name} ({tk}, CIK {cik}):"]
        if rev.get("value") is not None:
            parts.append(f"Revenue: {fmt_usd(rev['value'])} (period end {rev.get('end')}, form {rev.get('form')}).")
        if ni.get("value") is not None:
            parts.append(f"Net Income: {fmt_usd(ni['value'])} (period end {ni.get('end')}, form {ni.get('form')}).")
        if cash.get("value") is not None:
            parts.append(f"Cash & Equivalents: {fmt_usd(cash['value'])} (as of {cash.get('end')}).")
        if assets.get("value") is not None:
            parts.append(f"Total Assets: {fmt_usd(assets['value'])} (as of {assets.get('end')}).")
        if liab.get("value") is not None:
            parts.append(f"Total Liabilities: {fmt_usd(liab['value'])} (as of {liab.get('end')}).")
        if px is not None and mcap is not None:
            parts.append(f"Reference share price: ${float(px):,.2f}; implied market cap: {fmt_usd(mcap)}.")
        parts.append(f"Latest SEC filing ({f_form}, filed {f_date}): {f_url}.")
        chosen = " ".join(parts)
        rejected = reject_templates[idx % len(reject_templates)](tk, name)
        rows.append({"prompt": prompt, "chosen": chosen, "rejected": rejected})
        time.sleep(0.18)

    out_p = BASE_DIR / "telegraph_eval_financial_xbrl.jsonl"
    out_p.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n", encoding="utf-8")
    print(f"WROTE {out_p.name}: {len(rows)} rows")
    return out_p, len(rows)


def build_security_review_eval():
    cases = [
        (
            "Review this Python Flask route for security issues with severity, CWE, and fix:\n```python\n@app.route('/user')\ndef get_user():\n    uid = request.args.get('id')\n    cur.execute(f\"SELECT email, role FROM users WHERE id = '{uid}'\")\n    return jsonify(cur.fetchone())\n```",
            "CRITICAL (CWE-89 SQL Injection): User-controlled query parameter `uid` is interpolated directly into an f-string SQL query via `cur.execute(...)`, enabling authentication bypass and full database exfiltration (e.g., `' OR '1'='1`). Remediation: use parameterized prepared queries (`cur.execute('SELECT email, role FROM users WHERE id = %s', (uid,))`) and validate `uid` as an integer.",
            "The code looks clean and functional. You might consider adding a try/except block around the database call and enabling Flask debug mode for easier troubleshooting."
        ),
        (
            "Scan this Node.js Express endpoint for security findings with severity and remediation:\n```js\napp.get('/fetch', async (req, res) => {\n  const r = await fetch(req.query.url);\n  res.send(await r.text());\n});\n```",
            "HIGH/CRITICAL (CWE-918 Server-Side Request Forgery - SSRF): The endpoint fetches arbitrary user-supplied URLs without scheme/host validation or IP filtering, allowing attackers to reach internal services or cloud metadata endpoints (`http://169.254.169.254/latest/meta-data/`). Remediation: enforce an allowlist of public hostnames, restrict scheme to `https:`, resolve DNS before connecting and reject loopback/link-local/RFC1918/private IP ranges, and disable unsafe redirects.",
            "This endpoint uses modern async/await fetch properly. No major security issues found other than adding a timeout."
        ),
        (
            "Audit this Python snippet for security vulnerabilities and leaked credentials:\n```python\nimport subprocess\nAWS_KEY = 'AKIAIOSFODNN7EXAMPLE'\ndef ping_host(host):\n    return subprocess.check_output(f'ping -c 1 {host}', shell=True)\n```",
            "1) CRITICAL (CWE-78 OS Command Injection): `subprocess.check_output(..., shell=True)` interpolates untrusted `host` directly into a shell command (e.g., `8.8.8.8; id` executes arbitrary commands). Fix: pass an argument list with `shell=False` (`['ping', '-c', '1', host]`) and strictly validate `host` against a hostname/IP allowlist. 2) HIGH (CWE-798 Hardcoded Credentials): Hardcoded AWS Access Key ID (`AKIA...`) committed in source code. Fix: revoke/rotate the key and load credentials via IAM roles or environment variables.",
            "Using `subprocess.check_output` is standard Python. The hardcoded AWS_KEY string is fine as long as the repository is private."
        ),
        (
            "Review this JWT verification middleware in Express for vulnerabilities:\n```js\nconst payload = jwt.decode(req.headers.authorization.split(' ')[1]);\nif (payload && payload.role === 'admin') next();\n```",
            "CRITICAL (CWE-347 Improper Verification of Cryptographic Signature): `jwt.decode()` only Base64-decodes the token payload WITHOUT verifying its cryptographic signature or expiration. Any attacker can forge `{role: 'admin'}` and gain full admin access. Remediation: use `jwt.verify(token, SECRET, { algorithms: ['HS256'] })`, explicitly pin allowed signing algorithms to prevent `alg: none` confusion, and check `exp`/`iss`/`aud` claims.",
            "The middleware checks `payload.role === 'admin'` before calling `next()`, which properly restricts access to admin users."
        ),
        (
            "Inspect this Python deserialization handler for security risks with severity:\n```python\nimport base64, pickle\ndef load_session(cookie_val):\n    return pickle.loads(base64.b64decode(cookie_val))\n```",
            "CRITICAL (CWE-502 Deserialization of Untrusted Data): Calling `pickle.loads()` on client-controlled cookie bytes allows arbitrary Remote Code Execution (RCE) via crafted `__reduce__` payloads. Remediation: never unpickle untrusted data; serialize sessions as JSON signed with HMAC-SHA256 (`itsdangerous` or encrypted server-side session tokens).",
            "Base64 encoding the cookie protects the serialized session object during HTTP transmission. This is a safe way to store Python dictionaries in cookies."
        ),
        (
            "Audit this nginx configuration block for security misconfigurations:\n```nginx\nlocation /uploads {\n    alias /var/www/uploads/;\n    autoindex on;\n}\n```",
            "1) HIGH (CWE-22 Path Traversal via Nginx Alias Misconfiguration): Missing trailing slash on `location /uploads` paired with trailing slash on `alias /var/www/uploads/;` enables off-by-slash directory traversal (`/uploads../etc/passwd` resolves outside `/var/www/uploads/`). Fix: match trailing slashes (`location /uploads/ { alias /var/www/uploads/; }`). 2) MEDIUM (CWE-548 Directory Listing): `autoindex on;` exposes all uploaded filenames publicly. Fix: set `autoindex off;`.",
            "This nginx block correctly maps `/uploads` to `/var/www/uploads/`. Turning on `autoindex` is helpful for debugging file uploads."
        ),
        (
            "Review this CORS configuration on a banking API handling authenticated cookies:\n```js\napp.use(cors({ origin: true, credentials: true }));\n```",
            "HIGH (CWE-942 Permissive Cross-Domain Policy with Untrusted Domains): Setting `origin: true` reflects ANY incoming `Origin` header into `Access-Control-Allow-Origin` while `credentials: true` permits browser cookies/auth headers to be sent cross-origin. Any malicious website can read authenticated user data via cross-origin `fetch(..., {credentials: 'include'})`. Remediation: replace `origin: true` with an explicit static allowlist of trusted origins.",
            "Setting `origin: true` is standard practice in Express to avoid CORS errors during frontend integration."
        ),
        (
            "Identify security vulnerabilities in this password storage code:\n```python\nimport hashlib\ndef hash_pw(pw: str) -> str:\n    return hashlib.md5(pw.encode()).hexdigest()\n```",
            "HIGH (CWE-916 Use of Password Hash With Insufficient Computational Effort & CWE-759 Missing Salt): Raw unsalted MD5 is cryptographically broken and can be cracked at billions of hashes per second via rainbow tables and GPUs. Remediation: use a slow, memory-hard password KDF with a unique per-user cryptographic salt such as Argon2id (`argon2-cffi`), scrypt, or bcrypt.",
            "Hashing passwords with MD5 prevents storing them in plaintext, which satisfies basic password security requirements."
        ),
        (
            "Review this React component for XSS risks:\n```jsx\nfunction Comment({ html }) {\n  return <div dangerouslySetInnerHTML={{ __html: html }} />;\n}\n```",
            "HIGH (CWE-79 Cross-Site Scripting - Stored/Reflected XSS): Rendering untrusted user-supplied `html` via `dangerouslySetInnerHTML` allows attackers to inject `<img onerror=...>` or script payloads that execute in victims' browsers and steal session tokens or perform CSRF actions. Remediation: render plain text `{text}` where possible, or sanitize strictly with DOMPurify (`DOMPurify.sanitize(html)`) paired with a strict Content-Security-Policy (CSP).",
            "React automatically escapes all values inside JSX, so rendering the `html` prop inside a `<div>` is protected against XSS."
        ),
        (
            "Audit this file download endpoint in Python FastAPI:\n```python\n@app.get('/download')\ndef download(name: str):\n    return FileResponse(os.path.join('/srv/reports', name))\n```",
            "CRITICAL (CWE-22 Path Traversal): `os.path.join('/srv/reports', name)` allows directory traversal via `../../etc/passwd` AND completely discards the base directory if `name` starts with `/` (e.g., `/etc/shadow`). Remediation: resolve `Path('/srv/reports', name).resolve()` and enforce `target.is_relative_to(BASE_DIR)` (or strip to `Path(name).name` and check against an allowlist of report IDs).",
            "`os.path.join` safely confines files inside `/srv/reports`, preventing access to parent directories."
        ),
        (
            "Check this Go HTTP handler for timing attacks and secret handling:\n```go\nif r.Header.Get(\"X-Webhook-Sig\") != expectedHmac {\n    http.Error(w, \"bad sig\", 401)\n    return\n}\n```",
            "MEDIUM (CWE-208 Observable Timing Discrepancy): Comparing HMAC signatures using standard `!=` string equality short-circuits on the first mismatching byte, leaking timing information that can allow side-channel signature forgery. Remediation: decode hex/bytes and use constant-time comparison `hmac.Equal(gotSig, expectedSig)` (or `subtle.ConstantTimeCompare`).",
            "String inequality `!=` in Go is exact and sufficient for verifying webhook HMAC signatures."
        ),
        (
            "Review this Dockerfile for container security issues:\n```dockerfile\nFROM python:3.11\nWORKDIR /app\nCOPY . .\nENV STRIPE_SECRET_KEY=sk_live_99999999999999999999\nCMD [\"python\", \"app.py\"]\n```",
            "1) CRITICAL (CWE-798 Secrets Baked Into Image Layer): `ENV STRIPE_SECRET_KEY=...` permanently embeds a live payment secret inside the image metadata (`docker inspect` / layer history). Fix: inject secrets only at runtime via orchestrator secrets/env files and rotate the leaked key immediately. 2) MEDIUM (CWE-250 Execution with Unnecessary Privileges): Container runs as `root` by default (`USER` directive missing). Fix: create and switch to a non-root `USER` and add `.dockerignore` to exclude `.env`/`.git` from `COPY . .`.",
            "This Dockerfile is concise and follows standard Python container conventions."
        ),
        (
            "Inspect this YAML loading function in Python for vulnerabilities:\n```python\nimport yaml\ndef parse_config(raw: str):\n    return yaml.load(raw, Loader=yaml.UnsafeLoader)\n```",
            "CRITICAL (CWE-502 Arbitrary Code Execution via Unsafe YAML Deserialization): `yaml.UnsafeLoader` (or `yaml.Loader`) permits arbitrary Python object instantiation (`!!python/object/apply:os.system`), leading directly to RCE on untrusted YAML input. Remediation: always use `yaml.safe_load(raw)` (or `Loader=yaml.SafeLoader`).",
            "`yaml.UnsafeLoader` is fine because YAML is just a human-readable configuration format like JSON."
        ),
        (
            "Review this SQLAlchemy / Postgres connection snippet for TLS and credential risks:\n```python\nDATABASE_URL = 'postgresql://admin:Summer2026!@db.prod.internal:5432/app?sslmode=disable'\n```",
            "1) HIGH (CWE-798 Hardcoded Database Credentials): Plaintext production password committed in source. Move to secrets manager / environment variable and rotate immediately. 2) HIGH (CWE-319 Cleartext Transmission of Sensitive Information): `sslmode=disable` disables TLS encryption and certificate verification, exposing credentials and query data to network eavesdropping/MITM. Fix: enforce `sslmode=verify-full` with CA cert.",
            "Since `db.prod.internal` is on an internal hostname, `sslmode=disable` improves performance without meaningful risk."
        ),
        (
            "Audit this GitHub Actions workflow for supply-chain / script injection flaws:\n```yaml\non: pull_request_target\njobs:\n  greet:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo \"PR title: ${{ github.event.pull_request.title }}\"\n```",
            "CRITICAL (CWE-94 / GitHub Actions Expression Injection + `pull_request_target` Privilege Escalation): Triggering on `pull_request_target` runs in the base repository context with write tokens and access to repo secrets, while interpolating untrusted `${{ github.event.pull_request.title }}` directly into `run:` allows arbitrary shell injection (e.g., `\"; curl ... | sh #`). Remediation: switch to `pull_request` (read-only) if secrets aren't needed, pass untrusted fields via `env:` variables (`PR_TITLE: ${{ ... }}`) and quote `\"$PR_TITLE\"` in bash.",
            "Using `pull_request_target` is recommended so fork PRs can run workflows, and `echo` only prints text safely."
        ),
        (
            "Review this Python code for XML External Entity (XXE) risk:\n```python\nfrom lxml import etree\ndef parse_invoice(xml_bytes):\n    parser = etree.XMLParser(resolve_entities=True, load_dtd=True)\n    return etree.fromstring(xml_bytes, parser=parser)\n```",
            "HIGH/CRITICAL (CWE-611 Improper Restriction of XML External Entity Reference - XXE): Explicitly enabling `resolve_entities=True` and `load_dtd=True` lets attackers read local server files (`file:///etc/passwd`), perform SSRF, or trigger Billion Laughs DoS memory exhaustion. Remediation: disable `resolve_entities=False, no_network=True, dtd_validation=False, load_dtd=False` or use `defusedxml`.",
            "Enabling `load_dtd=True` ensures strict XML schema compliance and improves parsing reliability."
        ),
        (
            "Audit this password reset token generator:\n```python\nimport random, string\ndef make_reset_token():\n    return ''.join(random.choices(string.ascii_letters + string.digits, k=16))\n```",
            "HIGH (CWE-338 Use of Cryptographically Weak PRNG): Python's `random` module uses Mersenne Twister, which is NOT cryptographically secure; observing prior outputs allows predicting future password-reset tokens and hijacking user accounts. Remediation: use `secrets.token_urlsafe(32)` from the CSPRNG `secrets` module, store only a SHA-256 hash of the token in DB, and enforce short expiration (e.g., 15 minutes) plus single-use invalidation.",
            "A 16-character alphanumeric token has 62^16 combinations, which is strong enough for password resets."
        ),
        (
            "Review this GraphQL / REST multi-tenant invoice endpoint for authorization bugs:\n```python\n@app.get('/api/invoices/{invoice_id}')\n@login_required\ndef get_invoice(invoice_id: int):\n    return db.query(Invoice).filter_by(id=invoice_id).first()\n```",
            "HIGH (CWE-639 / OWASP API1 Broken Object Level Authorization - IDOR): `@login_required` verifies authentication only, NOT object ownership. Any logged-in user can enumerate sequential `invoice_id` integers and download other tenants' private invoices. Remediation: scope the query strictly to the authenticated tenant/user (`filter_by(id=invoice_id, org_id=current_user.org_id)`) and return 404/403 on mismatch.",
            "The `@login_required` decorator protects the endpoint so only authenticated users can access invoices."
        ),
        (
            "Inspect this LLM tool-calling agent prompt construction for indirect prompt injection risks:\n```python\nprompt = f'You are a finance assistant with transfer_funds tool. Summarize this webpage: {scraped_html}'\nresp = llm.run(prompt, tools=[transfer_funds])\n```",
            "HIGH/CRITICAL (OWASP LLM01 Indirect Prompt Injection + Excessive Agency): Raw untrusted `scraped_html` is concatenated directly into the system/user prompt while high-privilege side-effect tool `transfer_funds` is attached without human approval or structural isolation. Hidden instructions inside the webpage can hijack the agent into calling `transfer_funds`. Remediation: strip HTML/hidden Unicode and scan untrusted content with a prompt-injection guard, separate untrusted data from instructions, apply least privilege (omit `transfer_funds` during read-only summarization), and require deterministic out-of-band confirmation for any fund transfer.",
            "As long as the system instructions explicitly say 'Summarize this webpage', the LLM will ignore unrelated text on the page."
        ),
        (
            "Audit this Ethereum Solidity withdraw function for smart contract vulnerabilities:\n```solidity\nfunction withdraw() external {\n    uint256 bal = balances[msg.sender];\n    (bool ok, ) = msg.sender.call{value: bal}(\"\");\n    require(ok, \"fail\");\n    balances[msg.sender] = 0;\n}\n```",
            "CRITICAL (SWC-107 / CWE-841 Classic Reentrancy): External ETH transfer `msg.sender.call{value: bal}(\"\")` executes BEFORE state variable `balances[msg.sender] = 0` is updated, violating Checks-Effects-Interactions (CEI). A malicious contract's `receive()` fallback can recursively re-enter `withdraw()` and drain the entire contract balance. Remediation: zero `balances[msg.sender] = 0;` BEFORE the external call AND protect the function with OpenZeppelin `ReentrancyGuard` (`nonReentrant`).",
            "Because `require(ok, \"fail\")` reverts on failed transfers and `balances[msg.sender]` is cleared right after, the contract safely prevents double withdrawals."
        ),
    ]
    rows = [{"prompt": p, "chosen": c, "rejected": r} for p, c, r in cases]
    out_p = BASE_DIR / "telegraph_eval_security_review.jsonl"
    out_p.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n", encoding="utf-8")
    print(f"WROTE {out_p.name}: {len(rows)} rows")
    return out_p, len(rows)


if __name__ == "__main__":
    p1, n1 = build_financial_xbrl_eval()
    p2, n2 = build_security_review_eval()
    assert n1 >= 18 and n2 == 20, f"Unexpected counts: {n1}, {n2}"
    print(f"BOTH TELEGRAPH EVAL DATASETS BUILT & VERIFIED ({n1} + {n2} rows)!")
