# RapidAPI Listing — Domain & Email Trust Posture Audit API

Copy-paste copy for the RapidAPI Hub listing form. Everything below is English (buyer-facing).

## Listing fields

| Field | Value |
| --- | --- |
| **API Name** | Domain & Email Trust Posture Audit API |
| **Title (≤ 50 chars)** | Domain & Email Trust Posture Audit API |
| **One-line summary** | Audit a domain's SPF/DMARC/MX/BIMI, CAA, DNSSEC, RDAP expiry and TLS — 0–100 score, issues, CI gate |
| **Category** | Security → Email Security (secondary: Developer Tools, Compliance) |
| **Tags / keywords** | domain audit, email security, spf, dmarc, bimi, mx, caa, dnssec, rdap, crt.sh, certificate transparency, tls, spoofing, phishing, domain expiry, security posture, ci/cd, mcp |
| **Base URL** | `https://domain-trust-radar-api.onrender.com` |
| **OpenAPI import** | Upload `docs/openapi.json` (RapidAPI → Add API → Import OpenAPI) |
| **Auth** | API Key (RapidAPI managed: `X-RapidAPI-Key` + `X-RapidAPI-Host`) |
| **Proxy secret** | Optional `X-RapidAPI-Proxy-Secret` (set `RAPIDAPI_PROXY_SECRET` on the server and the same value in RapidAPI's Secret Headers) |
| **Health check** | `GET /health` → `{"status":"ok"}` |

## Short description (≤ 160 chars)

Domain trust audit: SPF/DMARC/MX/BIMI, CAA, DNSSEC, RDAP expiry, TLS certs — 0–100 score, issues, CI gate.

## Long description (Markdown for the listing page)

**Know in one API call how exposed a domain is to email spoofing, DNS hijacking and lapsed certificates — and exactly what to fix first.**

Domain & Email Trust Posture Audit API uses **public, keyless, free sources** — Google Public DNS-over-HTTPS
(`dns.google/resolve`), RDAP (`rdap.org/domain/{domain}`) and crt.sh Certificate Transparency — and turns them into
a **decision layer** for security teams, MSPs, procurement and AI agents (MCP-ready). Pass a domain (or up to 20)
and get back a deterministic **`trust_risk_score` (0–100)**, a typed **`risk_band`**, component verdicts,
**`issues[]`**, **`remediation_steps[]`** and a **CI/CD gate** boolean.

What you get back:

- **`trust_risk_score` (0–100)** + **`risk_band`** (`critical` 80–100 · `high` 60–79 · `medium` 40–59 · `low` 20–39 · `minimal` 0–19)
  with an auditable `score_breakdown.components`:
  `score = min(100, email_auth + dns_security + registration + tls)`
  - **`email_auth` (0–45)** — SPF (missing 20 · multiple/perm-error 18 · `+all` 20 · `?all` 12 · no `all` 8 · `~all` 5 · `-all` 0 · >10 lookups +4) + DMARC (missing 20 · invalid 14 · `p=none` 12 · `p=quarantine` 4 · `p=reject` 0 · `pct<100` +2) + MX (missing 5) — BIMI reported, 0 points.
  - **`dns_security` (0–20)** — CAA (missing 8 · no `issue` tag 4 · present 0) + DNSSEC from RDAP `secureDNS.delegationSigned` (unsigned 12 · signed 0).
  - **`registration` (0–20)** — RDAP expiry (expired 14 · ≤30 d 13 · ≤60 d 11 · ≤90 d 8 · ≤180 d 4 · ≤365 d 1) + transfer lock (missing 6) · not found in RDAP 20 · pendingDelete 20.
  - **`tls` (0–15)** — crt.sh summary of the most recently issued certificate (expired 15 · ≤7 d 12 · ≤14 d 9 · ≤30 d 5 · >30 d 0 · no certificates 8 · unavailable/skipped 0).
- **`email_auth`** — typed SPF / DMARC / MX / BIMI verdicts (`pass` / `warn` / `fail`), parsed policy (`policy_strength`, `p=`, `rua`, `includes`, lookup count), grade (`A`–`F`), `spoofing_risk`, recommendations.
- **`dns_security`** — CAA `issue` / `issuewild` / `iodef` and DNSSEC delegation status.
- **`registration`** — registrar, created/updated/expires, `days_until_expiry`, `expiry_urgency`, `status_codes`, `transfer_lock`, `delete_lock`.
- **`tls_summary`** — certificate count, unique issuers, `latest_expiry`, `furthest_expiry`, `days_until_expiry`, latest issuer.
- **`issues[]`** — every finding with `code`, `severity`, `category`, `title`, `detail`, `remediation`, `points`; ordered `remediation_steps[]`.
- **Batch + CI gate** — `/v1/batch-audit` audits up to 20 domains, ranks them by risk and returns `ci_should_fail`, `ci_exit_code`, `ci_reasons[]`.
- **Fast email-only check** — `/v1/email-auth-check` runs only the DNS lookups (SPF / DMARC / MX / BIMI).
- **Failures isolated** — a DNS, RDAP or crt.sh outage contributes 0 points and is listed in `evidence.lookup_errors`; the response stays HTTP 200.

### Requests

All endpoints are plain `GET` with query parameters, returning JSON. Every response is wrapped in a common envelope:
`api_version`, `service`, `endpoint`, `request_id`, `generated_at`, `query`, result, `evidence`, `disclaimer`.

- **SSRF guard**: input must be a valid public domain. IP literals, single-label names, `localhost`, `.local` / `.internal` / `.home.arpa` / `.lan` / `.corp` / `.arpa` / `.test` / `.invalid` / `.onion` suffixes, URLs, ports, paths and wildcards are rejected with HTTP 422.

### Scoring model (v1.0, auditable)

```
trust_risk_score = min(100, email_auth + dns_security + registration + tls)
email_auth (45)    SPF 0-20 + DMARC 0-20 + MX 0-5 · BIMI informational 0
dns_security (20)  CAA 0/4/8 + DNSSEC unsigned 12
registration (20)  expiry 0-14 + transfer lock 6 · RDAP 404 20 · pendingDelete 20
tls (15)           latest-issued CT cert: expired 15 · ≤7d 12 · ≤14d 9 · ≤30d 5 · >30d 0 · none 8 · unavailable 0
bands              critical 80-100 · high 60-79 · medium 40-59 · low 20-39 · minimal 0-19
```

### What it can and cannot do (be honest with buyers)

- **Can**: validate public domains, evaluate SPF/DMARC/MX/BIMI from live DNS-over-HTTPS, CAA, RDAP registration expiry/registrar/status/DNSSEC flag, crt.sh CT-log TLS summary, produce a deterministic score, typed issues and ordered remediation, rank up to 20 domains and gate CI.
- **Cannot**: enumerate every DKIM selector, send test email, check blocklists/reputation, validate the full DNSSEC chain (RDAP delegation flag only), or return a TLS summary when crt.sh is slow/failing (isolated as `unavailable`). RDAP is unavailable for some TLDs.
- **Informational only** — not a security guarantee, audit opinion or certification. Independent tool, not affiliated with Google, ICANN/rdap.org, crt.sh or any registry.

## Endpoints

| Method | Path | operationId (MCP tool name) | Purpose |
| --- | --- | --- | --- |
| GET | `/health` | `health_check` | Liveness probe |
| GET | `/` | `service_index` | Service metadata + scoring model |
| GET | `/v1/domain-audit` | `domain_trust_audit` | Full domain trust audit (DNS + RDAP + TLS) |
| GET | `/v1/batch-audit` | `domain_trust_batch_audit` | Up to 20 domains, risk-ranked + CI/CD gate |
| GET | `/v1/email-auth-check` | `domain_email_auth_check` | Fast SPF/DMARC/MX/BIMI check |

## Pricing plans (RapidAPI)

| Plan | Price | Quota | Notes |
| --- | --- | --- | --- |
| **Basic (Free)** | $0 / mo | 20 requests / month | Evaluation, single domain lookups |
| **Pro** | $19 / mo | 1,000 requests / month | Weekly audits, CI jobs, bots |
| **Ultra** | $49 / mo | 5,000 requests / month | Daily agent polling, MSP/multi-domain audits |

Suggested rate limit: Basic 1 req/s, Pro/Ultra 5 req/s.

## Example requests

### 1) Full domain audit

```bash
curl -s "https://domain-trust-radar-api.onrender.com/v1/domain-audit?domain=github.com&as_of=2026-12-23" \
  -H "X-RapidAPI-Key: $RAPIDAPI_KEY" -H "X-RapidAPI-Host: domain-trust-radar-api.p.rapidapi.com"
```

### 2) Fast audit without crt.sh

```bash
curl -s "https://domain-trust-radar-api.onrender.com/v1/domain-audit?domain=example.com&include_tls=false" \
  -H "X-RapidAPI-Key: $RAPIDAPI_KEY" -H "X-RapidAPI-Host: domain-trust-radar-api.p.rapidapi.com"
```

### 3) Email spoofing defense check (DNS only)

```bash
curl -s "https://domain-trust-radar-api.onrender.com/v1/email-auth-check?domain=github.com" \
  -H "X-RapidAPI-Key: $RAPIDAPI_KEY" -H "X-RapidAPI-Host: domain-trust-radar-api.p.rapidapi.com"
```

### 4) Batch audit with CI gate

```bash
curl -s "https://domain-trust-radar-api.onrender.com/v1/batch-audit?domains=github.com,google.com,example.com&as_of=2026-12-23" \
  -H "X-RapidAPI-Key: $RAPIDAPI_KEY" -H "X-RapidAPI-Host: domain-trust-radar-api.p.rapidapi.com"
```

### 5) Strict CI gate (custom bands/score, fail on unresolved)

```bash
curl -s "https://domain-trust-radar-api.onrender.com/v1/batch-audit?domains=github.com,example.com&fail_on_bands=critical,high,medium&fail_on_score=40&fail_on_unresolved=true" \
  -H "X-RapidAPI-Key: $RAPIDAPI_KEY" -H "X-RapidAPI-Host: domain-trust-radar-api.p.rapidapi.com"
```

## Sample response excerpt (`GET /v1/domain-audit?domain=github.com&include_tls=false&as_of=2026-12-23`, live capture 2026-12-23)

```json
{
  "api_version": "1.0.0",
  "service": "domain-trust-radar",
  "endpoint": "domain_trust_audit",
  "domain": "github.com",
  "as_of": "2026-12-23",
  "domain_exists": true,
  "trust_risk_score": 21,
  "risk_band": "low",
  "score_breakdown": {
    "version": "1.0",
    "formula": "trust_risk_score = min(100, email_auth + dns_security + registration + tls)",
    "components": {
      "email_auth": {"points": 9, "max": 45},
      "dns_security": {"points": 12, "max": 20},
      "registration": {"points": 0, "max": 20},
      "tls": {"points": 0, "max": 15}
    },
    "max_applicable": 85,
    "tls_included": false
  },
  "email_auth": {
    "status": "partial",
    "grade": "B",
    "spoofing_risk": "moderate",
    "points": 9,
    "spf": {"found": true, "policy_strength": "soft", "all_mechanism": "~all", "verdict": "warn", "points": 5},
    "dmarc": {"found": true, "policy": "quarantine", "subdomain_policy": "reject", "pct": 100, "verdict": "warn", "points": 4},
    "mx": {"found": true, "count": 1, "verdict": "pass", "points": 0},
    "bimi": {"found": false, "verdict": "absent", "points": 0}
  },
  "dns_security": {
    "status": "weak",
    "points": 12,
    "caa": {"found": true, "issue": ["digicert.com", "globalsign.com", "sectigo.com"], "verdict": "pass", "points": 0},
    "dnssec": {"status": "unsigned", "signed": false, "verdict": "fail", "points": 12}
  },
  "registration": {
    "status": "registered",
    "registrar": "MarkMonitor Inc.",
    "expires_at": "2028-10-09T18:20:50Z",
    "days_until_expiry": 656,
    "expiry_urgency": "ok",
    "transfer_lock": true,
    "points": 0
  },
  "issues": [
    {"code": "DNSSEC_UNSIGNED", "severity": "medium", "category": "dns_security", "points": 12},
    {"code": "SPF_SOFTFAIL_ALL", "severity": "low", "category": "email_auth", "points": 5},
    {"code": "DMARC_POLICY_QUARANTINE", "severity": "low", "category": "email_auth", "points": 4}
  ],
  "remediation_steps": [
    "[MEDIUM] Enable DNSSEC at your DNS hosting provider and publish the DS record with your registrar.",
    "[LOW] Once every legitimate sender is listed, tighten `~all` to `-all`.",
    "[LOW] After monitoring reports are clean, raise the policy to `p=reject`."
  ]
}
```

Full live captures of every endpoint (including `example.com` with a live crt.sh TLS summary and the CI gate responses) are in `docs/SAMPLE_OUTPUT.md`.

## Error codes

| Status | Meaning |
| --- | --- |
| 200 | OK (including audits where a source failed — see `evidence.lookup_errors` / `tls_summary.status: unavailable`) |
| 401 | Missing/invalid `X-RapidAPI-Proxy-Secret` (only when `RAPIDAPI_PROXY_SECRET` is set on the server) |
| 422 | Invalid input: malformed/unsafe domain (IP literal, localhost, internal/reserved suffix, URL/port/path, wildcard), missing `domain`, empty `domains`, > 20 unique domains, unknown `fail_on_bands`, out-of-range `fail_on_score`, or malformed date |
| 503 | Unexpected upstream failure surfaced at the request level (rare — per-source failures are isolated inside 200 responses) |

## RapidAPI publish checklist

1. Deploy (Render free blueprint `render.yaml` or Docker) → `GET /health` returns `{"status":"ok"}`.
2. Import `docs/openapi.json` (RapidAPI → Add API → Import OpenAPI).
3. Set the base URL to your Render service URL; add `X-RapidAPI-Proxy-Secret` to Secret Headers if you set `RAPIDAPI_PROXY_SECRET` on the server.
4. Create the plans: Basic (Free) 20/mo · Pro $19 1,000/mo · Ultra $49 5,000/mo.
5. Test each endpoint from the RapidAPI console (e.g. `GET /v1/domain-audit?domain=github.com`, `GET /v1/batch-audit?domains=github.com,example.com`, `GET /v1/email-auth-check?domain=github.com`).

## Notes / FAQ

- **Is there an upstream API key?** No — dns.google, rdap.org and crt.sh are free and keyless. You pay only for this normalized decision layer.
- **Is my data retained?** No. Requests are processed in memory only; DNS/RDAP responses are cached in-process for 5 minutes (`CACHE_TTL_SECONDS`), crt.sh rows for 15 minutes (`CRT_SH_TTL_SECONDS`).
- **How big can one call be?** `/v1/batch-audit` takes up to 20 unique domains (audited in parallel). `/v1/domain-audit` audits one domain.
- **Why is `tls_summary.status: unavailable` sometimes?** crt.sh is a free community service and intermittently returns 502/404 or times out. The API isolates it (0 points, `TLS_UNAVAILABLE` info issue). Pass `include_tls=false` for a fast DNS+RDAP-only audit.
- **Reproducibility:** pass `as_of=YYYY-MM-DD` to pin the reference date for registration/certificate expiry math.
- **SSRF:** the API never fetches arbitrary URLs; only dns.google, rdap.org and crt.sh are contacted for validated public domain names.
