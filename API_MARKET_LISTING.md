# API.market Listing — Domain & Email Trust Posture Audit API

> Status (2026-12-25): submitted to API.market — **In Review** (re-submitted 2026-12-24). Active plans: **Free trial** $0 · 100 calls / 7 days (HARD) · **Pro** $19/mo · 1,000 · **Ultra** $49/mo · 5,000. Live health: https://domain-trust-radar-api.onrender.com/health · Catalog: https://tehygh-hue.github.io/b2b-api-mcp-hub/#domain-trust-radar

English listing copy for API.market (20% fee, same-day payout, auto-generated MCP endpoint from OpenAPI).

## Listing fields

| Field | Value |
| --- | --- |
| **Name** | Domain & Email Trust Posture Audit API |
| **Tagline** | Audit any domain's email spoofing defenses, DNS security, registration and TLS in one call — 0–100 score, CI gate, MCP-ready |
| **Category** | Security / Email Security & Domain Intelligence (secondary: Developer Tools, Compliance) |
| **Tags** | domain audit, email security, spf, dmarc, bimi, mx, dkim, caa, dnssec, rdap, crt.sh, certificate transparency, tls, spoofing, phishing, domain expiry, security posture, ci/cd, mcp, ai-agent |
| **OpenAPI spec** | `docs/openapi.json` (OpenAPI 3.1, stable operationIds) |
| **Base URL for listing** | `https://domain-trust-radar-api.onrender.com` |
| **Health check** | `GET /health` |
| **Auth** | API.market managed key (the header API.market shows in your dashboard, e.g. `Authorization: Bearer $API_MARKET_KEY`) |

## Short description (≤ 160 chars)

Domain trust audit: SPF/DMARC/MX/BIMI, CAA, DNSSEC, RDAP expiry, TLS certs — 0–100 score, issues, CI gate.

## Long description

**One call tells a security team, MSP, procurement reviewer or AI agent how exposed a domain is to email spoofing, DNS hijacking and lapsed certificates — and exactly what to fix first.**

Domain & Email Trust Posture Audit API sits on top of three **public, keyless, free sources**: Google Public DNS-over-HTTPS (`dns.google/resolve`), RDAP (`rdap.org/domain/{domain}`) and crt.sh Certificate Transparency search. Instead of returning raw records, it evaluates the domain against a fixed scoring model and returns a **decision**:

What you get back:

- **`trust_risk_score` (0–100)** + **`risk_band`** (`critical` 80–100 · `high` 60–79 · `medium` 40–59 · `low` 20–39 · `minimal` 0–19)
  with an auditable `score_breakdown.components`:
  `score = min(100, email_auth + dns_security + registration + tls)`
  - **`email_auth` (0–45)** — SPF (missing 20 · multiple/perm-error 18 · `+all` 20 · `?all` 12 · no `all` 8 · `~all` 5 · `-all` 0 · >10 lookups +4) + DMARC (missing 20 · invalid 14 · `p=none` 12 · `p=quarantine` 4 · `p=reject` 0 · `pct<100` +2) + MX (missing 5) — BIMI is reported, 0 points.
  - **`dns_security` (0–20)** — CAA (missing 8 · no `issue` tag 4 · present 0) + DNSSEC from RDAP `secureDNS.delegationSigned` (unsigned 12 · signed 0).
  - **`registration` (0–20)** — RDAP expiry (expired 14 · ≤30 d 13 · ≤60 d 11 · ≤90 d 8 · ≤180 d 4 · ≤365 d 1) + transfer lock (missing 6) · domain not found in RDAP 20 · pendingDelete/redemption 20.
  - **`tls` (0–15)** — crt.sh summary of the most recently issued certificate: expired 15 · ≤7 d 12 · ≤14 d 9 · ≤30 d 5 · >30 d 0 · no certificates 8 · unavailable/skipped 0.
- **`email_auth`** — typed SPF / DMARC / MX / BIMI verdicts (`pass` / `warn` / `fail`), parsed policy (`policy_strength`, `p=`, `rua`, `includes`, lookup count), grade (`A`–`F`), `spoofing_risk` and recommendations.
- **`dns_security`** — CAA `issue` / `issuewild` / `iodef` and DNSSEC delegation status.
- **`registration`** — registrar, created/updated/expires, `days_until_expiry`, `expiry_urgency`, `status_codes`, `transfer_lock`, `delete_lock`, DNSSEC delegation flag.
- **`tls_summary`** — certificate count, unique issuers, `latest_expiry`, `furthest_expiry`, `days_until_expiry`, latest issuer/common name.
- **`issues[]`** — every finding with `code`, `severity` (`critical` / `high` / `medium` / `low` / `info`), `category`, `title`, `detail`, `remediation`, `points` — plus ordered `remediation_steps[]`.
- **Batch + CI gate** — `/v1/batch-audit` audits up to 20 domains, ranks them by risk, returns a summary and `ci_should_fail` / `ci_exit_code` / `ci_reasons[]`.
- **Fast email-only check** — `/v1/email-auth-check` runs only the DNS lookups (SPF / DMARC / MX / BIMI) for a sub-second spoofing-defense check.
- **Isolated failures** — a DNS, RDAP or crt.sh outage is recorded in `evidence.lookup_errors` and contributes 0 points; the audit still returns HTTP 200.

### Endpoints

| Method | Path | operationId (MCP tool name) | What it does |
| --- | --- | --- | --- |
| GET | `/health` | `health_check` | Liveness probe |
| GET | `/` | `service_index` | Service metadata + full scoring model |
| GET | `/v1/domain-audit` | `domain_trust_audit` | Full domain trust audit (DNS + RDAP + TLS) |
| GET | `/v1/batch-audit` | `domain_trust_batch_audit` | Up to 20 domains, risk-ranked + CI/CD gate |
| GET | `/v1/email-auth-check` | `domain_email_auth_check` | Fast SPF/DMARC/MX/BIMI spoofing-defense check |

### Parameters

| Tool | Parameters |
| --- | --- |
| `domain_trust_audit` | `{domain (required), include_tls?, as_of?}` |
| `domain_trust_batch_audit` | `{domains (required, ≤20), include_tls?, fail_on_bands?, fail_on_score?, fail_on_unresolved?, fail_on_invalid?, as_of?}` |
| `domain_email_auth_check` | `{domain (required)}` |

### MCP-ready (AI agents can call and pay per call)

Every operationId above is a stable MCP tool name once API.market generates the MCP endpoint from `docs/openapi.json`.
An agent can ask *"audit example.com and fail CI if the risk band is high or critical"* and branch on `ci_should_fail` / `ci_exit_code`.

## Pricing plans (API.market)

| Plan | Price | Quota | Notes |
| --- | --- | --- | --- |
| **Free trial** | $0 | 100 calls / 7 days (HARD) | Evaluation, single domain lookups |
| **Pro** | $19 / mo | 1,000 requests / month | Weekly domain audits, CI jobs, bots |
| **Ultra** | $49 / mo | 5,000 requests / month | Daily agent polling, MSP/multi-domain audits |

Suggested rate limit: Free 1 req/s, Pro/Ultra 5 req/s. Responses are cached in-process (`CACHE_TTL_SECONDS`, default 300 s for DNS/RDAP, `CRT_SH_TTL_SECONDS` 900 s for crt.sh) so repeated audits are cheap.

## Example requests

### Full domain audit (single call, DNS + RDAP + TLS)

```bash
curl -s "https://domain-trust-radar-api.onrender.com/v1/domain-audit?domain=github.com&as_of=2026-12-23" \
  -H "Authorization: Bearer $API_MARKET_KEY"
```

### Fast audit without crt.sh (DNS + RDAP only)

```bash
curl -s "https://domain-trust-radar-api.onrender.com/v1/domain-audit?domain=example.com&include_tls=false" \
  -H "Authorization: Bearer $API_MARKET_KEY"
```

### Email spoofing defense check (DNS only, sub-second)

```bash
curl -s "https://domain-trust-radar-api.onrender.com/v1/email-auth-check?domain=github.com" \
  -H "Authorization: Bearer $API_MARKET_KEY"
```

### Batch audit with CI gate (fail on critical/high or score ≥ 80)

```bash
curl -s "https://domain-trust-radar-api.onrender.com/v1/batch-audit?domains=github.com,google.com,example.com&as_of=2026-12-23" \
  -H "Authorization: Bearer $API_MARKET_KEY"
```

### Strict CI gate (custom thresholds, fail on unresolved domains too)

```bash
curl -s "https://domain-trust-radar-api.onrender.com/v1/batch-audit?domains=github.com,example.com&fail_on_bands=critical,high,medium&fail_on_score=40&fail_on_unresolved=true" \
  -H "Authorization: Bearer $API_MARKET_KEY"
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
      "email_auth": {"points": 9, "max": 45, "reason": "SPF warn (5 pts) + DMARC warn (4 pts) + MX pass (0 pts)."},
      "dns_security": {"points": 12, "max": 20, "reason": "CAA pass (0 pts) + DNSSEC fail (12 pts)."},
      "registration": {"points": 0, "max": 20, "reason": "Registered via MarkMonitor Inc.; expiry 656 days away; transfer lock present."},
      "tls": {"points": 0, "max": 15, "reason": "TLS summary skipped (include_tls=false)."}
    },
    "max_points": {"email_auth": 45, "dns_security": 20, "registration": 20, "tls": 15},
    "max_applicable": 85,
    "tls_included": false
  },
  "email_auth": {
    "status": "partial",
    "grade": "B",
    "spoofing_risk": "moderate",
    "points": 9,
    "spf": {"found": true, "policy_strength": "soft", "all_mechanism": "~all", "lookup_count_estimate": 8, "verdict": "warn", "points": 5},
    "dmarc": {"found": true, "policy": "quarantine", "subdomain_policy": "reject", "pct": 100, "verdict": "warn", "points": 4},
    "mx": {"found": true, "count": 1, "records": [{"priority": 0, "host": "github-com.mail.protection.outlook.com"}], "verdict": "pass", "points": 0},
    "bimi": {"found": false, "verdict": "absent", "points": 0}
  },
  "dns_security": {
    "status": "weak",
    "points": 12,
    "caa": {"found": true, "issue": ["digicert.com", "globalsign.com", "sectigo.com"], "issuewild": ["letsencrypt.org"], "verdict": "pass", "points": 0},
    "dnssec": {"status": "unsigned", "signed": false, "verdict": "fail", "points": 12}
  },
  "registration": {
    "status": "registered",
    "registrar": "MarkMonitor Inc.",
    "expires_at": "2028-10-09T18:20:50Z",
    "days_until_expiry": 656,
    "expiry_urgency": "ok",
    "transfer_lock": true,
    "delete_lock": true,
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

See `docs/SAMPLE_OUTPUT.md` for the full live captures of every endpoint (including `example.com` with a live crt.sh TLS summary and the CI gate responses).

## Scoring model (v1.0, auditable)

```
trust_risk_score = min(100, email_auth + dns_security + registration + tls)
risk_band: critical 80-100 · high 60-79 · medium 40-59 · low 20-39 · minimal 0-19

email_auth (45): SPF max 20 · DMARC max 20 · MX max 5 · BIMI 0 (informational)
  SPF:   missing 20 · multiple 18 · +all 20 · ?all 12 · no all 8 · ~all 5 · -all 0 · >10 lookups +4
  DMARC: missing 20 · invalid/multiple 14 · p=none 12 · p=quarantine 4 · p=reject 0 · pct<100 +2
  MX:    missing 5 · present or Null MX 0
dns_security (20): CAA missing 8 · no issue tag 4 · present 0
                   DNSSEC unsigned 12 · signed 0 · unavailable 0 (isolated)
registration (20): expiry ≤30 d 13 · ≤60 d 11 · ≤90 d 8 · ≤180 d 4 · ≤365 d 1 · expired 14
                   no transfer lock +6 · RDAP 404 20 · pendingDelete 20
tls (15): latest-issued CT cert expired 15 · ≤7 d 12 · ≤14 d 9 · ≤30 d 5 · >30 d 0 · no certs 8 · unavailable 0
```

### What it can and cannot do (be honest with buyers)

- **Can**: validate public domains (with SSRF guard), evaluate SPF / DMARC / MX / BIMI from live DNS-over-HTTPS, CAA, RDAP registration expiry / registrar / status codes / DNSSEC delegation flag, crt.sh CT-log TLS summary (latest issued certificate expiry + issuer), produce a deterministic score, typed issues and ordered remediation, rank up to 20 domains and gate CI.
- **Cannot**: enumerate every DKIM selector, send test emails, check blocklists / domain reputation, validate the full DNSSEC chain (RDAP delegation flag only), or return a TLS summary when crt.sh is slow/failing (it is isolated as `unavailable`). RDAP is unavailable for some TLDs.
- **Informational only** — not a security guarantee, audit opinion or certification. Public DNS/RDAP/CT data is third-party and cached (TTL). Independent tool, not affiliated with Google, ICANN/rdap.org, crt.sh or any registry.

## Error codes

| Status | Meaning |
| --- | --- |
| 200 | OK (including audits where a source failed — see `evidence.lookup_errors` / `tls_summary.status: unavailable`) |
| 401 | Missing/invalid `X-RapidAPI-Proxy-Secret` (only when `RAPIDAPI_PROXY_SECRET` is set on the server) |
| 422 | Invalid input: malformed/unsafe domain (IP literal, localhost, internal/reserved suffix, URL/port/path, wildcard), missing `domain`, empty `domains`, > 20 unique domains, unknown `fail_on_bands`, out-of-range `fail_on_score`, or malformed date |
| 503 | Unexpected upstream failure surfaced as a request-level error (rare — per-source failures are isolated inside 200 responses) |

## API.market publish checklist

1. Deploy the service (Render free — `render.yaml` included — or Docker) and confirm `GET /health` → `{"status":"ok"}`.
2. Upload `docs/openapi.json` to API.market.
3. Set the base URL to your Render service URL; add `X-RapidAPI-Proxy-Secret` only if you set `RAPIDAPI_PROXY_SECRET` on the server.
4. Check that API.market auto-generated the MCP endpoint and exposes the 5 tools (`health_check`, `service_index`, `domain_trust_audit`, `domain_trust_batch_audit`, `domain_email_auth_check`).
5. Create the plans (Free trial $0 · 100 calls / 7 days HARD limit · Pro $19 1,000/mo · Ultra $49 5,000/mo).
6. Test each endpoint from the console (e.g. `GET /v1/domain-audit?domain=github.com`, `GET /v1/batch-audit?domains=github.com,example.com`, `GET /v1/email-auth-check?domain=github.com`).

## Notes

- **Stateless / no retention:** requests are processed in memory only. DNS-over-HTTPS and RDAP responses are cached in-process for 5 minutes (`CACHE_TTL_SECONDS`), crt.sh rows for 15 minutes (`CRT_SH_TTL_SECONDS`).
- **Render free tier:** sleeps after ~15 min idle; first call can take ~30–60 s to wake.
- **Latency:** `/v1/email-auth-check` is ~5 DNS queries (sub-second warm). `/v1/domain-audit` is ~9 DNS queries + RDAP; with `include_tls=true` it waits for crt.sh (timeout `CRT_SH_TIMEOUT_SECONDS`, default 15 s, isolated). `/v1/batch-audit` runs domains in parallel and crt.sh is the slowest source — use `include_tls=false` for a fast CI run.
- **Pin the reference date** with `as_of=YYYY-MM-DD` to reproduce expiry math exactly.
- **SSRF:** the API never fetches arbitrary URLs; only dns.google, rdap.org and crt.sh are contacted for validated public domain names.
