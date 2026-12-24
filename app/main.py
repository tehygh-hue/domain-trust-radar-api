"""Domain & Email Trust Posture Audit API — FastAPI entry point.

API.market / RapidAPI / Zyla ready: every business endpoint is a plain JSON GET with query
parameters, and the OpenAPI 3.1 schema is served at /openapi.json (a static copy lives in
docs/openapi.json with stable operationIds that become MCP tool names).
"""

from __future__ import annotations

import os
import uuid
from datetime import date, datetime, timezone
from typing import Any, Iterator

import httpx
from fastapi import Depends, FastAPI, HTTPException, Query, Request

from . import API_NAME, __version__
from .audit import (
    DISCLAIMER,
    MAX_BATCH_DOMAINS,
    MAX_POINTS,
    RISK_BANDS,
    SCORING_MODEL,
    InputError,
    audit_domain,
    batch_audit,
    email_auth_check,
)
from .sources import USER_AGENT, SourceClient, SourceError

SOURCES = [
    "dns.google (DNS-over-HTTPS: /resolve?name={name}&type={type})",
    "rdap.org (RDAP: /domain/{domain} → registry RDAP JSON)",
    "crt.sh (Certificate Transparency: /?q=%25.{domain}&output=json, best-effort)",
]

DESCRIPTION = """
**Audit any public domain's email spoofing defenses, DNS hardening, registration health and TLS posture in one call — get a deterministic 0–100 `trust_risk_score`, a `risk_band`, typed verdicts and prioritized remediation for security teams, MSPs, procurement and AI agents.**

Domain & Email Trust Posture Audit sits on top of three **public, keyless, free data sources**:
Google Public DNS-over-HTTPS (`dns.google/resolve`), RDAP (`rdap.org/domain/{domain}`) and
crt.sh Certificate Transparency search. Instead of dumping raw DNS records, it evaluates the domain
against a fixed scoring model and returns a **decision**:

- **`trust_risk_score` (0–100)** + `risk_band` (`critical` 80–100 · `high` 60–79 · `medium` 40–59 · `low` 20–39 · `minimal` 0–19)
  with an auditable `score_breakdown.components`:
  `score = min(100, email_auth + dns_security + registration + tls)`
  - **`email_auth` (0–45)** — SPF (missing 20 · multiple/perm-error 18 · `+all` 20 · `?all` 12 · no `all` 8 ·
    `~all` 5 · `-all` 0 · >10 lookups +4) + DMARC (missing 20 · invalid 14 · `p=none` 12 · `p=quarantine` 4 ·
    `p=reject` 0 · `pct<100` +2) + MX (missing 5) — BIMI reported, 0 points.
  - **`dns_security` (0–20)** — CAA (missing 8 · no `issue` tag 4 · present 0) + DNSSEC from RDAP
    `secureDNS.delegationSigned` (unsigned 12 · signed 0).
  - **`registration` (0–20)** — RDAP expiry of the registrable domain (expired 14 · ≤30 d 13 · ≤60 d 11 · ≤90 d 8 · ≤180 d 4 · ≤365 d 1) +
    transfer lock (missing 6) · domain not found in RDAP 20 · pendingDelete/redemption 20 · TLD without RDAP service → unavailable 0.
  - **`tls` (0–15)** — expiry of the live TLS certificate or the newest unexpired CT-log entry (expired 15 · ≤7 d 12 ·
    ≤14 d 9 · ≤30 d 5 · >30 d 0 · no certificates 8 · partial/unavailable/skipped 0). When crt.sh fails or its
    rows are stale, a direct TLS handshake fallback (cached) is used; partial CT data never produces a false TLS_EXPIRED.
- **`email_auth`** — typed SPF / DMARC / MX / BIMI verdicts (`pass` / `warn` / `fail`), parsed policy
  (`policy_strength`, `p=` policy, `rua`, `includes`, lookup count), grade (`A`–`F`) and recommendations.
- **`dns_security`** — CAA `issue` / `issuewild` / `iodef` and DNSSEC delegation status.
- **`registration`** — registrar, created/updated/expires timestamps, `days_until_expiry`,
  `expiry_urgency`, `status_codes`, `transfer_lock`, `delete_lock`, DNSSEC delegation flag.
- **`tls_summary`** — certificate count, unique issuers, latest expiry `not_after`, days left, latest issuer.
- **`issues[]`** — every finding with `code`, `severity` (`critical` / `high` / `medium` / `low` / `info`),
  `category`, `title`, `detail`, `remediation`, `points`; plus ordered `remediation_steps[]`.
- **Batch + CI gate** — `/v1/batch-audit` audits up to 20 domains, ranks them by risk and returns
  `ci_should_fail`, `ci_exit_code`, `ci_reasons[]` so a pipeline or agent can branch on one boolean.
- **Fast email-only check** — `/v1/email-auth-check` runs only the DNS lookups (SPF / DMARC / MX / BIMI)
  for a sub-second spoofing-defense check (no RDAP, no crt.sh).

### Endpoints

| Method | Path | operationId (MCP tool name) | Purpose |
| --- | --- | --- | --- |
| GET | `/health` | `health_check` | Liveness probe |
| GET | `/` | `service_index` | Service metadata, scoring model, endpoint list |
| GET | `/v1/domain-audit` | `domain_trust_audit` | Full domain trust audit (DNS + RDAP + TLS) |
| GET | `/v1/batch-audit` | `domain_trust_batch_audit` | Up to 20 domains, risk-ranked + CI/CD gate |
| GET | `/v1/email-auth-check` | `domain_email_auth_check` | Fast SPF/DMARC/MX/BIMI spoofing-defense check |

### Security and honest limits

- **SSRF guard** — input must be a valid public fully-qualified domain. IP literals (IPv4/IPv6), single-label
  names, `localhost`, and `.local` / `.internal` / `.home.arpa` / `.lan` / `.corp` / `.arpa` / `.test` /
  `.invalid` / `.onion` suffixes are rejected with HTTP 422. The API never fetches arbitrary URLs.
- **Source isolation** — every source is isolated: a DNS, RDAP or crt.sh failure is recorded in
  `evidence.lookup_errors` and contributes 0 points instead of failing the audit. crt.sh is best-effort
  with a timeout and returns `tls_summary.status: unavailable` when slow.
- **Informational only** — not a security guarantee, audit opinion or certification. Public DNS and RDAP
  data are third-party and cached (TTL). Verify material findings before acting. Independent tool, not
  affiliated with Google, ICANN/rdap.org, crt.sh or any registry.
- **Reference date** — pass `as_of=YYYY-MM-DD` to pin the date used for expiry / certificate D-day math
  (default: today UTC).
"""


# OpenAPI media-type level response examples (reviewer/also-worth-doing note 2026-12-24)
ROOT_RESPONSE_EXAMPLE = {
    "service": API_NAME,
    "name": "Domain & Email Trust Posture Audit API",
    "version": "1.0.0",
    "endpoints": ["GET /health", "GET /v1/domain-audit", "GET /v1/batch-audit", "GET /v1/email-auth-check"],
}
HEALTH_RESPONSE_EXAMPLE = {
    "status": "ok",
    "service": "domain-trust-radar",
    "version": "1.0.0",
    "sources": SOURCES,
}
DOMAIN_AUDIT_RESPONSE_EXAMPLE = {
    "api_version": "1.0.0",
    "service": "domain-trust-radar",
    "endpoint": "domain_trust_audit",
    "request_id": "a1b2c3d4e5f6",
    "generated_at": "2026-12-24T00:00:00Z",
    "domain": "github.com",
    "as_of": "2026-12-24",
    "domain_exists": True,
    "trust_risk_score": 21,
    "risk_band": "low",
    "email_auth": {
        "status": "strong",
        "grade": "B",
        "spoofing_risk": "moderate",
        "points": 5,
        "dmarc": {
            "found": True,
            "policy": "quarantine",
            "subdomain_policy": "reject",
            "inherited": False,
            "inherited_from": None,
            "points": 0,
        },
    },
    "dns_security": {"status": "weak", "points": 12},
    "registration": {
        "status": "registered",
        "days_until_expiry": 656,
        "points": 0,
        "looked_up_domain": "github.com",
        "is_subdomain": False,
    },
    "tls_summary": {
        "status": "expiring_watch",
        "days_until_expiry": 19,
        "latest_expiry": "2027-01-11",
        "points": 5,
        "source": "ct",
    },
    "issues": [{"code": "DNSSEC_UNSIGNED", "severity": "medium", "points": 12}],
}
BATCH_AUDIT_RESPONSE_EXAMPLE = {
    "api_version": "1.0.0",
    "service": "domain-trust-radar",
    "endpoint": "domain_trust_batch_audit",
    "request_id": "b2c3d4e5f6a1",
    "generated_at": "2026-12-24T00:00:00Z",
    "items": [
        {
            "domain": "github.com",
            "domain_exists": True,
            "trust_risk_score": 21,
            "risk_band": "low",
            "tls_status": "expiring_watch",
            "registration_status": "registered",
        }
    ],
    "summary": {"requested": 1, "unique_domains": 1, "audited": 1, "max_score": 21, "worst_domain": "github.com"},
    "ci_should_fail": False,
    "ci_exit_code": 0,
    "ci_reasons": [],
}
EMAIL_AUTH_RESPONSE_EXAMPLE = {
    "api_version": "1.0.0",
    "service": "domain-trust-radar",
    "endpoint": "domain_email_auth_check",
    "request_id": "c3d4e5f6a1b2",
    "generated_at": "2026-12-24T00:00:00Z",
    "domain": "github.com",
    "email_spoofing_risk_score": 20,
    "email_spoofing_risk": "moderate",
    "email_auth_grade": "B",
    "email_auth_status": "partial",
    "email_auth": {
        "status": "partial",
        "grade": "B",
        "spoofing_risk": "moderate",
        "points": 9,
        "dmarc": {"policy": "quarantine", "subdomain_policy": "reject", "inherited": False},
    },
}

app = FastAPI(
    title="Domain & Email Trust Posture Audit API",
    version=__version__,
    description=DESCRIPTION,
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
    contact={"name": "Domain & Email Trust Posture Audit API"},
    license_info={"name": "Commercial API - API.market listing"},
    servers=[{"url": "/", "description": "Current host (API.market gateway or direct deployment)"}],
    openapi_tags=[
        {"name": "health", "description": "Liveness and service info"},
        {"name": "domain-audit", "description": "Full trust posture audit for one domain"},
        {"name": "batch-audit", "description": "Batch audit of up to 20 domains with a CI/CD gate"},
        {"name": "email-auth", "description": "Fast SPF/DMARC/MX/BIMI spoofing-defense check"},
    ],
)


def verify_proxy_secret(request: Request) -> None:
    """Optional RapidAPI gateway check.

    When ``RAPIDAPI_PROXY_SECRET`` is set in the environment, business endpoints require the
    matching ``X-RapidAPI-Proxy-Secret`` header (RapidAPI sends it automatically).
    When the variable is unset the check is disabled. The header is read from the raw
    request so it does not appear as an input parameter in the public OpenAPI schema.
    """
    expected = os.environ.get("RAPIDAPI_PROXY_SECRET")
    if not expected:
        return
    supplied = request.headers.get("X-RapidAPI-Proxy-Secret")
    if not supplied or supplied != expected:
        raise HTTPException(status_code=401, detail="Invalid or missing X-RapidAPI-Proxy-Secret header.")


def get_source_client() -> Iterator[SourceClient]:
    """FastAPI dependency: an httpx-backed client for dns.google, rdap.org and crt.sh.

    Tests override this dependency with an ``httpx.MockTransport`` client.
    """
    timeout = httpx.Timeout(20.0, connect=10.0)
    with httpx.Client(
        timeout=timeout,
        headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
        follow_redirects=True,
    ) as http:
        yield SourceClient(http)


def _envelope(endpoint: str, payload: dict[str, Any]) -> dict[str, Any]:
    return {
        "api_version": __version__,
        "service": API_NAME,
        "endpoint": endpoint,
        "request_id": uuid.uuid4().hex[:12],
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        **payload,
    }


def _handle_errors(fn, *args, **kwargs) -> dict[str, Any]:
    try:
        return fn(*args, **kwargs)
    except InputError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except SourceError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


def _reference_date(as_of: date | None) -> date:
    """Reference date for expiry math. Default: today in UTC."""
    if as_of is not None:
        return as_of
    return datetime.now(timezone.utc).date()


def _split_csv(value: str | None) -> list[str]:
    if not value:
        return []
    return [part.strip() for part in value.replace("\n", ",").split(",") if part.strip()]


@app.get(
    "/",
    tags=["health"],
    summary="Service index",
    operation_id="service_index",
    description="Service metadata, version, endpoint list, scoring model and usage notes.",
    responses={
        200: {"description": "Service index", "content": {"application/json": {"example": ROOT_RESPONSE_EXAMPLE}}}
    },
)
def root() -> dict[str, Any]:
    return {
        "service": API_NAME,
        "name": "Domain & Email Trust Posture Audit API",
        "version": __version__,
        "description": (
            "Domain and email trust posture audit on keyless public sources (dns.google DoH, rdap.org RDAP, "
            "crt.sh CT logs): 0-100 trust_risk_score, email_auth (SPF/DMARC/MX/BIMI), dns_security (CAA/DNSSEC), "
            "registration expiry & locks, TLS certificate summary, issues + remediation, batch audit with a CI/CD gate."
        ),
        "docs": "/docs",
        "openapi": "/openapi.json",
        "endpoints": [
            "GET /health",
            "GET /v1/domain-audit",
            "GET /v1/batch-audit",
            "GET /v1/email-auth-check",
        ],
        "sources": SOURCES,
        "risk_bands": list(RISK_BANDS),
        "max_points": dict(MAX_POINTS),
        "scoring": SCORING_MODEL,
        "max_batch_domains": MAX_BATCH_DOMAINS,
        "reference_date_timezone": "UTC (override with `as_of`)",
        "disclaimer": DISCLAIMER,
    }


@app.get(
    "/health",
    tags=["health"],
    summary="Health check",
    operation_id="health_check",
    description="Liveness probe. Returns status, service name, version and the live source list.",
    responses={
        200: {"description": "Liveness probe", "content": {"application/json": {"example": HEALTH_RESPONSE_EXAMPLE}}}
    },
)
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "service": API_NAME,
        "version": __version__,
        "sources": SOURCES,
    }


@app.get(
    "/v1/domain-audit",
    tags=["domain-audit"],
    summary="Full domain trust posture audit (email auth, DNS security, registration, TLS)",
    operation_id="domain_trust_audit",
    description=(
        "Audit one public domain. Runs DNS-over-HTTPS lookups (MX, TXT, _dmarc TXT, _bimi/default._bimi TXT, "
        "CAA, NS, A, AAAA), an RDAP registry lookup (expiry, registrar, status codes, DNSSEC delegationSigned) "
        "and — unless include_tls=false — a best-effort crt.sh Certificate Transparency summary. Returns "
        "`trust_risk_score` (0-100), `risk_band`, `email_auth` (SPF/DMARC/MX/BIMI verdicts + grade + "
        "recommendations), `dns_security` (CAA + DNSSEC), `registration` (expiry D-day, transfer lock, status), "
        "`tls_summary`, `issues[]` and `remediation_steps[]`. Upstream failures are isolated per source. "
        "Input must be a public domain — IP literals, localhost and internal/reserved suffixes are rejected (422). "
        "Pass `as_of=YYYY-MM-DD` to pin the expiry/certificate reference date."
    ),
    dependencies=[Depends(verify_proxy_secret)],
    response_description="Full domain trust audit: score, components, issues and remediation.",
    responses={
        200: {
            "description": "Full domain trust audit: score, components, issues and remediation.",
            "content": {"application/json": {"example": DOMAIN_AUDIT_RESPONSE_EXAMPLE}},
        }
    },
)
def domain_audit(
    domain: str = Query(
        ...,
        min_length=1,
        max_length=253,
        description="Public domain name to audit (no scheme/port/path), e.g. `github.com`, `google.com`, `example.com`. IDN is converted to punycode.",
        examples=["github.com"],
    ),
    include_tls: bool = Query(
        True,
        description="When true (default), query crt.sh for a Certificate Transparency TLS certificate summary. Set false for a fast DNS+RDAP-only audit.",
    ),
    as_of: date | None = Query(
        None,
        description="Reference date for registration-expiry and certificate-expiry D-day math (YYYY-MM-DD). Default: today (UTC).",
        examples=["2026-12-23"],
    ),
    sc: SourceClient = Depends(get_source_client),
) -> dict[str, Any]:
    today = _reference_date(as_of)
    payload = _handle_errors(audit_domain, sc, domain, today, include_tls=include_tls)
    payload["query"] = {"domain": payload["domain"], "include_tls": include_tls, "as_of": today.isoformat()}
    payload["disclaimer"] = DISCLAIMER
    return _envelope("domain_trust_audit", payload)


@app.get(
    "/v1/batch-audit",
    tags=["batch-audit"],
    summary="Batch audit up to 20 domains, risk-ranked, with a CI/CD gate",
    operation_id="domain_trust_batch_audit",
    description=(
        "Audit up to 20 domains in one call. Pass `domains` as a comma- or newline-separated list. Each domain "
        "gets the `/v1/domain-audit` assessment; the response returns a risk-ranked summary (highest "
        "`trust_risk_score` first), per-domain key findings, `summary` counts (band distribution, max/mean score, "
        "worst domain, domains needing attention), `invalid_domains[]` and a CI/CD gate: `ci_should_fail` is "
        "true when any domain's band is in `fail_on_bands` (default `critical,high`), or its score is >= "
        "`fail_on_score` (default 80), or `fail_on_unresolved=true` and the domain does not resolve, or "
        "`fail_on_invalid=true` and the list contained an invalid domain. `ci_exit_code` (0/1) and `ci_reasons[]` "
        "make branching trivial for pipelines and AI agents."
    ),
    dependencies=[Depends(verify_proxy_secret)],
    response_description="Risk-ranked per-domain summaries, summary counts, invalid domains and CI gate decision.",
    responses={
        200: {
            "description": "Risk-ranked per-domain summaries, summary counts, invalid domains and CI gate decision.",
            "content": {"application/json": {"example": BATCH_AUDIT_RESPONSE_EXAMPLE}},
        }
    },
)
def batch_audit_endpoint(
    domains: str = Query(
        ...,
        min_length=1,
        max_length=2000,
        description="Comma- or newline-separated public domains, up to 20 unique entries (e.g. `github.com,google.com,example.com`). Exact duplicates are removed and counted in summary.duplicates_removed.",
        examples=["github.com,google.com,example.com"],
    ),
    include_tls: bool = Query(
        True,
        description="When true (default), include the crt.sh TLS summary per domain. Set false for a much faster DNS+RDAP batch.",
    ),
    fail_on_bands: str = Query(
        "critical,high",
        max_length=120,
        description="Comma-separated risk bands that fail the gate: critical, high, medium, low, minimal. An empty string disables the band check.",
        examples=["critical,high"],
    ),
    fail_on_score: int = Query(
        80,
        ge=0,
        le=100,
        description="Fail the gate when any domain's trust_risk_score is >= this value (default 80).",
    ),
    fail_on_unresolved: bool = Query(
        False,
        description="When true, a domain that does not resolve (NXDOMAIN) or whose audit failed also fails the gate.",
    ),
    fail_on_invalid: bool = Query(
        True,
        description="When true (default), any invalid/rejected entry in `domains` (for example an IP address or internal host) fails the gate.",
    ),
    as_of: date | None = Query(
        None,
        description="Reference date for expiry D-day math (YYYY-MM-DD). Default: today (UTC).",
        examples=["2026-12-23"],
    ),
    sc: SourceClient = Depends(get_source_client),
) -> dict[str, Any]:
    today = _reference_date(as_of)
    payload = _handle_errors(
        batch_audit,
        sc,
        domains,
        today,
        include_tls=include_tls,
        fail_on_bands=tuple(_split_csv(fail_on_bands)),
        fail_on_score=fail_on_score,
        fail_on_unresolved=fail_on_unresolved,
        fail_on_invalid=fail_on_invalid,
    )
    payload["query"] = {
        "domains": domains,
        "include_tls": include_tls,
        "fail_on_bands": payload["ci_gate"]["fail_on_bands"],
        "fail_on_score": fail_on_score,
        "fail_on_unresolved": fail_on_unresolved,
        "fail_on_invalid": fail_on_invalid,
        "as_of": today.isoformat(),
    }
    payload["disclaimer"] = DISCLAIMER
    return _envelope("domain_trust_batch_audit", payload)


@app.get(
    "/v1/email-auth-check",
    tags=["email-auth"],
    summary="Fast SPF / DMARC / MX / BIMI spoofing-defense check for one domain",
    operation_id="domain_email_auth_check",
    description=(
        "High-speed email spoofing defense check using only DNS-over-HTTPS lookups at the domain apex and "
        "`_dmarc.<domain>` / `_bimi.<domain>` (falling back to `default._bimi.<domain>`): SPF record, DMARC "
        "policy, MX presence and BIMI. No RDAP and no crt.sh, so it returns in a handful of DNS queries. "
        "Returns `email_spoofing_risk_score` (0-100), `email_spoofing_risk` (low/moderate/elevated/high), "
        "`email_auth_grade` (A-F), `email_auth_status`, the full typed `email_auth` block, `issues[]` and "
        "`remediation_steps[]`."
    ),
    dependencies=[Depends(verify_proxy_secret)],
    response_description="Email authentication verdicts, spoofing risk score, grade, issues and remediation.",
    responses={
        200: {
            "description": "Email authentication verdicts, spoofing risk score, grade, issues and remediation.",
            "content": {"application/json": {"example": EMAIL_AUTH_RESPONSE_EXAMPLE}},
        }
    },
)
def email_auth_endpoint(
    domain: str = Query(
        ...,
        min_length=1,
        max_length=253,
        description="Public domain name to check (no scheme/port/path), e.g. `github.com`. IDN is converted to punycode.",
        examples=["github.com"],
    ),
    sc: SourceClient = Depends(get_source_client),
) -> dict[str, Any]:
    payload = _handle_errors(email_auth_check, sc, domain)
    payload["query"] = {"domain": payload["domain"]}
    payload["disclaimer"] = DISCLAIMER
    return _envelope("domain_email_auth_check", payload)
