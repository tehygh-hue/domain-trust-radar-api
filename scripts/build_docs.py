"""Regenerate docs/openapi.json and docs/SAMPLE_OUTPUT.md from the live app.

Usage (from the project root):
    python3 scripts/build_docs.py

1. Dumps the FastAPI OpenAPI 3.1 schema to docs/openapi.json (static copy shared by
   API.market / RapidAPI / Zyla; operationIds become MCP tool names).
2. Runs the full pytest suite (mocked + live smoke) and records the summary line.
3. Captures real request/response pairs for every endpoint (live dns.google / rdap.org /
   crt.sh calls) into docs/SAMPLE_OUTPUT.md.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from fastapi.testclient import TestClient  # noqa: E402

from app.main import app  # noqa: E402
from app.sources import clear_cache  # noqa: E402

DOCS = ROOT / "docs"
AS_OF = "2026-12-23"


def _j(obj) -> str:
    return json.dumps(obj, ensure_ascii=False, indent=2)


def _run_pytest() -> str:
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "--no-header"],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    out = (proc.stdout or "") + (proc.stderr or "")
    lines = [ln for ln in out.strip().splitlines() if ln.strip()]
    summary = lines[-1] if lines else "(no pytest output)"
    if proc.returncode != 0:
        print(out)
        raise SystemExit(f"pytest failed with exit code {proc.returncode}")
    return summary


def _get(client: TestClient, path: str, params: dict | None = None) -> dict:
    r = client.get(path, params=params or {})
    if r.status_code != 200:
        raise SystemExit(f"live call failed: GET {path} -> {r.status_code} {r.text[:300]}")
    return r.json()


def _table(rows: list[dict], header: list[str], keys: list[str]) -> list[str]:
    out = ["| " + " | ".join(header) + " |", "| " + " | ".join("---" for _ in header) + " |"]
    for r in rows:
        cells = []
        for k in keys:
            v = r.get(k)
            if isinstance(v, list):
                v = ", ".join(str(x) for x in v)
            cells.append(str(v if v is not None else "—").replace("|", "\\|")[:120])
        out.append("| " + " | ".join(cells) + " |")
    return out


def main() -> None:
    DOCS.mkdir(parents=True, exist_ok=True)
    clear_cache()
    client = TestClient(app)

    # ---- static OpenAPI (for API.market / RapidAPI / Zyla import)
    spec = client.get("/openapi.json").json()
    (DOCS / "openapi.json").write_text(json.dumps(spec, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    # ---- full pytest (mocked + live)
    pytest_summary = _run_pytest()

    # ---- live request/response pairs
    clear_cache()
    health = client.get("/health").json()
    index = client.get("/").json()

    gh = _get(client, "/v1/domain-audit", {"domain": "github.com", "include_tls": "false", "as_of": AS_OF})
    ex = _get(client, "/v1/domain-audit", {"domain": "example.com", "include_tls": "true", "as_of": AS_OF})
    gg = _get(client, "/v1/domain-audit", {"domain": "google.com", "include_tls": "false", "as_of": AS_OF})
    batch = _get(
        client,
        "/v1/batch-audit",
        {"domains": "github.com,google.com,example.com", "include_tls": "false", "as_of": AS_OF},
    )
    batch_fail = client.get(
        "/v1/batch-audit",
        params={"domains": "github.com,127.0.0.1", "include_tls": "false", "as_of": AS_OF},
    ).json()
    email_gh = _get(client, "/v1/email-auth-check", {"domain": "github.com"})
    email_ex = _get(client, "/v1/email-auth-check", {"domain": "example.com"})

    err_ip = client.get("/v1/domain-audit", params={"domain": "127.0.0.1"}).json()
    err_local = client.get("/v1/domain-audit", params={"domain": "localhost"}).json()
    err_url = client.get("/v1/domain-audit", params={"domain": "http://example.com"}).json()
    err_meta = client.get("/v1/domain-audit", params={"domain": "metadata.google.internal"}).json()
    err_batch = client.get(
        "/v1/batch-audit",
        params={"domains": ",".join(f"d{i}.example.com" for i in range(21)), "include_tls": "false"},
    ).json()

    md: list[str] = []
    md.append("# SAMPLE_OUTPUT — Domain & Email Trust Posture Audit API")
    md.append("")
    md.append(f"- Generated: {datetime.now(timezone.utc).isoformat(timespec='seconds')}")
    md.append(f"- API version: **{health['version']}** · service: `{health['service']}`")
    md.append(f"- Reference date (`as_of`): **{AS_OF}** (default: today UTC; `as_of` overrides it)")
    md.append(f"- pytest result (mock + live): `{pytest_summary}`")
    md.append("")
    md.append(
        "All responses below were produced live: FastAPI `TestClient` → real dns.google "
        "(DNS-over-HTTPS), rdap.org (RDAP) and crt.sh (Certificate Transparency) — no API keys "
        "(captured 2026-12-23 UTC). DNS/RDAP/CT data changes continuously, so expiry days and "
        "scores will differ when you re-run; the scoring formula and response shape do not."
    )
    md.append("")
    md.append(
        "> Note: crt.sh is best-effort and returns 502/404/timeouts intermittently. When it fails, "
        "the response keeps HTTP 200 and reports `tls_summary.status: \"unavailable\"` with a "
        "`TLS_UNAVAILABLE` info issue (isolated, 0 points)."
    )
    md.append("")

    md.append("## 1. GET /health")
    md.append("")
    md.append("```json")
    md.append(_j(health))
    md.append("```")
    md.append("")

    md.append("## 2. GET / — service index")
    md.append("")
    md.append("```json")
    md.append(_j({k: index[k] for k in ("service", "name", "version", "endpoints", "sources", "risk_bands", "max_points", "max_batch_domains")}))
    md.append("```")
    md.append("")
    md.append("Full scoring model (`index.scoring`):")
    md.append("")
    md.append("```json")
    md.append(_j(index["scoring"]))
    md.append("```")
    md.append("")

    md.append("## 3. GET /v1/domain-audit?domain=github.com&include_tls=false — score / band / components")
    md.append("")
    md.append("```bash")
    md.append('curl -s "$BASE_URL/v1/domain-audit?domain=github.com&as_of=2026-12-23"')
    md.append("```")
    md.append("")
    md.append("Score summary:")
    md.append("")
    md.append("```json")
    md.append(
        _j(
            {
                "domain": gh["domain"],
                "as_of": gh["as_of"],
                "domain_exists": gh["domain_exists"],
                "trust_risk_score": gh["trust_risk_score"],
                "risk_band": gh["risk_band"],
                "score_breakdown": gh["score_breakdown"],
                "issue_counts": gh["issue_counts"],
            }
        )
    )
    md.append("```")
    md.append("")
    md.append("Email auth block:")
    md.append("")
    md.append("```json")
    md.append(_j(gh["email_auth"]))
    md.append("```")
    md.append("")
    md.append("DNS security + registration:")
    md.append("")
    md.append("```json")
    md.append(_j({"dns_security": gh["dns_security"], "registration": gh["registration"]}))
    md.append("```")
    md.append("")
    md.append("Issues + remediation steps:")
    md.append("")
    md.append("```json")
    md.append(_j({"issues": gh["issues"], "remediation_steps": gh["remediation_steps"]}))
    md.append("```")
    md.append("")
    md.append("Evidence (queried DNS names/types, RDAP status, lookup errors):")
    md.append("")
    md.append("```json")
    md.append(_j(gh["evidence"]))
    md.append("```")
    md.append("")
    md.append("(For this request `include_tls=false` was passed, so `tls_summary.status` is `skipped` and `max_applicable` is 85.)")
    md.append("")

    md.append("## 4. GET /v1/domain-audit?domain=example.com&include_tls=true — TLS summary + DNSSEC signed")
    md.append("")
    md.append("```bash")
    md.append('curl -s "$BASE_URL/v1/domain-audit?domain=example.com&include_tls=true"')
    md.append("```")
    md.append("")
    md.append("```json")
    md.append(
        _j(
            {
                "domain": ex["domain"],
                "as_of": ex["as_of"],
                "domain_exists": ex["domain_exists"],
                "trust_risk_score": ex["trust_risk_score"],
                "risk_band": ex["risk_band"],
                "score_breakdown": ex["score_breakdown"],
                "email_auth_brief": {
                    "status": ex["email_auth"]["status"],
                    "grade": ex["email_auth"]["grade"],
                    "points": ex["email_auth"]["points"],
                    "spf": {
                        "policy_strength": ex["email_auth"]["spf"]["policy_strength"],
                        "all_mechanism": ex["email_auth"]["spf"]["all_mechanism"],
                    },
                    "dmarc": {
                        "policy": ex["email_auth"]["dmarc"]["policy"],
                        "subdomain_policy": ex["email_auth"]["dmarc"]["subdomain_policy"],
                    },
                    "mx": ex["email_auth"]["mx"],
                    "bimi": ex["email_auth"]["bimi"],
                    "recommendations": ex["email_auth"]["recommendations"],
                },
                "dns_security": ex["dns_security"],
                "registration": ex["registration"],
                "tls_summary": ex["tls_summary"],
                "issues": ex["issues"],
                "remediation_steps": ex["remediation_steps"],
            }
        )
    )
    md.append("```")
    md.append("")

    md.append("## 5. GET /v1/domain-audit?domain=google.com&include_tls=false — big-domain snapshot")
    md.append("")
    md.append("```bash")
    md.append('curl -s "$BASE_URL/v1/domain-audit?domain=google.com&include_tls=false"')
    md.append("```")
    md.append("")
    md.append("```json")
    md.append(
        _j(
            {
                "domain": gg["domain"],
                "as_of": gg["as_of"],
                "trust_risk_score": gg["trust_risk_score"],
                "risk_band": gg["risk_band"],
                "component_points": {k: v["points"] for k, v in gg["score_breakdown"]["components"].items()},
                "email_auth_brief": {
                    "status": gg["email_auth"]["status"],
                    "grade": gg["email_auth"]["grade"],
                    "points": gg["email_auth"]["points"],
                    "spf_policy": gg["email_auth"]["spf"]["policy_strength"],
                    "spf_record": gg["email_auth"]["spf"]["record"],
                    "dmarc": gg["email_auth"]["dmarc"]["record"],
                    "mx": gg["email_auth"]["mx"],
                    "bimi": gg["email_auth"]["bimi"],
                },
                "dns_security": gg["dns_security"],
                "registration": gg["registration"],
                "issues": gg["issues"],
                "remediation_steps": gg["remediation_steps"],
            }
        )
    )
    md.append("```")
    md.append("")

    md.append("## 6. GET /v1/batch-audit?domains=github.com,google.com,example.com&include_tls=false")
    md.append("")
    md.append("```bash")
    md.append('curl -s "$BASE_URL/v1/batch-audit?domains=github.com,google.com,example.com&include_tls=false"')
    md.append("```")
    md.append("")
    md.append("CI decision + summary:")
    md.append("")
    md.append("```json")
    md.append(
        _j(
            {
                "ci_should_fail": batch["ci_should_fail"],
                "ci_exit_code": batch["ci_exit_code"],
                "ci_reasons": batch["ci_reasons"],
                "ci_gate": batch["ci_gate"],
                "summary": batch["summary"],
                "invalid_domains": batch["invalid_domains"],
            }
        )
    )
    md.append("```")
    md.append("")
    md.append("Risk-ranked items (table):")
    md.append("")
    md.extend(
        _table(
            batch["items"],
            ["domain", "score", "band", "email_grade", "spf", "dmarc", "dnssec", "caa", "days_to_expiry", "tls"],
            [
                "domain",
                "trust_risk_score",
                "risk_band",
                "email_auth_grade",
                "spf_policy",
                "dmarc_policy",
                "dnssec_status",
                "caa_found",
                "days_until_expiry",
                "tls_status",
            ],
        )
    )
    md.append("")
    md.append("Full first item:")
    md.append("")
    md.append("```json")
    md.append(_j(batch["items"][0]))
    md.append("```")
    md.append("")
    md.append("CI gate with an invalid entry (`domains=github.com,127.0.0.1`) — gate fails, valid domain still audited:")
    md.append("")
    md.append("```json")
    md.append(
        _j(
            {
                "ci_should_fail": batch_fail["ci_should_fail"],
                "ci_exit_code": batch_fail["ci_exit_code"],
                "ci_reasons": batch_fail["ci_reasons"],
                "invalid_domains": batch_fail["invalid_domains"],
                "summary": batch_fail["summary"],
            }
        )
    )
    md.append("```")
    md.append("")

    md.append("## 7. GET /v1/email-auth-check?domain=github.com — fast DNS-only path")
    md.append("")
    md.append("```bash")
    md.append('curl -s "$BASE_URL/v1/email-auth-check?domain=github.com"')
    md.append("```")
    md.append("")
    md.append("```json")
    md.append(
        _j(
            {
                "domain": email_gh["domain"],
                "email_spoofing_risk_score": email_gh["email_spoofing_risk_score"],
                "email_spoofing_risk": email_gh["email_spoofing_risk"],
                "email_auth_grade": email_gh["email_auth_grade"],
                "email_auth_status": email_gh["email_auth_status"],
                "email_auth": email_gh["email_auth"],
                "issues": email_gh["issues"],
                "remediation_steps": email_gh["remediation_steps"],
                "evidence": email_gh["evidence"],
            }
        )
    )
    md.append("```")
    md.append("")
    md.append("`GET /v1/email-auth-check?domain=example.com` — clean pass (grade A):")
    md.append("")
    md.append("```json")
    md.append(
        _j(
            {
                "domain": email_ex["domain"],
                "email_spoofing_risk_score": email_ex["email_spoofing_risk_score"],
                "email_spoofing_risk": email_ex["email_spoofing_risk"],
                "email_auth_grade": email_ex["email_auth_grade"],
                "email_auth_status": email_ex["email_auth_status"],
                "points": email_ex["email_auth"]["points"],
                "issues": email_ex["issues"],
            }
        )
    )
    md.append("```")
    md.append("")

    md.append("## 8. Error responses (HTTP 422 — SSRF guard / validation)")
    md.append("")
    for label, body in (
        ("`GET /v1/domain-audit?domain=127.0.0.1` — IP literal rejected", err_ip),
        ("`GET /v1/domain-audit?domain=localhost` — local host rejected", err_local),
        ("`GET /v1/domain-audit?domain=http://example.com` — URL rejected", err_url),
        ("`GET /v1/domain-audit?domain=metadata.google.internal` — internal host rejected", err_meta),
        ("`GET /v1/batch-audit` with 21 domains — over the max of 20", err_batch),
    ):
        md.append(f"{label} → **422**:")
        md.append("")
        md.append("```json")
        md.append(_j(body))
        md.append("```")
        md.append("")
    md.append(
        "Validation failures return HTTP **422** (`detail` string or Pydantic error list); when "
        "`RAPIDAPI_PROXY_SECRET` is configured, a missing/invalid `X-RapidAPI-Proxy-Secret` returns **401**. "
        "Upstream DNS/RDAP/crt.sh failures do **not** fail the audit — they are isolated per source and "
        "reported in `evidence.lookup_errors` (crt.sh → `tls_summary.status: unavailable`; RDAP → "
        "`registration.status: unavailable` + `dns_security.dnssec.status: unavailable`)."
    )
    md.append("")

    md.append("## 9. Reproduce")
    md.append("")
    md.append("```bash")
    md.append("cd monetization_2500/rapidapi-11-domain-trust-radar")
    md.append("python3 -m pytest -q                  # mocked + live tests")
    md.append("python3 -m pytest -q -m 'not live'    # mocked only (offline)")
    md.append("uvicorn app.main:app --reload --port 8000")
    md.append("curl -s http://127.0.0.1:8000/health")
    md.append('curl -s "http://127.0.0.1:8000/v1/domain-audit?domain=github.com"')
    md.append('curl -s "http://127.0.0.1:8000/v1/batch-audit?domains=github.com,example.com"')
    md.append('curl -s "http://127.0.0.1:8000/v1/email-auth-check?domain=github.com"')
    md.append("python3 scripts/build_docs.py        # docs/openapi.json + docs/SAMPLE_OUTPUT.md 재생성")
    md.append("```")
    md.append("")

    (DOCS / "SAMPLE_OUTPUT.md").write_text("\n".join(md), encoding="utf-8")

    print("wrote docs/openapi.json and docs/SAMPLE_OUTPUT.md")
    print("pytest:", pytest_summary)
    print("github summary:", gh["trust_risk_score"], gh["risk_band"])
    print("example summary:", ex["trust_risk_score"], ex["risk_band"], ex["tls_summary"]["status"])
    print("batch summary:", json.dumps(batch["summary"]))


if __name__ == "__main__":
    main()
