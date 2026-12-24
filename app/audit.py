"""Domain & Email Trust Posture Audit — validation, parsing and scoring engine (v1.0).

Deterministic, auditable scoring (higher = more risk):

    trust_risk_score = min(100, email_auth + dns_security + registration + tls)

    email_auth (0–45)
      SPF (0–20):  missing 20 · multiple/perm-error 18 · +all (permissive) 20 ·
                   ?all (neutral) 12 · no `all` mechanism 8 · ~all (softfail) 5 ·
                   -all (strict) 0 · >10 DNS-lookup mechanisms +4 (cap 20)
      DMARC (0–20): missing 20 · invalid/multiple 14 · p=none 12 · p=quarantine 4 ·
                    p=reject 0 · pct<100 (any enforcement policy) +2 (cap 20)
      MX (0–5):     no MX record 5 · null MX or MX present 0
      BIMI:         informational only — 0 points (not a spoofing control)

    dns_security (0–20)
      CAA (0–8):      no CAA 8 · CAA without `issue` tag 4 · `issue` present 0
      DNSSEC (0–12):  delegationSigned=false 12 · true 0 · RDAP unavailable → 0 (isolated)

    registration (0–20)
      expiry (0–14):  expired 14 · ≤30 d 13 · ≤60 d 11 · ≤90 d 8 · ≤180 d 4 · ≤365 d 1 · >365 d 0
      lock (0–6):     no client/server transfer lock 6 · transfer prohibited 0
      not registered (RDAP 404): 20 · pendingDelete/redemption period: 20 (cap)

    tls (0–15) — crt.sh Certificate Transparency summary (best-effort, isolated on failure)
      latest not_after: expired 15 · ≤7 d 12 · ≤14 d 9 · ≤30 d 5 · >30 d 0
      no certificates in CT log 8 · crt.sh unavailable/skipped 0

    risk band: critical 80–100 · high 60–79 · medium 40–59 · low 20–39 · minimal 0–19

All inputs to the score are deterministic functions of the upstream records and the reference
date ``as_of`` (default: today UTC). Upstream failures are isolated per source: an RDAP outage
still returns the DNS/email verdict, a crt.sh timeout returns ``tls_status: unavailable``.
"""

from __future__ import annotations

import ipaddress
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timezone
from typing import Any

from .sources import SourceClient, SourceError, crt_sh_url, rdap_url

SCORING_VERSION = "1.0"

MAX_POINTS: dict[str, int] = {
    "email_auth": 45,
    "dns_security": 20,
    "registration": 20,
    "tls": 15,
}

MAX_BATCH_DOMAINS = 20

BAND_CRITICAL = "critical"
BAND_HIGH = "high"
BAND_MEDIUM = "medium"
BAND_LOW = "low"
BAND_MINIMAL = "minimal"
RISK_BANDS: tuple[str, ...] = (BAND_CRITICAL, BAND_HIGH, BAND_MEDIUM, BAND_LOW, BAND_MINIMAL)

SEVERITY_ORDER: dict[str, int] = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

# Reserved / non-public suffixes rejected by input validation (SSRF guard).
BLOCKED_SUFFIXES: tuple[str, ...] = (
    "localhost",
    "local",
    "localdomain",
    "internal",
    "intranet",
    "home.arpa",
    "lan",
    "corp",
    "private",
    "test",
    "invalid",
    "onion",
    "arpa",
)

# DNS record type numbers returned by dns.google in Answer[].type
TYPE_A = 1
TYPE_NS = 2
TYPE_MX = 15
TYPE_TXT = 16
TYPE_AAAA = 28
TYPE_CAA = 257

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_TLD_RE = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$")
_SPF_PREFIX_RE = re.compile(r"^v=spf1(?:\s|$)", re.IGNORECASE)

# Mechanisms that cost a DNS lookup under RFC 7208 §4.6.4 (limit 10).
_SPF_LOOKUP_MECHANISMS = ("include", "a", "mx", "ptr", "exists")

PENDING_DELETE_STATUSES = ("pending delete", "redemption period", "pending delete restore")

EMAIL_GRADES: tuple[tuple[int, str], ...] = (
    (4, "A"),
    (12, "B"),
    (24, "C"),
    (36, "D"),
)

SCORING_MODEL: dict[str, Any] = {
    "version": SCORING_VERSION,
    "formula": "trust_risk_score = min(100, email_auth + dns_security + registration + tls)",
    "max_points": dict(MAX_POINTS),
    "bands": [
        {"band": "critical", "min": 80, "max": 100},
        {"band": "high", "min": 60, "max": 79},
        {"band": "medium", "min": 40, "max": 59},
        {"band": "low", "min": 20, "max": 39},
        {"band": "minimal", "min": 0, "max": 19},
    ],
    "components": {
        "email_auth": {
            "max": 45,
            "spf": {
                "missing": 20,
                "multiple_records": 18,
                "permissive_all": 20,
                "neutral_all": 12,
                "no_all_mechanism": 8,
                "softfail_all": 5,
                "strict_all": 0,
                "lookup_limit_exceeded_bonus": 4,
            },
            "dmarc": {
                "missing": 20,
                "invalid_or_multiple": 14,
                "policy_none": 12,
                "policy_quarantine": 4,
                "policy_reject": 0,
                "pct_below_100_bonus": 2,
            },
            "mx": {"missing": 5, "present_or_null_mx": 0},
            "bimi": {"informational_only": 0},
        },
        "dns_security": {
            "max": 20,
            "caa": {"missing": 8, "no_issue_tag": 4, "issue_present": 0},
            "dnssec": {"unsigned": 12, "signed": 0, "unavailable": 0},
        },
        "registration": {
            "max": 20,
            "expiry": {
                "expired": 14,
                "le_30_days": 13,
                "le_60_days": 11,
                "le_90_days": 8,
                "le_180_days": 4,
                "le_365_days": 1,
                "gt_365_days": 0,
            },
            "transfer_lock_missing": 6,
            "not_registered": 20,
        },
        "tls": {
            "max": 15,
            "expired": 15,
            "le_7_days": 12,
            "le_14_days": 9,
            "le_30_days": 5,
            "gt_30_days": 0,
            "no_certificates": 8,
            "unavailable_or_skipped": 0,
        },
    },
    "reference_date_timezone": "UTC (override with `as_of`)",
    "scoring_notes": [
        "Higher scores mean higher domain/email trust risk (0 = minimal risk, 100 = critical).",
        "Upstream failures are isolated: an unavailable source contributes 0 points and is listed in evidence.lookup_errors.",
        "SPF ~all (softfail) is scored 5 and ?all (neutral) 12 — only -all is a strict SPF policy.",
        "DMARC p=none is monitoring only (12) and is not an enforcement policy.",
        "BIMI is informational and contributes 0 points.",
        "When include_tls=false, tls contributes 0 and score_breakdown.max_applicable is 85.",
        "DMARC inheritance: a subdomain without its own _dmarc record uses its organizational domain's sp policy (or p when sp is absent); the dmarc block is flagged inherited=true with inherited_from and policy_source.",
        "SPF mechanisms may carry a qualifier prefix (+ - ~ ?); +include: is parsed like include: for includes list and the 10-lookup estimate.",
        "TLS expiry is judged from the live TLS certificate or the newest unexpired CT entry; when CT data is partial/stale and no live handshake succeeds, tls_summary.status is unavailable with 0 points (never a false TLS_EXPIRED).",
        "RDAP is queried for the registrable domain; a DNS-registered domain whose TLD has no RDAP service returns registration.status unavailable with 0 points (not DOMAIN_NOT_FOUND).",
    ],
}

DISCLAIMER = (
    "Informational only — not a security guarantee, audit opinion, or certification. "
    "DNS, RDAP and Certificate Transparency data reflect third-party public sources at lookup time "
    "and public DNS is cached (TTL). Verify material findings independently before relying on them. "
    "Independent tool, not affiliated with Google, ICANN/rdap.org, crt.sh or any registry."
)

SOURCE_NAMES: tuple[str, ...] = (
    "dns.google (DNS-over-HTTPS)",
    "rdap.org (RDAP)",
    "crt.sh (Certificate Transparency)",
)


class InputError(Exception):
    """Caller supplied an invalid or disallowed domain/parameter (HTTP 422)."""


# --------------------------------------------------------------------------- #
# Input validation — SSRF guard + public domain format only
# --------------------------------------------------------------------------- #
def normalize_domain(raw: str) -> str:
    """Validate and normalize a public domain name; raise InputError otherwise.

    Rejects IP literals (IPv4/IPv6), single-label names, localhost, internal/reserved
    suffixes, URLs, ports, paths, userinfo, wildcards and malformed labels.
    Unicode labels are converted to IDNA (punycode) before validation.
    """
    if not isinstance(raw, str):
        raise InputError("domain must be a string.")
    value = raw.strip().lower()
    if not value:
        raise InputError("domain must not be empty.")
    if len(value) > 320:
        raise InputError("domain is too long (maximum 253 characters after IDNA).")

    # Anything that looks like a URL, port, path, query, userinfo or IPv6 literal.
    for bad in ("://", "/", "\\", "?", "#", "@", " ", "\t", "\n", "\r", ":", "[", "]", "*", "_"):
        if bad in value:
            raise InputError(
                "domain must be a bare public domain name without scheme, port, path, userinfo or wildcard."
            )

    if value.endswith("."):
        value = value[:-1]
    if value.endswith(".") or ".." in value:
        raise InputError("domain has an empty label.")

    # IDN → punycode per label.
    if not value.isascii():
        try:
            labels = []
            for label in value.split("."):
                if not label:
                    raise InputError("domain has an empty label.")
                labels.append(label.encode("idna").decode("ascii"))
            value = ".".join(labels)
        except InputError:
            raise
        except Exception as exc:  # UnicodeError / UnicodeEncodeError
            raise InputError(f"domain is not a valid internationalized domain name: {exc}") from exc
        value = value.lower()

    # IP literals (IPv4, IPv6) are never allowed.
    try:
        ipaddress.ip_address(value)
    except ValueError:
        pass
    else:
        raise InputError("IP addresses are not allowed — provide a public domain name (e.g. example.com).")

    if "." not in value:
        raise InputError(
            "domain must be a fully qualified public domain with a dot (e.g. example.com); single-label names are not allowed."
        )
    if len(value) > 253:
        raise InputError("domain is too long (maximum 253 characters).")

    labels = value.split(".")
    for label in labels:
        if len(label) > 63:
            raise InputError("each domain label must be at most 63 characters.")
        if not _LABEL_RE.match(label):
            raise InputError(
                "domain contains an invalid label — labels may use a-z, 0-9 and '-' and may not start or end with '-'."
            )
    if not _TLD_RE.match(labels[-1]):
        raise InputError("domain has an invalid public suffix (top-level label).")

    if value == "localhost" or any(v == value or value.endswith("." + v) for v in BLOCKED_SUFFIXES):
        raise InputError("domain resolves to a reserved/local/internal namespace; internal hosts and localhost are not allowed.")
    if labels[-1] in BLOCKED_SUFFIXES:
        raise InputError("domain uses a reserved/non-public top-level domain; internal hosts and localhost are not allowed.")
    if any(label in ("localhost", "local", "internal", "localdomain") for label in labels):
        raise InputError("local/internal hostnames are not allowed — provide a public internet domain.")

    return value


# --------------------------------------------------------------------------- #
# small helpers
# --------------------------------------------------------------------------- #
# Common two-label public suffixes (compact Public Suffix List subset for registrable-domain math).
_MULTI_LABEL_SUFFIXES: frozenset[str] = frozenset(
    {
        "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk",
        "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
        "com.au", "net.au", "org.au", "edu.au", "gov.au",
        "co.nz", "net.nz", "org.nz", "co.kr", "or.kr", "go.kr",
        "com.br", "net.br", "org.br", "gov.br", "com.cn", "net.cn", "org.cn", "gov.cn",
        "com.tw", "org.tw", "com.hk", "com.sg", "co.in", "net.in", "org.in", "gov.in",
        "com.mx", "com.tr", "co.za", "com.ar", "com.co", "com.pe", "com.my", "com.ph",
        "com.vn", "co.id", "co.th", "com.ua", "com.pl", "co.il", "com.ru", "org.ru",
        "com.es", "com.pt", "com.gr", "com.ng", "com.eg", "com.sa", "com.pk", "com.bd",
        "co.ae", "com.ro",
    }
)


def registrable_domain(domain: str) -> str:
    """Return the organizational (registrable) domain: eTLD+1, e.g. docs.github.com -> github.com."""
    labels = [lbl for lbl in domain.lower().strip(".").split(".") if lbl]
    if len(labels) <= 2:
        return ".".join(labels)
    if ".".join(labels[-2:]) in _MULTI_LABEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _inherited_dmarc_block(parent_block: dict[str, Any], parent_record: str, org_domain: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Build the DMARC block a subdomain inherits from its organizational domain.

    DMARC RFC 7489: a subdomain without its own record falls back to the org domain's ``sp=``
    policy (or ``p=`` when ``sp`` is absent).
    """
    parent_policy = parent_block.get("policy")
    sp = parent_block.get("subdomain_policy")
    effective = sp or parent_policy
    source = "sp" if sp else "p"
    pct = parent_block.get("pct")
    if effective not in ("none", "quarantine", "reject"):
        effective = parent_policy if parent_policy in ("none", "quarantine", "reject") else "none"
        source = "p"
    synth = f"v=DMARC1; p={effective}" + (f"; pct={pct}" if pct is not None else "")
    eff_block, eff_issues = evaluate_dmarc([synth])
    eff_block.update(
        {
            "record": parent_record,
            "inherited": True,
            "inherited_from": org_domain,
            "policy_source": source,
            "parent_policy": parent_policy,
            "parent_subdomain_policy": sp,
            "pct": pct,
            "rua": parent_block.get("rua", []),
            "ruf": parent_block.get("ruf", []),
            "enforced": effective in ("quarantine", "reject") and pct == 100,
            "message": (
                f"DMARC inherited from {org_domain} ({source}={effective}) — no DMARC record on the subdomain."
                + (f" pct={pct}." if pct is not None and pct < 100 else "")
            ),
        }
    )
    # keep policy = effective policy so top-level risk/grade reflects what receivers apply
    eff_block["policy"] = effective
    return eff_block, eff_issues


def band_for(score: int) -> str:
    if score >= 80:
        return BAND_CRITICAL
    if score >= 60:
        return BAND_HIGH
    if score >= 40:
        return BAND_MEDIUM
    if score >= 20:
        return BAND_LOW
    return BAND_MINIMAL


def _issue(
    code: str,
    severity: str,
    category: str,
    title: str,
    detail: str,
    remediation: str,
    points: int = 0,
) -> dict[str, Any]:
    return {
        "code": code,
        "severity": severity,
        "category": category,
        "title": title,
        "detail": detail,
        "remediation": remediation,
        "points": points,
    }


def _sort_issues(issues: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(
        issues,
        key=lambda i: (-SEVERITY_ORDER.get(i["severity"], 0), -i.get("points", 0), i["code"]),
    )


def _clean_txt(value: str) -> str:
    text = value.strip()
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        text = text[1:-1]
    return text.replace('\\"', '"').replace("\\\\", "\\").strip()


def _answers(doh: dict[str, Any] | None, rtype: int) -> list[str]:
    """Return the `data` strings of Answer entries matching a DNS record type."""
    if not doh:
        return []
    out: list[str] = []
    for ans in doh.get("Answer") or []:
        if not isinstance(ans, dict):
            continue
        if ans.get("type") != rtype:
            continue
        data = ans.get("data")
        if isinstance(data, str):
            out.append(data.strip())
    return out


def _txt_values(doh: dict[str, Any] | None) -> list[str]:
    return [_clean_txt(v) for v in _answers(doh, TYPE_TXT)]


def _parse_iso(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _date_only(value: Any) -> date | None:
    dt = _parse_iso(value)
    if dt is not None:
        return dt.date()
    if isinstance(value, str) and len(value) >= 10:
        try:
            return date.fromisoformat(value[:10])
        except ValueError:
            return None
    return None


# --------------------------------------------------------------------------- #
# email_auth: SPF / DMARC / MX / BIMI
# --------------------------------------------------------------------------- #
def evaluate_spf(txt_values: list[str]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    records = [t for t in txt_values if _SPF_PREFIX_RE.match(t.strip())]
    issues: list[dict[str, Any]] = []

    if not records:
        issues.append(
            _issue(
                "SPF_MISSING",
                "high",
                "email_auth",
                "No SPF record published",
                "No TXT record beginning with 'v=spf1' was found at the domain apex. Anyone can forge envelope senders in this domain.",
                "Publish one SPF TXT record at the domain apex, e.g. `v=spf1 include:<your-mail-provider> -all`.",
                20,
            )
        )
        return (
            {
                "found": False,
                "record": None,
                "record_count": 0,
                "valid": False,
                "qualifier": None,
                "all_mechanism": None,
                "policy_strength": "missing",
                "includes": [],
                "lookup_count_estimate": 0,
                "verdict": "fail",
                "points": 20,
                "message": "No SPF record found — sender envelope is unauthenticated.",
            },
            issues,
        )

    record = records[0].strip()
    if len(records) > 1:
        issues.append(
            _issue(
                "SPF_MULTIPLE_RECORDS",
                "high",
                "email_auth",
                "Multiple SPF records (permerror)",
                f"{len(records)} SPF records were found at the domain apex. RFC 7208 requires exactly one — receivers treat the result as permerror.",
                "Merge all mechanisms into a single `v=spf1 ...` TXT record and remove the duplicates.",
                18,
            )
        )
        return (
            {
                "found": True,
                "record": record,
                "record_count": len(records),
                "valid": False,
                "qualifier": None,
                "all_mechanism": None,
                "policy_strength": "multiple_records",
                "includes": [],
                "lookup_count_estimate": 0,
                "verdict": "fail",
                "points": 18,
                "message": f"{len(records)} SPF records found — receivers treat this as permerror.",
            },
            issues,
        )

    tokens = record.split()[1:]  # drop v=spf1
    includes: list[str] = []
    lookup_count = 0
    all_mechanism: str | None = None
    qualifier: str | None = None
    for tok in tokens:
        low = tok.lower()
        # RFC 7208: every mechanism may carry a qualifier prefix (+ - ~ ?). Strip it first so
        # "+include:spf.example.com" (bbc.co.uk style) is parsed like "include:...".
        q = ""
        mech = low
        if mech and mech[0] in "+-~?":
            q = mech[0]
            mech = mech[1:]
        if mech.startswith(("include:", "a:", "mx:", "ptr:", "exists:")):
            mechanism, _, arg = mech.partition(":")
            if mechanism == "include":
                includes.append(arg)
            lookup_count += 1
        elif mech.startswith("redirect="):
            lookup_count += 1
        elif mech in ("a", "mx", "ptr") or mech.startswith(("a/", "mx/", "ptr/")):
            lookup_count += 1

        if mech == "all" and all_mechanism is None:
            qualifier = q or "+"
            all_mechanism = qualifier + "all"

    valid = bool(tokens) or record.strip().lower() == "v=spf1"

    points = 0
    verdict = "pass"
    strength = "strict"
    message = "SPF published with -all (strict)."

    if all_mechanism is None:
        points = 8
        verdict = "warn"
        strength = "incomplete"
        message = "SPF record has no `all` mechanism — unmatched senders get a neutral result."
        issues.append(
            _issue(
                "SPF_NO_ALL_MECHANISM",
                "medium",
                "email_auth",
                "SPF record has no `all` mechanism",
                "The SPF record does not end with an explicit all/qualifier, so receivers fall back to a neutral result for unmatched senders.",
                "End the SPF record with `-all` (or `~all` during rollout) to define a default policy.",
                8,
            )
        )
    elif qualifier == "+":
        points = 20
        verdict = "fail"
        strength = "permissive"
        message = "SPF ends in +all — every host is authorised to send mail."
        issues.append(
            _issue(
                "SPF_PERMISSIVE_ALL",
                "high",
                "email_auth",
                "SPF ends in +all (every sender authorised)",
                "`+all` (or a bare `all`) authorises every IP address to send mail for this domain, making SPF useless against spoofing.",
                "Replace `+all` with `-all` and list only your legitimate sending mechanisms (include:, ip4:, ip6:).",
                20,
            )
        )
    elif qualifier == "?":
        points = 12
        verdict = "warn"
        strength = "neutral"
        message = "SPF ends in ?all (neutral) — unauthorised senders are not rejected."
        issues.append(
            _issue(
                "SPF_NEUTRAL_ALL",
                "medium",
                "email_auth",
                "SPF ends in ?all (neutral)",
                "`?all` gives a neutral result for unmatched senders, so SPF does not tell receivers to reject spoofed mail.",
                "Change `?all` to `~all` during rollout and then `-all` once all legitimate senders are listed.",
                12,
            )
        )
    elif qualifier == "~":
        points = 5
        verdict = "warn"
        strength = "soft"
        message = "SPF ends in ~all (softfail) — unmatched mail is marked, not rejected."
        issues.append(
            _issue(
                "SPF_SOFTFAIL_ALL",
                "low",
                "email_auth",
                "SPF ends in ~all (softfail)",
                "`~all` marks unmatched senders as softfail. It is acceptable for rollout but weaker than `-all` for enforcement.",
                "Once every legitimate sender is listed, tighten `~all` to `-all`.",
                5,
            )
        )
    elif qualifier == "-":
        points = 0
        verdict = "pass"
        strength = "strict"
        message = "SPF published with -all (strict)."

    if lookup_count > 10:
        points = min(20, points + 4)
        verdict = "warn" if verdict == "pass" else verdict
        issues.append(
            _issue(
                "SPF_LOOKUP_LIMIT_EXCEEDED",
                "medium",
                "email_auth",
                "SPF exceeds the 10-lookup limit",
                f"The SPF record looks up {lookup_count} DNS mechanisms (include, a, mx, ptr, exists, redirect). RFC 7208 allows at most 10, beyond which receivers return permerror.",
                "Flatten or remove nested include: chains so the record stays within 10 DNS lookups.",
                4,
            )
        )

    return (
        {
            "found": True,
            "record": record,
            "record_count": 1,
            "valid": valid,
            "qualifier": qualifier,
            "all_mechanism": all_mechanism,
            "policy_strength": strength,
            "includes": includes,
            "lookup_count_estimate": lookup_count,
            "verdict": verdict,
            "points": points,
            "message": message,
        },
        issues,
    )


def evaluate_dmarc(txt_values: list[str]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    records = [t for t in txt_values if t.strip().lower().startswith("v=dmarc1")]
    issues: list[dict[str, Any]] = []

    if not records:
        issues.append(
            _issue(
                "DMARC_MISSING",
                "high",
                "email_auth",
                "No DMARC record published",
                "No `_dmarc.<domain>` TXT record starting with 'v=DMARC1' was found. Receivers have no policy for how to handle mail that fails SPF/DKIM.",
                "Publish a `_dmarc.<domain>` TXT record, e.g. `v=DMARC1; p=quarantine; rua=mailto:dmarc@<domain>; pct=100` and move to `p=reject`.",
                20,
            )
        )
        return (
            {
                "found": False,
                "record": None,
                "record_count": 0,
                "valid": False,
                "policy": None,
                "subdomain_policy": None,
                "pct": None,
                "rua": [],
                "ruf": [],
                "enforced": False,
                "verdict": "fail",
                "points": 20,
                "message": "No DMARC record — spoofed mail is not subject to an enforcement policy.",
            },
            issues,
        )

    record = records[0].strip()
    if len(records) > 1:
        issues.append(
            _issue(
                "DMARC_MULTIPLE_RECORDS",
                "medium",
                "email_auth",
                "Multiple DMARC records",
                f"{len(records)} DMARC records were found at _dmarc.<domain>. Receivers ignore DMARC when more than one record exists.",
                "Keep a single `_dmarc.<domain>` TXT record and remove the duplicates.",
                14,
            )
        )
        return (
            {
                "found": True,
                "record": record,
                "record_count": len(records),
                "valid": False,
                "policy": None,
                "subdomain_policy": None,
                "pct": None,
                "rua": [],
                "ruf": [],
                "enforced": False,
                "verdict": "fail",
                "points": 14,
                "message": f"{len(records)} DMARC records found — receivers ignore DMARC.",
            },
            issues,
        )

    tags: dict[str, str] = {}
    for part in record.split(";"):
        part = part.strip()
        if "=" in part:
            key, _, val = part.partition("=")
            tags[key.strip().lower()] = val.strip()

    policy = tags.get("p", "").lower() or None
    sub_policy = (tags.get("sp", "").lower() or None) if "sp" in tags else None
    pct: int | None = 100
    if "pct" in tags:
        try:
            pct = max(1, min(100, int(tags["pct"].strip())))
        except ValueError:
            pct = None
    rua = [x.strip() for x in tags.get("rua", "").split(",") if x.strip()]
    ruf = [x.strip() for x in tags.get("ruf", "").split(",") if x.strip()]

    if policy not in ("none", "quarantine", "reject"):
        issues.append(
            _issue(
                "DMARC_INVALID",
                "medium",
                "email_auth",
                "DMARC record is invalid or missing a policy",
                "The DMARC record has no valid `p=` tag (none/quarantine/reject), so receivers cannot apply a policy.",
                "Fix the record to `v=DMARC1; p=quarantine; ...` and validate it offline before publishing.",
                14,
            )
        )
        return (
            {
                "found": True,
                "record": record,
                "record_count": 1,
                "valid": False,
                "policy": policy,
                "subdomain_policy": sub_policy,
                "pct": pct,
                "rua": rua,
                "ruf": ruf,
                "enforced": False,
                "verdict": "fail",
                "points": 14,
                "message": "DMARC record is invalid (no valid p= policy).",
            },
            issues,
        )

    if policy == "reject":
        points = 0
        verdict = "pass"
        message = "DMARC p=reject — failing mail is rejected."
    elif policy == "quarantine":
        points = 4
        verdict = "warn"
        message = "DMARC p=quarantine — failing mail is quarantined."
        issues.append(
            _issue(
                "DMARC_POLICY_QUARANTINE",
                "low",
                "email_auth",
                "DMARC policy is quarantine (not reject)",
                "`p=quarantine` quarantines failing mail instead of rejecting it outright.",
                "After monitoring reports are clean, raise the policy to `p=reject`.",
                4,
            )
        )
    else:  # none
        points = 12
        verdict = "warn"
        message = "DMARC p=none — monitoring only; spoofed mail is not blocked."
        issues.append(
            _issue(
                "DMARC_POLICY_NONE",
                "medium",
                "email_auth",
                "DMARC policy is p=none (monitoring only)",
                "`p=none` tells receivers to take no action on mail that fails DMARC, so spoofed messages still reach inboxes.",
                "Review DMARC aggregate reports (`rua`) and move to `p=quarantine` then `p=reject`.",
                12,
            )
        )

    if pct is not None and pct < 100 and policy != "none":
        points = min(20, points + 2)
        verdict = "warn" if verdict == "pass" else verdict
        message += f" pct={pct} applies the policy to only {pct}% of mail."
        issues.append(
            _issue(
                "DMARC_PARTIAL_PCT",
                "low",
                "email_auth",
                "DMARC pct is below 100",
                f"`pct={pct}` applies the DMARC policy to only {pct}% of failing messages.",
                "Set `pct=100` once rollout is complete.",
                2,
            )
        )

    if points == 0:
        message = "DMARC p=reject — failing mail is rejected."
        verdict = "pass"

    return (
        {
            "found": True,
            "record": record,
            "record_count": 1,
            "valid": True,
            "policy": policy,
            "subdomain_policy": sub_policy,
            "pct": pct,
            "rua": rua,
            "ruf": ruf,
            "enforced": policy in ("quarantine", "reject") and pct == 100,
            "verdict": verdict,
            "points": points,
            "message": message,
        },
        issues,
    )


def evaluate_mx(mx_doh: dict[str, Any] | None) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    hosts: list[dict[str, Any]] = []
    null_mx = False
    for raw in _answers(mx_doh, TYPE_MX):
        parts = raw.split(None, 1)
        if len(parts) != 2:
            continue
        try:
            priority = int(parts[0])
        except ValueError:
            continue
        host = parts[1].strip().rstrip(".").lower()
        if host in ("", "."):
            null_mx = True
            continue
        hosts.append({"priority": priority, "host": host})
    hosts.sort(key=lambda h: (h["priority"], h["host"]))

    issues: list[dict[str, Any]] = []
    if null_mx and not hosts:
        return (
            {
                "found": True,
                "count": 0,
                "records": [],
                "null_mx": True,
                "verdict": "pass",
                "points": 0,
                "message": "Null MX (0 .) — the domain explicitly does not accept email.",
            },
            issues,
        )
    if not hosts:
        issues.append(
            _issue(
                "MX_MISSING",
                "low",
                "email_auth",
                "No MX record",
                "No MX host was found for the domain, so it cannot receive email (and DMARC reports may bounce).",
                "Add MX records for your mail provider, or publish a Null MX `0 .` if the domain intentionally does not accept mail.",
                5,
            )
        )
        return (
            {
                "found": False,
                "count": 0,
                "records": [],
                "null_mx": False,
                "verdict": "warn",
                "points": 5,
                "message": "No MX record — the domain cannot receive mail.",
            },
            issues,
        )
    return (
        {
            "found": True,
            "count": len(hosts),
            "records": hosts[:20],
            "null_mx": False,
            "verdict": "pass",
            "points": 0,
            "message": f"{len(hosts)} MX record(s) published.",
        },
        issues,
    )


def evaluate_bimi(txt_values: list[str], selector: str | None) -> dict[str, Any]:
    records = [t for t in txt_values if t.strip().lower().startswith("v=bimi1")]
    if not records:
        return {
            "found": False,
            "record": None,
            "valid": False,
            "selector": None,
            "logo_url": None,
            "authority_url": None,
            "verdict": "absent",
            "points": 0,
            "message": "No BIMI record (optional — does not affect spoofing protection).",
        }
    record = records[0].strip()
    tags: dict[str, str] = {}
    for part in record.split(";"):
        part = part.strip()
        if "=" in part:
            k, _, v = part.partition("=")
            tags[k.strip().lower()] = v.strip()
    logo = tags.get("l") or None
    authority = tags.get("a") or None
    valid = tags.get("v", "").upper() == "BIMI1" and bool(logo or authority)
    if not valid:
        return {
            "found": True,
            "record": record,
            "valid": False,
            "selector": selector,
            "logo_url": logo,
            "authority_url": authority,
            "verdict": "invalid",
            "points": 0,
            "message": "BIMI record is present but invalid (needs v=BIMI1 and an l= or a= value).",
        }
    return {
        "found": True,
        "record": record,
        "valid": True,
        "selector": selector,
        "logo_url": logo,
        "authority_url": authority,
        "verdict": "pass",
        "points": 0,
        "message": "BIMI record published (logo/authority present). Requirement: DMARC enforcement.",
    }


def evaluate_email_auth(
    txt_values: list[str],
    dmarc_values: list[str],
    bimi_values: list[str],
    bimi_selector: str | None,
    mx_doh: dict[str, Any] | None,
    inherited_dmarc: tuple[dict[str, Any], list[dict[str, Any]]] | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]], int]:
    spf, spf_issues = evaluate_spf(txt_values)
    if inherited_dmarc is not None:
        dmarc, dmarc_issues = inherited_dmarc
    else:
        dmarc, dmarc_issues = evaluate_dmarc(dmarc_values)
        dmarc.setdefault("inherited", False)
        dmarc.setdefault("inherited_from", None)
    mx, mx_issues = evaluate_mx(mx_doh)
    bimi = evaluate_bimi(bimi_values, bimi_selector)

    issues = spf_issues + dmarc_issues + mx_issues
    points = min(MAX_POINTS["email_auth"], spf["points"] + dmarc["points"] + mx["points"])

    if points == 0:
        status = "protected"
    elif points <= 8:
        status = "strong"
    elif points <= 20:
        status = "partial"
    elif points <= 35:
        status = "weak"
    else:
        status = "critical"

    grade = "F"
    for limit, letter in EMAIL_GRADES:
        if points <= limit:
            grade = letter
            break

    ratio = points / MAX_POINTS["email_auth"]
    if ratio <= 4 / 45:
        spoofing_risk = "low"
    elif ratio <= 12 / 45:
        spoofing_risk = "moderate"
    elif ratio <= 24 / 45:
        spoofing_risk = "elevated"
    else:
        spoofing_risk = "high"

    recommendations: list[str] = []
    if not spf["found"]:
        recommendations.append("Publish one SPF record at the apex with `-all`.")
    elif spf["policy_strength"] in ("permissive", "neutral", "incomplete"):
        recommendations.append("Tighten SPF toward `~all` then `-all`.")
    elif spf["policy_strength"] == "soft":
        recommendations.append("Tighten SPF from `~all` to `-all` once senders are verified.")
    if not dmarc["found"]:
        recommendations.append("Publish a DMARC record (`_dmarc.<domain>`) with `p=quarantine` and a reporting address.")
    elif dmarc.get("policy") in ("none", None):
        recommendations.append("Move DMARC from monitoring to enforcement (`p=quarantine` → `p=reject`).")
    elif dmarc.get("policy") == "quarantine":
        recommendations.append("Raise DMARC from `p=quarantine` to `p=reject`.")
    if not mx["found"]:
        recommendations.append("Add MX records, or a Null MX (`0 .`) if the domain does not receive mail.")
    if not bimi["found"] and dmarc.get("policy") in ("quarantine", "reject"):
        recommendations.append("Optional: publish a BIMI record (`default._bimi.<domain>`) once DMARC is enforced.")

    block = {
        "status": status,
        "grade": grade,
        "spoofing_risk": spoofing_risk,
        "points": points,
        "max_points": MAX_POINTS["email_auth"],
        "spf": spf,
        "dmarc": dmarc,
        "mx": mx,
        "bimi": bimi,
        "recommendations": recommendations,
    }
    return block, issues, points


# --------------------------------------------------------------------------- #
# dns_security: CAA / DNSSEC
# --------------------------------------------------------------------------- #
def evaluate_caa(caa_doh: dict[str, Any] | None) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    records = _answers(caa_doh, TYPE_CAA)
    issue_tags: list[str] = []
    issuewild: list[str] = []
    iodef: list[str] = []

    for raw in records:
        parts = raw.split(None, 2)
        if len(parts) < 3:
            continue
        tag = parts[1].strip().lower()
        value = parts[2].strip().strip('"')
        if tag == "issue":
            issue_tags.append(value)
        elif tag == "issuewild":
            issuewild.append(value)
        elif tag == "iodef":
            iodef.append(value)

    issues: list[dict[str, Any]] = []
    if not records:
        issues.append(
            _issue(
                "CAA_MISSING",
                "medium",
                "dns_security",
                "No CAA record",
                "The domain has no Certification Authority Authorization record, so any public CA may issue certificates for it.",
                "Publish a CAA record, e.g. `0 issue \"letsencrypt.org\"` (plus your CA) and optionally `0 iodef \"mailto:security@<domain>\"`.",
                8,
            )
        )
        return (
            {
                "found": False,
                "records": [],
                "issue": [],
                "issuewild": [],
                "iodef": [],
                "verdict": "fail",
                "points": 8,
                "message": "No CAA record — any CA may issue certificates for this domain.",
            },
            issues,
        )

    if not issue_tags:
        issues.append(
            _issue(
                "CAA_NO_ISSUE_TAG",
                "low",
                "dns_security",
                "CAA record has no `issue` tag",
                "A CAA record exists but has no `issue` property, so it does not restrict which CA can issue certificates for the apex/hostname.",
                "Add an `issue` tag for each authorised CA, e.g. `0 issue \"letsencrypt.org\"`.",
                4,
            )
        )
        return (
            {
                "found": True,
                "records": records[:20],
                "issue": issue_tags,
                "issuewild": issuewild,
                "iodef": iodef,
                "verdict": "warn",
                "points": 4,
                "message": "CAA record exists but has no `issue` tag.",
            },
            issues,
        )

    return (
        {
            "found": True,
            "records": records[:20],
            "issue": issue_tags,
            "issuewild": issuewild,
            "iodef": iodef,
            "verdict": "pass",
            "points": 0,
            "message": f"CAA restricts issuance to: {', '.join(issue_tags)}.",
        },
        issues,
    )


def evaluate_dnssec(rdap: dict[str, Any] | None, rdap_status: str) -> tuple[dict[str, Any], list[dict[str, Any]], int]:
    issues: list[dict[str, Any]] = []
    secure = rdap.get("secureDNS") if isinstance(rdap, dict) else None
    signed: bool | None = None
    ds_count = 0
    if isinstance(secure, dict) and "delegationSigned" in secure:
        signed = bool(secure.get("delegationSigned"))
        ds = secure.get("dsData")
        if isinstance(ds, list):
            ds_count = len(ds)

    if rdap_status != "registered" or signed is None:
        return (
            {
                "status": "unavailable",
                "signed": None,
                "ds_record_count": ds_count,
                "verdict": "unknown",
                "points": 0,
                "message": "DNSSEC status could not be read from RDAP — not scored (isolated).",
            },
            issues,
            0,
        )

    if signed:
        return (
            {
                "status": "signed",
                "signed": True,
                "ds_record_count": ds_count,
                "verdict": "pass",
                "points": 0,
                "message": "DNSSEC delegation is signed (secureDNS.delegationSigned=true).",
            },
            issues,
            0,
        )

    issues.append(
        _issue(
            "DNSSEC_UNSIGNED",
            "medium",
            "dns_security",
            "DNSSEC not enabled",
            "RDAP reports secureDNS.delegationSigned=false — DNS answers for this domain are not cryptographically protected against cache poisoning.",
            "Enable DNSSEC at your DNS hosting provider and publish the DS record with your registrar.",
            12,
        )
    )
    return (
        {
            "status": "unsigned",
            "signed": False,
            "ds_record_count": ds_count,
            "verdict": "fail",
            "points": 12,
            "message": "DNSSEC delegation is not signed.",
        },
        issues,
        12,
    )


# --------------------------------------------------------------------------- #
# registration: RDAP
# --------------------------------------------------------------------------- #
def _extract_registrar(rdap: dict[str, Any]) -> str | None:
    for ent in rdap.get("entities") or []:
        if not isinstance(ent, dict):
            continue
        roles = [str(r).lower() for r in (ent.get("roles") or [])]
        if "registrar" not in roles:
            continue
        vcard = ent.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
            for item in vcard[1]:
                if isinstance(item, list) and len(item) >= 4 and str(item[0]).lower() == "fn":
                    return str(item[3])
        handle = ent.get("handle")
        if isinstance(handle, str) and handle:
            return handle
    return None


def evaluate_registration(
    rdap: dict[str, Any] | None,
    rdap_status: str,
    as_of: date,
    domain_exists: bool | None,
) -> tuple[dict[str, Any], list[dict[str, Any]], int]:
    issues: list[dict[str, Any]] = []
    base: dict[str, Any] = {
        "status": rdap_status,
        "domain": None,
        "registrar": None,
        "created_at": None,
        "updated_at": None,
        "expires_at": None,
        "days_until_expiry": None,
        "expiry_urgency": "unknown",
        "status_codes": [],
        "transfer_lock": None,
        "delete_lock": None,
        "dnssec_delegation_signed": None,
        "verdict": "unknown",
        "points": 0,
        "message": "Registration data is unavailable from RDAP — not scored (isolated).",
    }

    if rdap_status == "unavailable":
        issues.append(
            _issue(
                "RDAP_UNAVAILABLE",
                "info",
                "registration",
                "RDAP lookup unavailable",
                "The RDAP registry lookup failed or timed out, so registration expiry and DNSSEC delegation status could not be scored.",
                "Re-run the audit later; RDAP failures are usually transient.",
                0,
            )
        )
        return base, issues, 0

    if rdap_status == "not_found" or rdap is None:
        detail = (
            "RDAP returned 404 — the domain was not found in the registry RDAP data."
            if rdap_status == "not_found"
            else "No RDAP record was returned."
        )
        if domain_exists is False:
            detail += " Public DNS also returned NXDOMAIN for the domain."
        issues.append(
            _issue(
                "DOMAIN_NOT_FOUND",
                "high",
                "registration",
                "Domain not found in RDAP (not registered or unsupported TLD)",
                detail,
                "Verify the domain spelling; if it should exist, check the registrar and TLD RDAP support.",
                20,
            )
        )
        base.update(
            {
                "status": "not_found",
                "verdict": "fail",
                "points": 20,
                "message": "Domain not found in RDAP — it may be unregistered, expired, or in a TLD without RDAP data.",
            }
        )
        return base, issues, 20

    events: dict[str, str] = {}
    for ev in rdap.get("events") or []:
        if isinstance(ev, dict) and isinstance(ev.get("eventAction"), str):
            events[ev["eventAction"].strip().lower()] = str(ev.get("eventDate") or "")
    created_raw = events.get("registration")
    expires_raw = events.get("expiration")
    updated_raw = events.get("last changed") or events.get("last update of rdap database") or events.get("last update")

    expires_dt = _parse_iso(expires_raw)
    expires_date = _date_only(expires_raw)
    days_until: int | None = (expires_date - as_of).days if expires_date else None

    if days_until is None:
        urgency = "unknown"
    elif days_until <= 0:
        urgency = "expired"
    elif days_until <= 30:
        urgency = "critical"
    elif days_until <= 60:
        urgency = "soon"
    elif days_until <= 90:
        urgency = "watch"
    elif days_until <= 180:
        urgency = "approaching"
    else:
        urgency = "ok"

    if days_until is None:
        expiry_pts = 0
    elif days_until <= 0:
        expiry_pts = 14
    elif days_until <= 30:
        expiry_pts = 13
    elif days_until <= 60:
        expiry_pts = 11
    elif days_until <= 90:
        expiry_pts = 8
    elif days_until <= 180:
        expiry_pts = 4
    elif days_until <= 365:
        expiry_pts = 1
    else:
        expiry_pts = 0

    status_codes = [str(s).strip().lower() for s in (rdap.get("status") or []) if isinstance(s, str)]
    transfer_lock = any("transfer prohibited" in s for s in status_codes)
    delete_lock = any("delete prohibited" in s for s in status_codes)
    pending_delete = any(any(p in s for p in PENDING_DELETE_STATUSES) for s in status_codes)
    lock_pts = 0 if transfer_lock else 6

    points = min(MAX_POINTS["registration"], expiry_pts + lock_pts)
    if pending_delete:
        points = MAX_POINTS["registration"]

    secure = rdap.get("secureDNS") if isinstance(rdap.get("secureDNS"), dict) else {}
    delegation_signed = secure.get("delegationSigned") if "delegationSigned" in secure else None

    if pending_delete:
        issues.append(
            _issue(
                "REGISTRATION_PENDING_DELETE",
                "critical",
                "registration",
                "Domain is pending delete / redemption",
                f"RDAP status includes a deletion state: {', '.join(s for s in status_codes if any(p in s for p in PENDING_DELETE_STATUSES))}.",
                "Restore the domain with the registrar immediately if it should remain active.",
                20,
            )
        )
    elif days_until is not None and days_until <= 0:
        issues.append(
            _issue(
                "REGISTRATION_EXPIRED",
                "critical",
                "registration",
                "Domain registration has expired",
                f"RDAP expiration date {expires_date.isoformat() if expires_date else expires_raw} is on or before the reference date {as_of.isoformat()}.",
                "Renew the domain immediately at the registrar to avoid loss or hijack.",
                14,
            )
        )
    elif urgency == "critical":
        issues.append(
            _issue(
                "REGISTRATION_EXPIRING_CRITICAL",
                "critical",
                "registration",
                "Domain expires within 30 days",
                f"RDAP expiration date {expires_date.isoformat()} is {days_until} days after the reference date.",
                "Renew the domain now and enable auto-renew at the registrar.",
                13,
            )
        )
    elif urgency == "soon":
        issues.append(
            _issue(
                "REGISTRATION_EXPIRING_SOON",
                "high",
                "registration",
                "Domain expires within 60 days",
                f"RDAP expiration date {expires_date.isoformat()} is {days_until} days after the reference date.",
                "Renew the domain and confirm auto-renew/billing contact details.",
                11,
            )
        )
    elif urgency == "watch":
        issues.append(
            _issue(
                "REGISTRATION_EXPIRING_WATCH",
                "medium",
                "registration",
                "Domain expires within 90 days",
                f"RDAP expiration date {expires_date.isoformat()} is {days_until} days after the reference date.",
                "Plan renewal and verify the registrar contact email is monitored.",
                8,
            )
        )
    elif urgency == "approaching":
        issues.append(
            _issue(
                "REGISTRATION_EXPIRING_APPROACHING",
                "low",
                "registration",
                "Domain expires within 180 days",
                f"RDAP expiration date {expires_date.isoformat()} is {days_until} days after the reference date.",
                "Confirm auto-renew so the domain does not lapse.",
                4,
            )
        )

    if not transfer_lock:
        issues.append(
            _issue(
                "TRANSFER_LOCK_MISSING",
                "medium",
                "registration",
                "No transfer lock on the domain",
                "RDAP status codes do not include `client transfer prohibited` (or `server transfer prohibited`), so the domain could be transferred without the registrar lock.",
                "Enable registrar lock (clientTransferProhibited) at the registrar.",
                6,
            )
        )

    if points == 0:
        verdict = "pass"
    elif points <= 6:
        verdict = "warn"
    else:
        verdict = "fail"

    if points == 0:
        message = f"Registered via {base['registrar'] or 'registrar'}; expiry {days_until} days away; transfer lock present."
    elif pending_delete:
        message = "Domain is in a deletion/redemption state."
    elif lock_pts and expiry_pts == 0:
        message = "Registration expiry is comfortable, but no transfer lock is set."
    else:
        message = f"Registration risk: expiry in {days_until} days ({urgency})" + (
            "; transfer lock present." if transfer_lock else "; no transfer lock."
        )

    base.update(
        {
            "status": "registered",
            "domain": rdap.get("ldhName") or None,
            "registrar": _extract_registrar(rdap),
            "created_at": created_raw,
            "updated_at": updated_raw,
            "expires_at": expires_raw,
            "days_until_expiry": days_until,
            "expiry_urgency": urgency,
            "status_codes": status_codes,
            "transfer_lock": transfer_lock,
            "delete_lock": delete_lock,
            "dnssec_delegation_signed": delegation_signed,
            "verdict": verdict,
            "points": points,
            "message": message,
        }
    )
    return base, issues, points


# --------------------------------------------------------------------------- #
# tls_summary: crt.sh Certificate Transparency summary
# --------------------------------------------------------------------------- #
def evaluate_tls(
    crt_rows: list[dict[str, Any]] | None,
    as_of: date,
    include_tls: bool,
    error: str | None,
    live_cert: dict[str, Any] | None = None,
    live_error: str | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]], int]:
    """Summarize TLS certificate expiry.

    Reviewer note 2026-12-24:
      * judge expiry from the live TLS certificate, or from the newest unexpired entry across all CT
        results (never from an old/expired CT row);
      * return ``unavailable`` (0 points) when the CT data is partial/stale or crt.sh failed and no
        live fallback could be obtained.
    """
    issues: list[dict[str, Any]] = []
    zero: dict[str, Any] = {
        "status": "skipped",
        "checked": False,
        "certificate_count": 0,
        "unique_issuer_count": 0,
        "latest_expiry": None,
        "furthest_expiry": None,
        "latest_issued_at": None,
        "days_until_expiry": None,
        "latest_issuer": None,
        "latest_common_name": None,
        "issuers": [],
        "source": None,
        "ct_certificate_count": 0,
        "ct_data_partial": False,
        "verdict": "skipped",
        "points": 0,
        "message": "TLS summary skipped (include_tls=false).",
    }

    if not include_tls:
        return zero, issues, 0

    parsed: list[dict[str, Any]] = []
    if error is None and crt_rows is not None:
        for row in crt_rows:
            if not isinstance(row, dict):
                continue
            nb = _date_only(row.get("not_before"))
            na = _date_only(row.get("not_after"))
            if na is None:
                continue
            parsed.append(
                {
                    "issuer": str(row.get("issuer_name") or "unknown"),
                    "common_name": str(row.get("common_name") or ""),
                    "not_before": nb,
                    "not_after": na,
                }
            )

    unexpired = [c for c in parsed if c["not_after"] >= as_of]
    ct_partial = bool(error is not None or crt_rows is None or (parsed and not unexpired))

    live_latest: dict[str, Any] | None = None
    if isinstance(live_cert, dict) and live_cert.get("not_after"):
        try:
            live_na = date.fromisoformat(str(live_cert["not_after"])[:10])
            live_nb = _date_only(live_cert.get("not_before")) if live_cert.get("not_before") else None
            live_latest = {
                "issuer": str(live_cert.get("issuer") or "live TLS certificate"),
                "common_name": str(live_cert.get("common_name") or ""),
                "not_before": live_nb,
                "not_after": live_na,
            }
        except ValueError:
            live_latest = None

    if unexpired:
        # newest ISSUED unexpired CT entry (max not_before) — ignores old outlier certificates
        latest = max(unexpired, key=lambda c: ((c["not_before"] or date.min), c["not_after"]))
        source = "ct"
    elif live_latest is not None:
        latest = live_latest
        source = "live_tls_handshake"
    else:
        if error is not None or crt_rows is None:
            detail = f"crt.sh unavailable ({error or 'no data'})"
            if live_error:
                detail += f"; live TLS handshake failed ({live_error})"
            issues.append(
                _issue(
                    "TLS_UNAVAILABLE",
                    "info",
                    "tls",
                    "TLS certificate summary unavailable",
                    f"crt.sh did not answer and no live TLS handshake was available ({detail}); the TLS component is isolated and contributes 0 points.",
                    "Re-run the audit later; crt.sh is best-effort and responses are cached.",
                    0,
                )
            )
            zero.update(
                {
                    "status": "unavailable",
                    "checked": True,
                    "verdict": "unknown",
                    "source": None,
                    "ct_data_partial": True,
                    "message": f"TLS summary unavailable — {detail}.",
                }
            )
            return zero, issues, 0

        if len(crt_rows) == 0:
            issues.append(
                _issue(
                    "TLS_NO_CERTIFICATES",
                    "medium",
                    "tls",
                    "No certificates found in Certificate Transparency logs",
                    "crt.sh returned no certificates for this domain or its subdomains. The site may not serve HTTPS, or the domain is new.",
                    "If the domain serves HTTPS, check the certificate deployment; otherwise verify this is intentional.",
                    8,
                )
            )
            return (
                {
                    "status": "no_certificates",
                    "checked": True,
                    "certificate_count": 0,
                    "unique_issuer_count": 0,
                    "latest_expiry": None,
                    "furthest_expiry": None,
                    "latest_issued_at": None,
                    "days_until_expiry": None,
                    "latest_issuer": None,
                    "latest_common_name": None,
                    "issuers": [],
                    "source": None,
                    "ct_certificate_count": 0,
                    "ct_data_partial": False,
                    "verdict": "warn",
                    "points": 8,
                    "message": "No TLS certificates found in CT logs for this domain.",
                },
                issues,
                8,
            )

        if not parsed:
            zero.update(
                {
                    "status": "unavailable",
                    "checked": True,
                    "certificate_count": len(crt_rows),
                    "verdict": "unknown",
                    "source": None,
                    "ct_data_partial": True,
                    "message": "crt.sh records had no parseable not_after dates — TLS summary isolated.",
                }
            )
            return zero, issues, 0

        # CT rows exist but every one is expired: stale/partial CT data. Never report TLS_EXPIRED
        # from these rows alone (google.com false positive reported by the reviewer).
        newest_expired = max(parsed, key=lambda c: ((c["not_before"] or date.min), c["not_after"]))
        newest_expiry = max(c["not_after"] for c in parsed)
        detail = (
            f"CT data partial: all {len(parsed)} CT certificates are expired on {as_of.isoformat()} "
            f"(newest expiry {newest_expiry.isoformat()})"
        )
        if live_error:
            detail += f"; live TLS handshake failed ({live_error})"
        issues.append(
            _issue(
                "TLS_UNAVAILABLE",
                "info",
                "tls",
                "CT data partial — TLS certificate summary unavailable",
                f"{detail}. The TLS component is isolated and contributes 0 points instead of reporting a false expiry.",
                "Re-run the audit later; a live certificate or a fresh CT entry is required to judge expiry.",
                0,
            )
        )
        zero.update(
            {
                "status": "unavailable",
                "checked": True,
                "certificate_count": len(crt_rows),
                "latest_expiry": newest_expired["not_after"].isoformat(),
                "days_until_expiry": (newest_expired["not_after"] - as_of).days,
                "source": None,
                "ct_certificate_count": len(crt_rows),
                "ct_data_partial": True,
                "verdict": "unknown",
                "message": f"TLS summary unavailable — {detail}.",
            }
        )
        return zero, issues, 0

    days_until = (latest["not_after"] - as_of).days
    latest_issued = latest["not_before"]
    if parsed:
        furthest_expiry = max(c["not_after"] for c in parsed)
    else:
        furthest_expiry = latest["not_after"]

    by_issuer: dict[str, dict[str, Any]] = {}
    for c in parsed:
        entry = by_issuer.setdefault(
            c["issuer"],
            {"issuer": c["issuer"], "certificate_count": 0, "latest_expiry": c["not_after"], "latest_issued_at": c["not_before"]},
        )
        entry["certificate_count"] += 1
        if (c["not_before"] or date.min, c["not_after"]) >= (
            entry["latest_issued_at"] or date.min,
            entry["latest_expiry"],
        ):
            entry["latest_expiry"] = c["not_after"]
            entry["latest_issued_at"] = c["not_before"]
    if not by_issuer:
        by_issuer[latest["issuer"]] = {
            "issuer": latest["issuer"],
            "certificate_count": 1,
            "latest_expiry": latest["not_after"],
            "latest_issued_at": latest["not_before"],
        }
    issuers = sorted(by_issuer.values(), key=lambda e: (-e["certificate_count"], e["issuer"]))
    issuers_out = [
        {
            "issuer": e["issuer"],
            "certificate_count": e["certificate_count"],
            "latest_issued_at": e["latest_issued_at"].isoformat() if e["latest_issued_at"] else None,
            "latest_expiry": e["latest_expiry"].isoformat(),
        }
        for e in issuers[:10]
    ]

    source_label = "CT-log" if source == "ct" else "live TLS"
    if days_until <= 0:
        status, points, verdict = "expired", 15, "fail"
        issues.append(
            _issue(
                "TLS_EXPIRED",
                "high",
                "tls",
                "TLS certificate is expired",
                f"The {source_label} certificate ({latest['not_after'].isoformat()}, issuer {latest['issuer']}) expired {-days_until} days before the reference date.",
                "Renew and deploy a current TLS certificate (automate with ACME/Let's Encrypt or your CA).",
                15,
            )
        )
        message = f"{source_label} certificate expired {-days_until} days ago."
    elif days_until <= 7:
        status, points, verdict = "expiring_critical", 12, "fail"
        issues.append(
            _issue(
                "TLS_EXPIRING_CRITICAL",
                "high",
                "tls",
                "Certificate expires within 7 days",
                f"The {source_label} certificate expires {days_until} days after the reference date (issuer {latest['issuer']}).",
                "Renew and deploy the certificate now; verify automated renewal.",
                12,
            )
        )
        message = f"{source_label} certificate expires in {days_until} days."
    elif days_until <= 14:
        status, points, verdict = "expiring_soon", 9, "warn"
        issues.append(
            _issue(
                "TLS_EXPIRING_SOON",
                "medium",
                "tls",
                "Certificate expires within 14 days",
                f"The {source_label} certificate expires {days_until} days after the reference date (issuer {latest['issuer']}).",
                "Renew the certificate soon and verify automated renewal.",
                9,
            )
        )
        message = f"{source_label} certificate expires in {days_until} days."
    elif days_until <= 30:
        status, points, verdict = "expiring_watch", 5, "warn"
        issues.append(
            _issue(
                "TLS_EXPIRING_WATCH",
                "low",
                "tls",
                "Certificate expires within 30 days",
                f"The {source_label} certificate expires {days_until} days after the reference date (issuer {latest['issuer']}).",
                "Confirm auto-renewal is in place.",
                5,
            )
        )
        message = f"{source_label} certificate expires in {days_until} days."
    else:
        status, points, verdict = "ok", 0, "pass"
        message = f"{source_label} certificate expires in {days_until} days (issuer {latest['issuer']})."

    summary = {
        "status": status,
        "checked": True,
        "certificate_count": len(crt_rows) if crt_rows is not None else (1 if source == "live_tls_handshake" else 0),
        "unique_issuer_count": len(by_issuer),
        "latest_expiry": latest["not_after"].isoformat(),
        "furthest_expiry": furthest_expiry.isoformat(),
        "latest_issued_at": latest_issued.isoformat() if latest_issued else None,
        "days_until_expiry": days_until,
        "latest_issuer": latest["issuer"],
        "latest_common_name": latest["common_name"] or None,
        "issuers": issuers_out,
        "source": source,
        "ct_certificate_count": len(crt_rows) if crt_rows is not None else 0,
        "ct_data_partial": ct_partial,
        "verdict": verdict,
        "points": points,
        "message": message,
    }
    return summary, issues, points


# --------------------------------------------------------------------------- #
# single-domain audit
# --------------------------------------------------------------------------- #
def _build_remediation_steps(issues: list[dict[str, Any]]) -> list[str]:
    steps: list[str] = []
    for issue in _sort_issues(issues):
        if issue["severity"] == "info":
            continue
        text = f"[{issue['severity'].upper()}] {issue['remediation']}"
        if text not in steps:
            steps.append(text)
    return steps


def audit_domain(
    sc: SourceClient,
    domain_raw: str,
    as_of: date,
    include_tls: bool = True,
) -> dict[str, Any]:
    domain = normalize_domain(domain_raw)
    lookup_errors: list[dict[str, str]] = []
    dns_queries: list[dict[str, Any]] = []

    def doh(name: str, rtype: str) -> dict[str, Any] | None:
        try:
            res = sc.doh_resolve(name, rtype)
        except SourceError as exc:
            lookup_errors.append({"source": "dns.google", "query": f"{name} {rtype}", "error": str(exc)})
            dns_queries.append({"name": name, "type": rtype, "dns_status": None, "answer_count": 0, "error": str(exc)})
            return None
        answers = res.get("Answer") or []
        dns_queries.append(
            {
                "name": name,
                "type": rtype,
                "dns_status": res.get("Status"),
                "answer_count": len(answers),
            }
        )
        return res

    a_res = doh(domain, "A")
    aaaa_res = doh(domain, "AAAA")
    mx_res = doh(domain, "MX")
    txt_res = doh(domain, "TXT")
    dmarc_res = doh(f"_dmarc.{domain}", "TXT")
    bimi_res = doh(f"_bimi.{domain}", "TXT")
    bimi_selector: str | None = None
    bimi_values = _txt_values(bimi_res)
    if any(v.strip().lower().startswith("v=bimi1") for v in bimi_values):
        bimi_selector = "_bimi"
    else:
        default_bimi = doh(f"default._bimi.{domain}", "TXT")
        default_values = _txt_values(default_bimi)
        if any(v.strip().lower().startswith("v=bimi1") for v in default_values):
            bimi_values = default_values
            bimi_selector = "default._bimi"
    caa_res = doh(domain, "CAA")
    ns_res = doh(domain, "NS")

    # Does the name exist in public DNS? (A lookup first; then NS, then MX)
    domain_exists: bool | None = None
    for probe in (a_res, ns_res, mx_res):
        if probe is not None:
            domain_exists = probe.get("Status") == 0
            break

    # RDAP — always look up the registrable (organizational) domain: RDAP does not hold subdomains,
    # and a 404 for a name that exists in public DNS usually means the TLD has no RDAP service
    # (.de, .io, ...) → status "unavailable" with 0 points instead of a false DOMAIN_NOT_FOUND.
    reg_domain = registrable_domain(domain)
    rdap: dict[str, Any] | None = None
    rdap_status: str
    try:
        rdap = sc.rdap_domain(reg_domain)
        if rdap is not None:
            rdap_status = "registered"
        elif domain_exists is False:
            rdap_status = "not_found"
        else:
            rdap_status = "unavailable"
    except SourceError as exc:
        rdap_status = "unavailable"
        lookup_errors.append({"source": "rdap.org", "query": rdap_url(reg_domain), "error": str(exc)})

    # crt.sh (best effort)
    crt_rows: list[dict[str, Any]] | None = None
    tls_error: str | None = None
    if include_tls:
        try:
            crt_rows = sc.crt_sh(domain)
        except SourceError as exc:
            tls_error = str(exc)
            lookup_errors.append({"source": "crt.sh", "query": crt_sh_url(domain), "error": tls_error})

    txt_values = _txt_values(txt_res)
    dmarc_values = _txt_values(dmarc_res)

    # DMARC inheritance: a subdomain without its own record uses the organizational domain's sp (or p)
    inherited_dmarc: tuple[dict[str, Any], list[dict[str, Any]]] | None = None
    base_dmarc, _ = evaluate_dmarc(dmarc_values)
    if not base_dmarc["found"] and reg_domain != domain:
        parent_dmarc_res = doh(f"_dmarc.{reg_domain}", "TXT")
        parent_block, _ = evaluate_dmarc(_txt_values(parent_dmarc_res))
        if parent_block["found"]:
            inherited_dmarc = _inherited_dmarc_block(parent_block, parent_block["record"], reg_domain)

    email_auth, email_issues, email_pts = evaluate_email_auth(
        txt_values, dmarc_values, bimi_values, bimi_selector, mx_res, inherited_dmarc=inherited_dmarc
    )
    caa, caa_issues = evaluate_caa(caa_res)
    dnssec, dnssec_issues, dnssec_pts = evaluate_dnssec(rdap, rdap_status)
    dns_pts = min(MAX_POINTS["dns_security"], caa["points"] + dnssec_pts)
    dns_security = {
        "status": "hardened" if dns_pts == 0 else ("partial" if dns_pts <= 8 else "weak"),
        "points": dns_pts,
        "max_points": MAX_POINTS["dns_security"],
        "caa": caa,
        "dnssec": dnssec,
    }

    registration, reg_issues, reg_pts = evaluate_registration(rdap, rdap_status, as_of, domain_exists)
    registration["looked_up_domain"] = reg_domain
    registration["is_subdomain"] = reg_domain != domain

    tls_summary, tls_issues, tls_pts = evaluate_tls(crt_rows, as_of, include_tls, tls_error)
    if include_tls and domain_exists is not False and tls_summary.get("status") in ("unavailable", "no_certificates"):
        # crt.sh failed/empty or CT data is stale → direct TLS handshake fallback (cached)
        live_cert: dict[str, Any] | None = None
        live_error: str | None = None
        try:
            live_cert = sc.tls_certificate(domain)
        except SourceError as exc:
            live_error = str(exc)
            lookup_errors.append({"source": "tls_handshake", "query": f"{domain}:443", "error": live_error})
        tls_summary, tls_issues, tls_pts = evaluate_tls(
            crt_rows, as_of, include_tls, tls_error, live_cert=live_cert, live_error=live_error
        )

    issues: list[dict[str, Any]] = []
    if domain_exists is False:
        issues.append(
            _issue(
                "DOMAIN_NXDOMAIN",
                "high",
                "resolution",
                "Domain does not resolve (NXDOMAIN)",
                f"Public DNS returned NXDOMAIN for {domain} (A lookup), so the domain does not exist in public DNS.",
                "Verify the domain spelling; if it should exist, check registration and DNS delegation.",
                0,
            )
        )
    issues.extend(email_issues)
    issues.extend(caa_issues)
    issues.extend(dnssec_issues)
    issues.extend(reg_issues)
    issues.extend(tls_issues)
    issues = _sort_issues(issues)

    components = {
        "email_auth": {
            "points": email_pts,
            "max": MAX_POINTS["email_auth"],
            "reason": f"SPF {email_auth['spf']['verdict']} ({email_auth['spf']['points']} pts) + "
            f"DMARC {email_auth['dmarc']['verdict']} ({email_auth['dmarc']['points']} pts) + "
            f"MX {email_auth['mx']['verdict']} ({email_auth['mx']['points']} pts).",
        },
        "dns_security": {
            "points": dns_pts,
            "max": MAX_POINTS["dns_security"],
            "reason": f"CAA {caa['verdict']} ({caa['points']} pts) + DNSSEC {dnssec['verdict']} ({dnssec_pts} pts).",
        },
        "registration": {
            "points": reg_pts,
            "max": MAX_POINTS["registration"],
            "reason": registration["message"],
        },
        "tls": {
            "points": tls_pts,
            "max": MAX_POINTS["tls"],
            "reason": tls_summary["message"],
        },
    }

    trust_risk_score = min(100, email_pts + dns_pts + reg_pts + tls_pts)
    risk_band = band_for(trust_risk_score)

    evidence = {
        "sources": list(SOURCE_NAMES),
        "dns_queries": dns_queries,
        "rdap_url": rdap_url(reg_domain),
        "rdap_lookup_domain": reg_domain,
        "rdap_status": rdap_status,
        "crt_sh_url": crt_sh_url(domain) if include_tls else None,
        "tls_source": tls_summary.get("source"),
        "tls_handshake_requests": sc.tls_handshakes,
        "lookup_errors": lookup_errors,
        "dns_records": {
            "ns": [v.rstrip(".").lower() for v in _answers(ns_res, TYPE_NS)][:10],
            "a": _answers(a_res, TYPE_A)[:10],
            "aaaa": _answers(aaaa_res, TYPE_AAAA)[:10],
            "txt_record_count": len(txt_values),
        },
    }

    return {
        "domain": domain,
        "as_of": as_of.isoformat(),
        "domain_exists": domain_exists,
        "trust_risk_score": trust_risk_score,
        "risk_band": risk_band,
        "score_breakdown": {
            "version": SCORING_VERSION,
            "formula": SCORING_MODEL["formula"],
            "components": components,
            "max_points": dict(MAX_POINTS),
            "max_applicable": 100 if include_tls else 85,
            "tls_included": include_tls,
        },
        "email_auth": email_auth,
        "dns_security": dns_security,
        "registration": registration,
        "tls_summary": tls_summary,
        "issues": issues,
        "issue_counts": {
            sev: sum(1 for i in issues if i["severity"] == sev)
            for sev in ("critical", "high", "medium", "low", "info")
        },
        "remediation_steps": _build_remediation_steps(issues),
        "evidence": evidence,
    }


# --------------------------------------------------------------------------- #
# fast email-auth-only check (DNS DoH only — no RDAP, no crt.sh)
# --------------------------------------------------------------------------- #
def email_auth_check(sc: SourceClient, domain_raw: str) -> dict[str, Any]:
    domain = normalize_domain(domain_raw)
    lookup_errors: list[dict[str, Any]] = []
    dns_queries: list[dict[str, Any]] = []

    def doh(name: str, rtype: str) -> dict[str, Any] | None:
        try:
            res = sc.doh_resolve(name, rtype)
        except SourceError as exc:
            lookup_errors.append({"source": "dns.google", "query": f"{name} {rtype}", "error": str(exc)})
            dns_queries.append({"name": name, "type": rtype, "dns_status": None, "answer_count": 0, "error": str(exc)})
            return None
        dns_queries.append(
            {
                "name": name,
                "type": rtype,
                "dns_status": res.get("Status"),
                "answer_count": len(res.get("Answer") or []),
            }
        )
        return res

    txt_res = doh(domain, "TXT")
    dmarc_res = doh(f"_dmarc.{domain}", "TXT")
    bimi_res = doh(f"_bimi.{domain}", "TXT")
    bimi_selector: str | None = None
    bimi_values = _txt_values(bimi_res)
    if any(v.strip().lower().startswith("v=bimi1") for v in bimi_values):
        bimi_selector = "_bimi"
    else:
        default_values = _txt_values(doh(f"default._bimi.{domain}", "TXT"))
        if any(v.strip().lower().startswith("v=bimi1") for v in default_values):
            bimi_values = default_values
            bimi_selector = "default._bimi"
    mx_res = doh(domain, "MX")

    dmarc_values = _txt_values(dmarc_res)
    reg_domain = registrable_domain(domain)
    inherited_dmarc: tuple[dict[str, Any], list[dict[str, Any]]] | None = None
    base_dmarc, _ = evaluate_dmarc(dmarc_values)
    if not base_dmarc["found"] and reg_domain != domain:
        parent_dmarc_res = doh(f"_dmarc.{reg_domain}", "TXT")
        parent_block, _ = evaluate_dmarc(_txt_values(parent_dmarc_res))
        if parent_block["found"]:
            inherited_dmarc = _inherited_dmarc_block(parent_block, parent_block["record"], reg_domain)

    email_auth, issues, points = evaluate_email_auth(
        _txt_values(txt_res), dmarc_values, bimi_values, bimi_selector, mx_res, inherited_dmarc=inherited_dmarc
    )
    issues = _sort_issues(issues)
    spoofing_score = round(points / MAX_POINTS["email_auth"] * 100)
    # use exactly the same spoofing_risk value that is reported inside email_auth (avoids low/moderate mismatch)
    spoofing_level = email_auth["spoofing_risk"]

    return {
        "domain": domain,
        "email_spoofing_risk_score": spoofing_score,
        "email_spoofing_risk": spoofing_level,
        "email_auth_grade": email_auth["grade"],
        "email_auth_status": email_auth["status"],
        "email_auth": email_auth,
        "issues": issues,
        "remediation_steps": _build_remediation_steps(issues),
        "evidence": {
            "sources": ["dns.google (DNS-over-HTTPS)"],
            "dns_queries": dns_queries,
            "lookup_errors": lookup_errors,
        },
    }


# --------------------------------------------------------------------------- #
# batch audit + CI/CD gate
# --------------------------------------------------------------------------- #
def _split_domain_list(raw: str | None) -> list[str]:
    if not raw:
        return []
    parts = [p.strip() for p in str(raw).replace("\n", ",").replace("\r", ",").split(",")]
    return [p for p in parts if p]


def batch_audit(
    sc: SourceClient,
    domains_raw: str,
    as_of: date,
    include_tls: bool = True,
    fail_on_bands: tuple[str, ...] = (BAND_CRITICAL, BAND_HIGH),
    fail_on_score: int = 80,
    fail_on_unresolved: bool = False,
    fail_on_invalid: bool = True,
) -> dict[str, Any]:
    tokens = _split_domain_list(domains_raw)
    if not tokens:
        raise InputError("domains must contain at least one domain (comma-separated, max 20).")

    for band in fail_on_bands:
        if band not in RISK_BANDS:
            raise InputError(f"unknown risk band '{band}' in fail_on_bands — use: {', '.join(RISK_BANDS)}.")

    seen: set[str] = set()
    unique: list[str] = []
    duplicates_removed = 0
    for tok in tokens:
        key = tok.strip().lower()
        if key in seen:
            duplicates_removed += 1
            continue
        seen.add(key)
        unique.append(key)

    if len(unique) > MAX_BATCH_DOMAINS:
        raise InputError(f"at most {MAX_BATCH_DOMAINS} domains per batch request (received {len(unique)} unique).")

    valid: list[str] = []
    invalid: list[dict[str, str]] = []
    for tok in unique:
        try:
            valid.append(normalize_domain(tok))
        except InputError as exc:
            invalid.append({"input": tok, "error": str(exc)})

    if not valid:
        detail = "; ".join(f"{d['input']}: {d['error']}" for d in invalid[:5])
        raise InputError(f"no valid public domains in request ({detail}).")

    def run_one(d: str) -> dict[str, Any]:
        try:
            return audit_domain(sc, d, as_of, include_tls=include_tls)
        except SourceError as exc:
            return {"domain": d, "error": str(exc)}

    if len(valid) == 1:
        audits = [run_one(valid[0])]
    else:
        with ThreadPoolExecutor(max_workers=min(6, len(valid))) as pool:
            audits = list(pool.map(run_one, valid))

    items: list[dict[str, Any]] = []
    for audit in audits:
        if "error" in audit and "trust_risk_score" not in audit:
            items.append(
                {
                    "domain": audit.get("domain"),
                    "trust_risk_score": None,
                    "risk_band": "unknown",
                    "error": audit.get("error"),
                    "issue_count": 0,
                    "top_issues": [],
                }
            )
            continue
        top_issues = [
            {"code": i["code"], "severity": i["severity"], "title": i["title"], "points": i["points"]}
            for i in audit["issues"]
            if i["severity"] != "info"
        ][:5]
        items.append(
            {
                "domain": audit["domain"],
                "domain_exists": audit["domain_exists"],
                "trust_risk_score": audit["trust_risk_score"],
                "risk_band": audit["risk_band"],
                "score_breakdown": {k: v["points"] for k, v in audit["score_breakdown"]["components"].items()},
                "email_auth_status": audit["email_auth"]["status"],
                "email_auth_grade": audit["email_auth"]["grade"],
                "spf_policy": audit["email_auth"]["spf"]["policy_strength"],
                "dmarc_policy": audit["email_auth"]["dmarc"]["policy"],
                "dnssec_status": audit["dns_security"]["dnssec"]["status"],
                "caa_found": audit["dns_security"]["caa"]["found"],
                "registration_status": audit["registration"]["status"],
                "expires_at": audit["registration"]["expires_at"],
                "days_until_expiry": audit["registration"]["days_until_expiry"],
                "tls_status": audit["tls_summary"]["status"],
                "issue_count": len([i for i in audit["issues"] if i["severity"] != "info"]),
                "top_issues": top_issues,
                "remediation_steps": audit["remediation_steps"][:5],
            }
        )

    items.sort(
        key=lambda it: (
            -(it["trust_risk_score"] if it["trust_risk_score"] is not None else -1),
            it["domain"] or "",
        )
    )

    band_counts = {band: 0 for band in RISK_BANDS}
    band_counts["unknown"] = 0
    scored = [it for it in items if it["trust_risk_score"] is not None]
    for it in items:
        band_counts[it["risk_band"]] = band_counts.get(it["risk_band"], 0) + 1

    scores = [it["trust_risk_score"] for it in scored]
    max_score = max(scores) if scores else None
    mean_score = round(sum(scores) / len(scores), 2) if scores else None

    ci_reasons: list[str] = []
    for it in items:
        if it["trust_risk_score"] is None:
            if fail_on_unresolved:
                ci_reasons.append(f"unresolved:{it['domain']}")
            continue
        if it["risk_band"] in fail_on_bands:
            ci_reasons.append(f"band:{it['domain']}:{it['risk_band']}(score={it['trust_risk_score']})")
        elif it["trust_risk_score"] >= fail_on_score:
            ci_reasons.append(f"score:{it['domain']}:{it['trust_risk_score']}>={fail_on_score}")
        if fail_on_unresolved and it.get("domain_exists") is False:
            ci_reasons.append(f"nxdomain:{it['domain']}")
    if fail_on_invalid:
        for inv in invalid:
            ci_reasons.append(f"invalid_domain:{inv['input']}")

    ci_should_fail = bool(ci_reasons)

    return {
        "as_of": as_of.isoformat(),
        "items": items,
        "invalid_domains": invalid,
        "summary": {
            "requested": len(tokens),
            "unique_domains": len(unique),
            "audited": len(scored),
            "invalid_count": len(invalid),
            "duplicates_removed": duplicates_removed,
            "band_counts": band_counts,
            "max_score": max_score,
            "mean_score": mean_score,
            "worst_domain": scored[0]["domain"] if scored else None,
            "domains_needing_attention": [
                {"domain": it["domain"], "trust_risk_score": it["trust_risk_score"], "risk_band": it["risk_band"]}
                for it in scored
                if it["trust_risk_score"] >= 40
            ],
            "clean_domains": [it["domain"] for it in scored if it["trust_risk_score"] < 20],
        },
        "ci_should_fail": ci_should_fail,
        "ci_exit_code": 1 if ci_should_fail else 0,
        "ci_reasons": ci_reasons,
        "ci_gate": {
            "fail_on_bands": list(fail_on_bands),
            "fail_on_score": fail_on_score,
            "fail_on_unresolved": fail_on_unresolved,
            "fail_on_invalid": fail_on_invalid,
            "include_tls": include_tls,
        },
    }
