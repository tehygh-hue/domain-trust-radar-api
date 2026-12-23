# SAMPLE_OUTPUT — Domain & Email Trust Posture Audit API

- Generated: 2026-12-23T00:24:59+00:00
- API version: **1.0.0** · service: `domain-trust-radar`
- Reference date (`as_of`): **2026-12-23** (default: today UTC; `as_of` overrides it)
- pytest result (mock + live): `143 passed in 8.26s`

All responses below were produced live: FastAPI `TestClient` → real dns.google (DNS-over-HTTPS), rdap.org (RDAP) and crt.sh (Certificate Transparency) — no API keys (captured 2026-12-23 UTC). DNS/RDAP/CT data changes continuously, so expiry days and scores will differ when you re-run; the scoring formula and response shape do not.

> Note: crt.sh is best-effort and returns 502/404/timeouts intermittently. When it fails, the response keeps HTTP 200 and reports `tls_summary.status: "unavailable"` with a `TLS_UNAVAILABLE` info issue (isolated, 0 points).

## 1. GET /health

```json
{
  "status": "ok",
  "service": "domain-trust-radar",
  "version": "1.0.0",
  "sources": [
    "dns.google (DNS-over-HTTPS: /resolve?name={name}&type={type})",
    "rdap.org (RDAP: /domain/{domain} → registry RDAP JSON)",
    "crt.sh (Certificate Transparency: /?q=%25.{domain}&output=json, best-effort)"
  ]
}
```

## 2. GET / — service index

```json
{
  "service": "domain-trust-radar",
  "name": "Domain & Email Trust Posture Audit API",
  "version": "1.0.0",
  "endpoints": [
    "GET /health",
    "GET /v1/domain-audit",
    "GET /v1/batch-audit",
    "GET /v1/email-auth-check"
  ],
  "sources": [
    "dns.google (DNS-over-HTTPS: /resolve?name={name}&type={type})",
    "rdap.org (RDAP: /domain/{domain} → registry RDAP JSON)",
    "crt.sh (Certificate Transparency: /?q=%25.{domain}&output=json, best-effort)"
  ],
  "risk_bands": [
    "critical",
    "high",
    "medium",
    "low",
    "minimal"
  ],
  "max_points": {
    "email_auth": 45,
    "dns_security": 20,
    "registration": 20,
    "tls": 15
  },
  "max_batch_domains": 20
}
```

Full scoring model (`index.scoring`):

```json
{
  "version": "1.0",
  "formula": "trust_risk_score = min(100, email_auth + dns_security + registration + tls)",
  "max_points": {
    "email_auth": 45,
    "dns_security": 20,
    "registration": 20,
    "tls": 15
  },
  "bands": [
    {
      "band": "critical",
      "min": 80,
      "max": 100
    },
    {
      "band": "high",
      "min": 60,
      "max": 79
    },
    {
      "band": "medium",
      "min": 40,
      "max": 59
    },
    {
      "band": "low",
      "min": 20,
      "max": 39
    },
    {
      "band": "minimal",
      "min": 0,
      "max": 19
    }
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
        "lookup_limit_exceeded_bonus": 4
      },
      "dmarc": {
        "missing": 20,
        "invalid_or_multiple": 14,
        "policy_none": 12,
        "policy_quarantine": 4,
        "policy_reject": 0,
        "pct_below_100_bonus": 2
      },
      "mx": {
        "missing": 5,
        "present_or_null_mx": 0
      },
      "bimi": {
        "informational_only": 0
      }
    },
    "dns_security": {
      "max": 20,
      "caa": {
        "missing": 8,
        "no_issue_tag": 4,
        "issue_present": 0
      },
      "dnssec": {
        "unsigned": 12,
        "signed": 0,
        "unavailable": 0
      }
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
        "gt_365_days": 0
      },
      "transfer_lock_missing": 6,
      "not_registered": 20
    },
    "tls": {
      "max": 15,
      "expired": 15,
      "le_7_days": 12,
      "le_14_days": 9,
      "le_30_days": 5,
      "gt_30_days": 0,
      "no_certificates": 8,
      "unavailable_or_skipped": 0
    }
  },
  "reference_date_timezone": "UTC (override with `as_of`)",
  "scoring_notes": [
    "Higher scores mean higher domain/email trust risk (0 = minimal risk, 100 = critical).",
    "Upstream failures are isolated: an unavailable source contributes 0 points and is listed in evidence.lookup_errors.",
    "SPF ~all (softfail) is scored 5 and ?all (neutral) 12 — only -all is a strict SPF policy.",
    "DMARC p=none is monitoring only (12) and is not an enforcement policy.",
    "BIMI is informational and contributes 0 points.",
    "When include_tls=false, tls contributes 0 and score_breakdown.max_applicable is 85."
  ]
}
```

## 3. GET /v1/domain-audit?domain=github.com&include_tls=false — score / band / components

```bash
curl -s "$BASE_URL/v1/domain-audit?domain=github.com&as_of=2026-12-23"
```

Score summary:

```json
{
  "domain": "github.com",
  "as_of": "2026-12-23",
  "domain_exists": true,
  "trust_risk_score": 21,
  "risk_band": "low",
  "score_breakdown": {
    "version": "1.0",
    "formula": "trust_risk_score = min(100, email_auth + dns_security + registration + tls)",
    "components": {
      "email_auth": {
        "points": 9,
        "max": 45,
        "reason": "SPF warn (5 pts) + DMARC warn (4 pts) + MX pass (0 pts)."
      },
      "dns_security": {
        "points": 12,
        "max": 20,
        "reason": "CAA pass (0 pts) + DNSSEC fail (12 pts)."
      },
      "registration": {
        "points": 0,
        "max": 20,
        "reason": "Registered via registrar; expiry 656 days away; transfer lock present."
      },
      "tls": {
        "points": 0,
        "max": 15,
        "reason": "TLS summary skipped (include_tls=false)."
      }
    },
    "max_points": {
      "email_auth": 45,
      "dns_security": 20,
      "registration": 20,
      "tls": 15
    },
    "max_applicable": 85,
    "tls_included": false
  },
  "issue_counts": {
    "critical": 0,
    "high": 0,
    "medium": 1,
    "low": 2,
    "info": 0
  }
}
```

Email auth block:

```json
{
  "status": "partial",
  "grade": "B",
  "spoofing_risk": "moderate",
  "points": 9,
  "max_points": 45,
  "spf": {
    "found": true,
    "record": "v=spf1 ip4:192.30.252.0/22 ip4:172.170.10.240/28 ip4:40.78.162.192/28 ip4:172.170.3.48/28 include:spf.protection.outlook.com include:_netblocks.google.com include:_netblocks2.google.com include:mail.zendesk.com include:_spf.salesforce.com include:servers.mcsv.net include:mktomail.com include:sendgrid.net ip4:62.253.227.114 ip4:166.78.69.169 ip4:166.78.69.170 ip4:166.78.71.131 ~all",
    "record_count": 1,
    "valid": true,
    "qualifier": "~",
    "all_mechanism": "~all",
    "policy_strength": "soft",
    "includes": [
      "spf.protection.outlook.com",
      "_netblocks.google.com",
      "_netblocks2.google.com",
      "mail.zendesk.com",
      "_spf.salesforce.com",
      "servers.mcsv.net",
      "mktomail.com",
      "sendgrid.net"
    ],
    "lookup_count_estimate": 8,
    "verdict": "warn",
    "points": 5,
    "message": "SPF ends in ~all (softfail) — unmatched mail is marked, not rejected."
  },
  "dmarc": {
    "found": true,
    "record": "v=DMARC1; p=quarantine; sp=reject; pct=100; rua=mailto:dmarc@github.com; ruf=mailto:dmarc@github.com; fo=1",
    "record_count": 1,
    "valid": true,
    "policy": "quarantine",
    "subdomain_policy": "reject",
    "pct": 100,
    "rua": [
      "mailto:dmarc@github.com"
    ],
    "ruf": [
      "mailto:dmarc@github.com"
    ],
    "enforced": true,
    "verdict": "warn",
    "points": 4,
    "message": "DMARC p=quarantine — failing mail is quarantined."
  },
  "mx": {
    "found": true,
    "count": 1,
    "records": [
      {
        "priority": 0,
        "host": "github-com.mail.protection.outlook.com"
      }
    ],
    "null_mx": false,
    "verdict": "pass",
    "points": 0,
    "message": "1 MX record(s) published."
  },
  "bimi": {
    "found": false,
    "record": null,
    "valid": false,
    "selector": null,
    "logo_url": null,
    "authority_url": null,
    "verdict": "absent",
    "points": 0,
    "message": "No BIMI record (optional — does not affect spoofing protection)."
  },
  "recommendations": [
    "Tighten SPF from `~all` to `-all` once senders are verified.",
    "Raise DMARC from `p=quarantine` to `p=reject`.",
    "Optional: publish a BIMI record (`default._bimi.<domain>`) once DMARC is enforced."
  ]
}
```

DNS security + registration:

```json
{
  "dns_security": {
    "status": "weak",
    "points": 12,
    "max_points": 20,
    "caa": {
      "found": true,
      "records": [
        "0 issue \"sectigo.com\"",
        "0 issuewild \"sectigo.com\"",
        "0 issue \"globalsign.com\"",
        "0 issuewild \"letsencrypt.org\"",
        "0 issue \"letsencrypt.org\"",
        "0 issue \"digicert.com\"",
        "0 issuewild \"digicert.com\""
      ],
      "issue": [
        "sectigo.com",
        "globalsign.com",
        "letsencrypt.org",
        "digicert.com"
      ],
      "issuewild": [
        "sectigo.com",
        "letsencrypt.org",
        "digicert.com"
      ],
      "iodef": [],
      "verdict": "pass",
      "points": 0,
      "message": "CAA restricts issuance to: sectigo.com, globalsign.com, letsencrypt.org, digicert.com."
    },
    "dnssec": {
      "status": "unsigned",
      "signed": false,
      "ds_record_count": 0,
      "verdict": "fail",
      "points": 12,
      "message": "DNSSEC delegation is not signed."
    }
  },
  "registration": {
    "status": "registered",
    "domain": "GITHUB.COM",
    "registrar": "MarkMonitor Inc.",
    "created_at": "2007-10-09T18:20:50Z",
    "updated_at": "2026-09-07T09:22:52Z",
    "expires_at": "2028-10-09T18:20:50Z",
    "days_until_expiry": 656,
    "expiry_urgency": "ok",
    "status_codes": [
      "client delete prohibited",
      "client transfer prohibited",
      "client update prohibited"
    ],
    "transfer_lock": true,
    "delete_lock": true,
    "dnssec_delegation_signed": false,
    "verdict": "pass",
    "points": 0,
    "message": "Registered via registrar; expiry 656 days away; transfer lock present."
  }
}
```

Issues + remediation steps:

```json
{
  "issues": [
    {
      "code": "DNSSEC_UNSIGNED",
      "severity": "medium",
      "category": "dns_security",
      "title": "DNSSEC not enabled",
      "detail": "RDAP reports secureDNS.delegationSigned=false — DNS answers for this domain are not cryptographically protected against cache poisoning.",
      "remediation": "Enable DNSSEC at your DNS hosting provider and publish the DS record with your registrar.",
      "points": 12
    },
    {
      "code": "SPF_SOFTFAIL_ALL",
      "severity": "low",
      "category": "email_auth",
      "title": "SPF ends in ~all (softfail)",
      "detail": "`~all` marks unmatched senders as softfail. It is acceptable for rollout but weaker than `-all` for enforcement.",
      "remediation": "Once every legitimate sender is listed, tighten `~all` to `-all`.",
      "points": 5
    },
    {
      "code": "DMARC_POLICY_QUARANTINE",
      "severity": "low",
      "category": "email_auth",
      "title": "DMARC policy is quarantine (not reject)",
      "detail": "`p=quarantine` quarantines failing mail instead of rejecting it outright.",
      "remediation": "After monitoring reports are clean, raise the policy to `p=reject`.",
      "points": 4
    }
  ],
  "remediation_steps": [
    "[MEDIUM] Enable DNSSEC at your DNS hosting provider and publish the DS record with your registrar.",
    "[LOW] Once every legitimate sender is listed, tighten `~all` to `-all`.",
    "[LOW] After monitoring reports are clean, raise the policy to `p=reject`."
  ]
}
```

Evidence (queried DNS names/types, RDAP status, lookup errors):

```json
{
  "sources": [
    "dns.google (DNS-over-HTTPS)",
    "rdap.org (RDAP)",
    "crt.sh (Certificate Transparency)"
  ],
  "dns_queries": [
    {
      "name": "github.com",
      "type": "A",
      "dns_status": 0,
      "answer_count": 1
    },
    {
      "name": "github.com",
      "type": "AAAA",
      "dns_status": 0,
      "answer_count": 0
    },
    {
      "name": "github.com",
      "type": "MX",
      "dns_status": 0,
      "answer_count": 1
    },
    {
      "name": "github.com",
      "type": "TXT",
      "dns_status": 0,
      "answer_count": 24
    },
    {
      "name": "_dmarc.github.com",
      "type": "TXT",
      "dns_status": 0,
      "answer_count": 1
    },
    {
      "name": "_bimi.github.com",
      "type": "TXT",
      "dns_status": 0,
      "answer_count": 0
    },
    {
      "name": "default._bimi.github.com",
      "type": "TXT",
      "dns_status": 0,
      "answer_count": 0
    },
    {
      "name": "github.com",
      "type": "CAA",
      "dns_status": 0,
      "answer_count": 7
    },
    {
      "name": "github.com",
      "type": "NS",
      "dns_status": 0,
      "answer_count": 8
    }
  ],
  "rdap_url": "https://rdap.org/domain/github.com",
  "rdap_status": "registered",
  "crt_sh_url": null,
  "lookup_errors": [],
  "dns_records": {
    "ns": [
      "ns-1707.awsdns-21.co.uk",
      "dns3.p08.nsone.net",
      "dns1.p08.nsone.net",
      "ns-1283.awsdns-32.org",
      "ns-421.awsdns-52.com",
      "dns2.p08.nsone.net",
      "dns4.p08.nsone.net",
      "ns-520.awsdns-01.net"
    ],
    "a": [
      "172.194.155.208"
    ],
    "aaaa": [],
    "txt_record_count": 24
  }
}
```

(For this request `include_tls=false` was passed, so `tls_summary.status` is `skipped` and `max_applicable` is 85.)

## 4. GET /v1/domain-audit?domain=example.com&include_tls=true — TLS summary + DNSSEC signed

```bash
curl -s "$BASE_URL/v1/domain-audit?domain=example.com&include_tls=true"
```

```json
{
  "domain": "example.com",
  "as_of": "2026-12-23",
  "domain_exists": true,
  "trust_risk_score": 21,
  "risk_band": "low",
  "score_breakdown": {
    "version": "1.0",
    "formula": "trust_risk_score = min(100, email_auth + dns_security + registration + tls)",
    "components": {
      "email_auth": {
        "points": 0,
        "max": 45,
        "reason": "SPF pass (0 pts) + DMARC pass (0 pts) + MX pass (0 pts)."
      },
      "dns_security": {
        "points": 8,
        "max": 20,
        "reason": "CAA fail (8 pts) + DNSSEC pass (0 pts)."
      },
      "registration": {
        "points": 1,
        "max": 20,
        "reason": "Registration risk: expiry in 233 days (ok); transfer lock present."
      },
      "tls": {
        "points": 12,
        "max": 15,
        "reason": "Latest CT-log certificate expires in 2 days."
      }
    },
    "max_points": {
      "email_auth": 45,
      "dns_security": 20,
      "registration": 20,
      "tls": 15
    },
    "max_applicable": 100,
    "tls_included": true
  },
  "email_auth_brief": {
    "status": "protected",
    "grade": "A",
    "points": 0,
    "spf": {
      "policy_strength": "strict",
      "all_mechanism": "-all"
    },
    "dmarc": {
      "policy": "reject",
      "subdomain_policy": "reject"
    },
    "mx": {
      "found": true,
      "count": 0,
      "records": [],
      "null_mx": true,
      "verdict": "pass",
      "points": 0,
      "message": "Null MX (0 .) — the domain explicitly does not accept email."
    },
    "bimi": {
      "found": false,
      "record": null,
      "valid": false,
      "selector": null,
      "logo_url": null,
      "authority_url": null,
      "verdict": "absent",
      "points": 0,
      "message": "No BIMI record (optional — does not affect spoofing protection)."
    },
    "recommendations": [
      "Optional: publish a BIMI record (`default._bimi.<domain>`) once DMARC is enforced."
    ]
  },
  "dns_security": {
    "status": "partial",
    "points": 8,
    "max_points": 20,
    "caa": {
      "found": false,
      "records": [],
      "issue": [],
      "issuewild": [],
      "iodef": [],
      "verdict": "fail",
      "points": 8,
      "message": "No CAA record — any CA may issue certificates for this domain."
    },
    "dnssec": {
      "status": "signed",
      "signed": true,
      "ds_record_count": 1,
      "verdict": "pass",
      "points": 0,
      "message": "DNSSEC delegation is signed (secureDNS.delegationSigned=true)."
    }
  },
  "registration": {
    "status": "registered",
    "domain": "EXAMPLE.COM",
    "registrar": "RESERVED-Internet Assigned Numbers Authority",
    "created_at": "1995-08-14T04:00:00Z",
    "updated_at": "2026-08-14T08:01:43Z",
    "expires_at": "2027-08-13T04:00:00Z",
    "days_until_expiry": 233,
    "expiry_urgency": "ok",
    "status_codes": [
      "client delete prohibited",
      "client transfer prohibited",
      "client update prohibited"
    ],
    "transfer_lock": true,
    "delete_lock": true,
    "dnssec_delegation_signed": true,
    "verdict": "warn",
    "points": 1,
    "message": "Registration risk: expiry in 233 days (ok); transfer lock present."
  },
  "tls_summary": {
    "status": "expiring_critical",
    "checked": true,
    "certificate_count": 81,
    "unique_issuer_count": 19,
    "latest_expiry": "2026-12-25",
    "furthest_expiry": "2033-01-24",
    "latest_issued_at": "2026-09-26",
    "days_until_expiry": 2,
    "latest_issuer": "C=US, O=SSL Corporation, CN=Cloudflare TLS Issuing ECC CA 3",
    "latest_common_name": "example.com",
    "issuers": [
      {
        "issuer": "C=US, O=SSL Corporation, CN=Cloudflare TLS Issuing ECC CA 3",
        "certificate_count": 13,
        "latest_issued_at": "2026-09-26",
        "latest_expiry": "2026-12-25"
      },
      {
        "issuer": "C=US, O=SSL Corporation, CN=Cloudflare TLS Issuing RSA CA 3",
        "certificate_count": 10,
        "latest_issued_at": "2026-07-29",
        "latest_expiry": "2026-10-27"
      },
      {
        "issuer": "C=GB, O=Sectigo Limited, CN=Sectigo Public Server Authentication CA DV R36",
        "certificate_count": 8,
        "latest_issued_at": "2026-04-15",
        "latest_expiry": "2026-07-14"
      },
      {
        "issuer": "C=US, O=DigiCert Inc, CN=DigiCert TLS RSA SHA256 2020 CA1",
        "certificate_count": 8,
        "latest_issued_at": "2023-01-13",
        "latest_expiry": "2024-02-13"
      },
      {
        "issuer": "C=GB, O=Sectigo Limited, CN=Sectigo Public Server Authentication CA DV E36",
        "certificate_count": 7,
        "latest_issued_at": "2026-09-24",
        "latest_expiry": "2026-12-21"
      },
      {
        "issuer": "C=GB, O=Sectigo Limited, CN=Sectigo Public Server Authentication CA OV R36",
        "certificate_count": 6,
        "latest_issued_at": "2025-12-02",
        "latest_expiry": "2026-12-02"
      },
      {
        "issuer": "C=US, O=DigiCert Inc, CN=DigiCert SHA2 Secure Server CA",
        "certificate_count": 5,
        "latest_issued_at": "2018-11-28",
        "latest_expiry": "2020-12-02"
      },
      {
        "issuer": "C=US, O=DigiCert Inc, CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1",
        "certificate_count": 4,
        "latest_issued_at": "2025-01-14",
        "latest_expiry": "2026-02-14"
      },
      {
        "issuer": "C=US, O=\"thawte, Inc.\", CN=thawte SSL CA - G2",
        "certificate_count": 3,
        "latest_issued_at": "2016-07-14",
        "latest_expiry": "2018-07-14"
      },
      {
        "issuer": "C=GB, ST=Greater Manchester, L=Salford, O=Sectigo Limited, CN=Sectigo ECC Organization Validation Secure Server CA",
        "certificate_count": 2,
        "latest_issued_at": "2025-02-07",
        "latest_expiry": "2026-03-10"
      }
    ],
    "verdict": "fail",
    "points": 12,
    "message": "Latest CT-log certificate expires in 2 days."
  },
  "issues": [
    {
      "code": "TLS_EXPIRING_CRITICAL",
      "severity": "high",
      "category": "tls",
      "title": "Certificate expires within 7 days",
      "detail": "The certificate with the latest not_after expires 2 days after the reference date (issuer C=US, O=SSL Corporation, CN=Cloudflare TLS Issuing ECC CA 3).",
      "remediation": "Renew and deploy the certificate now; verify automated renewal.",
      "points": 12
    },
    {
      "code": "CAA_MISSING",
      "severity": "medium",
      "category": "dns_security",
      "title": "No CAA record",
      "detail": "The domain has no Certification Authority Authorization record, so any public CA may issue certificates for it.",
      "remediation": "Publish a CAA record, e.g. `0 issue \"letsencrypt.org\"` (plus your CA) and optionally `0 iodef \"mailto:security@<domain>\"`.",
      "points": 8
    }
  ],
  "remediation_steps": [
    "[HIGH] Renew and deploy the certificate now; verify automated renewal.",
    "[MEDIUM] Publish a CAA record, e.g. `0 issue \"letsencrypt.org\"` (plus your CA) and optionally `0 iodef \"mailto:security@<domain>\"`."
  ]
}
```

## 5. GET /v1/domain-audit?domain=google.com&include_tls=false — big-domain snapshot

```bash
curl -s "$BASE_URL/v1/domain-audit?domain=google.com&include_tls=false"
```

```json
{
  "domain": "google.com",
  "as_of": "2026-12-23",
  "trust_risk_score": 17,
  "risk_band": "minimal",
  "component_points": {
    "email_auth": 5,
    "dns_security": 12,
    "registration": 0,
    "tls": 0
  },
  "email_auth_brief": {
    "status": "strong",
    "grade": "B",
    "points": 5,
    "spf_policy": "soft",
    "spf_record": "v=spf1 include:_spf.google.com ~all",
    "dmarc": "v=DMARC1; p=reject; rua=mailto:mailauth-reports@google.com",
    "mx": {
      "found": true,
      "count": 1,
      "records": [
        {
          "priority": 10,
          "host": "smtp.google.com"
        }
      ],
      "null_mx": false,
      "verdict": "pass",
      "points": 0,
      "message": "1 MX record(s) published."
    },
    "bimi": {
      "found": true,
      "record": "v=BIMI1; l=; a=; lps=googlewallet-noreply-bimi",
      "valid": false,
      "selector": "default._bimi",
      "logo_url": null,
      "authority_url": null,
      "verdict": "invalid",
      "points": 0,
      "message": "BIMI record is present but invalid (needs v=BIMI1 and an l= or a= value)."
    }
  },
  "dns_security": {
    "status": "weak",
    "points": 12,
    "max_points": 20,
    "caa": {
      "found": true,
      "records": [
        "0 issue \"pki.goog\""
      ],
      "issue": [
        "pki.goog"
      ],
      "issuewild": [],
      "iodef": [],
      "verdict": "pass",
      "points": 0,
      "message": "CAA restricts issuance to: pki.goog."
    },
    "dnssec": {
      "status": "unsigned",
      "signed": false,
      "ds_record_count": 0,
      "verdict": "fail",
      "points": 12,
      "message": "DNSSEC delegation is not signed."
    }
  },
  "registration": {
    "status": "registered",
    "domain": "GOOGLE.COM",
    "registrar": "MarkMonitor Inc.",
    "created_at": "1997-09-15T04:00:00Z",
    "updated_at": "2019-09-09T15:39:04Z",
    "expires_at": "2028-09-14T04:00:00Z",
    "days_until_expiry": 631,
    "expiry_urgency": "ok",
    "status_codes": [
      "client delete prohibited",
      "client transfer prohibited",
      "client update prohibited",
      "server delete prohibited",
      "server transfer prohibited",
      "server update prohibited"
    ],
    "transfer_lock": true,
    "delete_lock": true,
    "dnssec_delegation_signed": false,
    "verdict": "pass",
    "points": 0,
    "message": "Registered via registrar; expiry 631 days away; transfer lock present."
  },
  "issues": [
    {
      "code": "DNSSEC_UNSIGNED",
      "severity": "medium",
      "category": "dns_security",
      "title": "DNSSEC not enabled",
      "detail": "RDAP reports secureDNS.delegationSigned=false — DNS answers for this domain are not cryptographically protected against cache poisoning.",
      "remediation": "Enable DNSSEC at your DNS hosting provider and publish the DS record with your registrar.",
      "points": 12
    },
    {
      "code": "SPF_SOFTFAIL_ALL",
      "severity": "low",
      "category": "email_auth",
      "title": "SPF ends in ~all (softfail)",
      "detail": "`~all` marks unmatched senders as softfail. It is acceptable for rollout but weaker than `-all` for enforcement.",
      "remediation": "Once every legitimate sender is listed, tighten `~all` to `-all`.",
      "points": 5
    }
  ],
  "remediation_steps": [
    "[MEDIUM] Enable DNSSEC at your DNS hosting provider and publish the DS record with your registrar.",
    "[LOW] Once every legitimate sender is listed, tighten `~all` to `-all`."
  ]
}
```

## 6. GET /v1/batch-audit?domains=github.com,google.com,example.com&include_tls=false

```bash
curl -s "$BASE_URL/v1/batch-audit?domains=github.com,google.com,example.com&include_tls=false"
```

CI decision + summary:

```json
{
  "ci_should_fail": false,
  "ci_exit_code": 0,
  "ci_reasons": [],
  "ci_gate": {
    "fail_on_bands": [
      "critical",
      "high"
    ],
    "fail_on_score": 80,
    "fail_on_unresolved": false,
    "fail_on_invalid": true,
    "include_tls": false
  },
  "summary": {
    "requested": 3,
    "unique_domains": 3,
    "audited": 3,
    "invalid_count": 0,
    "duplicates_removed": 0,
    "band_counts": {
      "critical": 0,
      "high": 0,
      "medium": 0,
      "low": 1,
      "minimal": 2,
      "unknown": 0
    },
    "max_score": 21,
    "mean_score": 15.67,
    "worst_domain": "github.com",
    "domains_needing_attention": [],
    "clean_domains": [
      "google.com",
      "example.com"
    ]
  },
  "invalid_domains": []
}
```

Risk-ranked items (table):

| domain | score | band | email_grade | spf | dmarc | dnssec | caa | days_to_expiry | tls |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| github.com | 21 | low | B | soft | quarantine | unsigned | True | 656 | skipped |
| google.com | 17 | minimal | B | soft | reject | unsigned | True | 631 | skipped |
| example.com | 9 | minimal | A | strict | reject | signed | False | 233 | skipped |

Full first item:

```json
{
  "domain": "github.com",
  "domain_exists": true,
  "trust_risk_score": 21,
  "risk_band": "low",
  "score_breakdown": {
    "email_auth": 9,
    "dns_security": 12,
    "registration": 0,
    "tls": 0
  },
  "email_auth_status": "partial",
  "email_auth_grade": "B",
  "spf_policy": "soft",
  "dmarc_policy": "quarantine",
  "dnssec_status": "unsigned",
  "caa_found": true,
  "registration_status": "registered",
  "expires_at": "2028-10-09T18:20:50Z",
  "days_until_expiry": 656,
  "tls_status": "skipped",
  "issue_count": 3,
  "top_issues": [
    {
      "code": "DNSSEC_UNSIGNED",
      "severity": "medium",
      "title": "DNSSEC not enabled",
      "points": 12
    },
    {
      "code": "SPF_SOFTFAIL_ALL",
      "severity": "low",
      "title": "SPF ends in ~all (softfail)",
      "points": 5
    },
    {
      "code": "DMARC_POLICY_QUARANTINE",
      "severity": "low",
      "title": "DMARC policy is quarantine (not reject)",
      "points": 4
    }
  ],
  "remediation_steps": [
    "[MEDIUM] Enable DNSSEC at your DNS hosting provider and publish the DS record with your registrar.",
    "[LOW] Once every legitimate sender is listed, tighten `~all` to `-all`.",
    "[LOW] After monitoring reports are clean, raise the policy to `p=reject`."
  ]
}
```

CI gate with an invalid entry (`domains=github.com,127.0.0.1`) — gate fails, valid domain still audited:

```json
{
  "ci_should_fail": true,
  "ci_exit_code": 1,
  "ci_reasons": [
    "invalid_domain:127.0.0.1"
  ],
  "invalid_domains": [
    {
      "input": "127.0.0.1",
      "error": "IP addresses are not allowed — provide a public domain name (e.g. example.com)."
    }
  ],
  "summary": {
    "requested": 2,
    "unique_domains": 2,
    "audited": 1,
    "invalid_count": 1,
    "duplicates_removed": 0,
    "band_counts": {
      "critical": 0,
      "high": 0,
      "medium": 0,
      "low": 1,
      "minimal": 0,
      "unknown": 0
    },
    "max_score": 21,
    "mean_score": 21.0,
    "worst_domain": "github.com",
    "domains_needing_attention": [],
    "clean_domains": []
  }
}
```

## 7. GET /v1/email-auth-check?domain=github.com — fast DNS-only path

```bash
curl -s "$BASE_URL/v1/email-auth-check?domain=github.com"
```

```json
{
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
    "max_points": 45,
    "spf": {
      "found": true,
      "record": "v=spf1 ip4:192.30.252.0/22 ip4:172.170.10.240/28 ip4:40.78.162.192/28 ip4:172.170.3.48/28 include:spf.protection.outlook.com include:_netblocks.google.com include:_netblocks2.google.com include:mail.zendesk.com include:_spf.salesforce.com include:servers.mcsv.net include:mktomail.com include:sendgrid.net ip4:62.253.227.114 ip4:166.78.69.169 ip4:166.78.69.170 ip4:166.78.71.131 ~all",
      "record_count": 1,
      "valid": true,
      "qualifier": "~",
      "all_mechanism": "~all",
      "policy_strength": "soft",
      "includes": [
        "spf.protection.outlook.com",
        "_netblocks.google.com",
        "_netblocks2.google.com",
        "mail.zendesk.com",
        "_spf.salesforce.com",
        "servers.mcsv.net",
        "mktomail.com",
        "sendgrid.net"
      ],
      "lookup_count_estimate": 8,
      "verdict": "warn",
      "points": 5,
      "message": "SPF ends in ~all (softfail) — unmatched mail is marked, not rejected."
    },
    "dmarc": {
      "found": true,
      "record": "v=DMARC1; p=quarantine; sp=reject; pct=100; rua=mailto:dmarc@github.com; ruf=mailto:dmarc@github.com; fo=1",
      "record_count": 1,
      "valid": true,
      "policy": "quarantine",
      "subdomain_policy": "reject",
      "pct": 100,
      "rua": [
        "mailto:dmarc@github.com"
      ],
      "ruf": [
        "mailto:dmarc@github.com"
      ],
      "enforced": true,
      "verdict": "warn",
      "points": 4,
      "message": "DMARC p=quarantine — failing mail is quarantined."
    },
    "mx": {
      "found": true,
      "count": 1,
      "records": [
        {
          "priority": 0,
          "host": "github-com.mail.protection.outlook.com"
        }
      ],
      "null_mx": false,
      "verdict": "pass",
      "points": 0,
      "message": "1 MX record(s) published."
    },
    "bimi": {
      "found": false,
      "record": null,
      "valid": false,
      "selector": null,
      "logo_url": null,
      "authority_url": null,
      "verdict": "absent",
      "points": 0,
      "message": "No BIMI record (optional — does not affect spoofing protection)."
    },
    "recommendations": [
      "Tighten SPF from `~all` to `-all` once senders are verified.",
      "Raise DMARC from `p=quarantine` to `p=reject`.",
      "Optional: publish a BIMI record (`default._bimi.<domain>`) once DMARC is enforced."
    ]
  },
  "issues": [
    {
      "code": "SPF_SOFTFAIL_ALL",
      "severity": "low",
      "category": "email_auth",
      "title": "SPF ends in ~all (softfail)",
      "detail": "`~all` marks unmatched senders as softfail. It is acceptable for rollout but weaker than `-all` for enforcement.",
      "remediation": "Once every legitimate sender is listed, tighten `~all` to `-all`.",
      "points": 5
    },
    {
      "code": "DMARC_POLICY_QUARANTINE",
      "severity": "low",
      "category": "email_auth",
      "title": "DMARC policy is quarantine (not reject)",
      "detail": "`p=quarantine` quarantines failing mail instead of rejecting it outright.",
      "remediation": "After monitoring reports are clean, raise the policy to `p=reject`.",
      "points": 4
    }
  ],
  "remediation_steps": [
    "[LOW] Once every legitimate sender is listed, tighten `~all` to `-all`.",
    "[LOW] After monitoring reports are clean, raise the policy to `p=reject`."
  ],
  "evidence": {
    "sources": [
      "dns.google (DNS-over-HTTPS)"
    ],
    "dns_queries": [
      {
        "name": "github.com",
        "type": "TXT",
        "dns_status": 0,
        "answer_count": 24
      },
      {
        "name": "_dmarc.github.com",
        "type": "TXT",
        "dns_status": 0,
        "answer_count": 1
      },
      {
        "name": "_bimi.github.com",
        "type": "TXT",
        "dns_status": 0,
        "answer_count": 0
      },
      {
        "name": "default._bimi.github.com",
        "type": "TXT",
        "dns_status": 0,
        "answer_count": 0
      },
      {
        "name": "github.com",
        "type": "MX",
        "dns_status": 0,
        "answer_count": 1
      }
    ],
    "lookup_errors": []
  }
}
```

`GET /v1/email-auth-check?domain=example.com` — clean pass (grade A):

```json
{
  "domain": "example.com",
  "email_spoofing_risk_score": 0,
  "email_spoofing_risk": "low",
  "email_auth_grade": "A",
  "email_auth_status": "protected",
  "points": 0,
  "issues": []
}
```

## 8. Error responses (HTTP 422 — SSRF guard / validation)

`GET /v1/domain-audit?domain=127.0.0.1` — IP literal rejected → **422**:

```json
{
  "detail": "IP addresses are not allowed — provide a public domain name (e.g. example.com)."
}
```

`GET /v1/domain-audit?domain=localhost` — local host rejected → **422**:

```json
{
  "detail": "domain must be a fully qualified public domain with a dot (e.g. example.com); single-label names are not allowed."
}
```

`GET /v1/domain-audit?domain=http://example.com` — URL rejected → **422**:

```json
{
  "detail": "domain must be a bare public domain name without scheme, port, path, userinfo or wildcard."
}
```

`GET /v1/domain-audit?domain=metadata.google.internal` — internal host rejected → **422**:

```json
{
  "detail": "domain resolves to a reserved/local/internal namespace; internal hosts and localhost are not allowed."
}
```

`GET /v1/batch-audit` with 21 domains — over the max of 20 → **422**:

```json
{
  "detail": "at most 20 domains per batch request (received 21 unique)."
}
```

Validation failures return HTTP **422** (`detail` string or Pydantic error list); when `RAPIDAPI_PROXY_SECRET` is configured, a missing/invalid `X-RapidAPI-Proxy-Secret` returns **401**. Upstream DNS/RDAP/crt.sh failures do **not** fail the audit — they are isolated per source and reported in `evidence.lookup_errors` (crt.sh → `tls_summary.status: unavailable`; RDAP → `registration.status: unavailable` + `dns_security.dnssec.status: unavailable`).

## 9. Reproduce

```bash
cd monetization_2500/rapidapi-11-domain-trust-radar
python3 -m pytest -q                  # mocked + live tests
python3 -m pytest -q -m 'not live'    # mocked only (offline)
uvicorn app.main:app --reload --port 8000
curl -s http://127.0.0.1:8000/health
curl -s "http://127.0.0.1:8000/v1/domain-audit?domain=github.com"
curl -s "http://127.0.0.1:8000/v1/batch-audit?domains=github.com,example.com"
curl -s "http://127.0.0.1:8000/v1/email-auth-check?domain=github.com"
python3 scripts/build_docs.py        # docs/openapi.json + docs/SAMPLE_OUTPUT.md 재생성
```
