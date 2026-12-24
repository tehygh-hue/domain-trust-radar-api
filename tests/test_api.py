"""pytest suite for the Domain & Email Trust Posture Audit API.

- Mocked tests replay real responses captured in tests/fixtures/ (dns.google, rdap.org,
  crt.sh) plus synthetic domains for boundary and failure-isolation checks. No network
  is needed when running ``-m 'not live'``.
- Live tests (marked ``live``) hit the real dns.google / rdap.org / crt.sh sources.
"""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path
from typing import Any, Callable

import httpx
import pytest
from fastapi.testclient import TestClient

from app import audit as A
from app.main import API_NAME, app, get_source_client
from app.sources import SourceClient, SourceError, TTLCache, clear_cache

FIX = Path(__file__).parent / "fixtures"
AS_OF = "2026-12-23"
TODAY = date(2026, 12, 23)
DOMAIN_FIXTURES = {"github.com": "github", "google.com": "google", "example.com": "example"}


def fixture(name: str) -> Any:
    return json.loads((FIX / f"{name}.json").read_text(encoding="utf-8"))


def fake_tls_probe(domain: str) -> dict[str, Any]:
    """Deterministic direct-TLS fallback probe for mocked audits (no network)."""
    if domain == "google.com":
        return {
            "not_after": "2027-02-22",
            "issuer": "Google Trust Services",
            "common_name": "google.com",
            "source": "live_tls_handshake",
        }
    raise SourceError(f"mock live TLS handshake unavailable for {domain}")


# --------------------------------------------------------------------------- #
# mock routers
# --------------------------------------------------------------------------- #
def doh(status: int = 0, answers: list[tuple[int, str]] | None = None) -> dict[str, Any]:
    body: dict[str, Any] = {"Status": status}
    if answers:
        body["Answer"] = [{"name": "x.", "type": t, "TTL": 300, "data": d} for t, d in answers]
    return body


class Recorder:
    """httpx.MockTransport handler that replays captured fixtures and records requests."""

    def __init__(self, overrides: list[tuple[Callable[[httpx.Request], bool], Any]] | None = None) -> None:
        self.urls: list[str] = []
        self.overrides = overrides or []
        self.domains = dict(DOMAIN_FIXTURES)

    def __call__(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        self.urls.append(url)
        for pred, resp in self.overrides:
            if pred(request):
                return resp() if callable(resp) else resp

        host = request.url.host
        if host == "dns.google":
            name = request.url.params.get("name", "")
            rtype = request.url.params.get("type", "")
            slug = self._slug_for_name(name)
            if slug is not None:
                data = fixture(f"dns_{slug}")
                key = f"{name}|{rtype}"
                if key in data:
                    return httpx.Response(200, json=data[key])
            return httpx.Response(200, json={"Status": 3})
        if host == "rdap.org":
            domain = request.url.path.rsplit("/", 1)[-1]
            slug = self.domains.get(domain)
            if slug is not None:
                return httpx.Response(200, json=fixture(f"rdap_{slug}"))
            return httpx.Response(404, json={"errorCode": 404, "title": "Not Found"})
        if host == "crt.sh":
            q = request.url.params.get("q", "")
            domain = q.replace("%.", "").lstrip("%.")
            slug = self.domains.get(domain)
            if slug is not None:
                return httpx.Response(200, json=fixture(f"crt_{slug}"))
            return httpx.Response(404, text="not found")
        return httpx.Response(404)

    def _slug_for_name(self, name: str) -> str | None:
        for dom, slug in self.domains.items():
            if name == dom or name.endswith("." + dom):
                return slug
        return None


def rdap_object(
    domain: str,
    *,
    expires: str,
    created: str = "2000-01-01T00:00:00Z",
    status: tuple[str, ...] = ("client transfer prohibited",),
    signed: bool | None = True,
    registrar: str | None = "Demo Registrar LLC",
) -> dict[str, Any]:
    obj: dict[str, Any] = {
        "ldhName": domain.upper(),
        "status": list(status),
        "events": [
            {"eventAction": "registration", "eventDate": created},
            {"eventAction": "expiration", "eventDate": expires},
        ],
        "entities": [
            {
                "roles": ["registrar"],
                "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", registrar]]],
            }
        ],
    }
    if signed is not None:
        obj["secureDNS"] = {"delegationSigned": signed}
    return obj


def crt_rows(rows: list[tuple[str, str, str]]) -> list[dict[str, Any]]:
    return [
        {
            "issuer_name": issuer,
            "common_name": f"cn{i}",
            "name_value": f"cn{i}",
            "not_before": nb,
            "not_after": na,
            "serial_number": f"{i:04d}",
        }
        for i, (nb, na, issuer) in enumerate(rows)
    ]


class SyntheticDomain:
    """Configurable mock domain for boundary and failure-isolation tests."""

    def __init__(
        self,
        domain: str,
        *,
        txt: list[str] | None = None,
        dmarc: str | None = None,
        mx: list[str] | None = None,
        bimi: str | None = None,
        default_bimi: str | None = None,
        caa: list[str] | None = None,
        a: list[str] | None = None,
        aaaa: list[str] | None = None,
        ns: list[str] | None = None,
        nxdomain: bool = False,
        rdap: dict[str, Any] | None = None,
        rdap_status: int = 200,
        crt: list[dict[str, Any]] | None = None,
        crt_status: int = 200,
    ) -> None:
        self.domain = domain
        self.txt = txt if txt is not None else []
        self.dmarc = dmarc
        self.mx = mx
        self.bimi = bimi
        self.default_bimi = default_bimi
        self.caa = caa if caa is not None else []
        self.a = a if a is not None else ["93.184.216.34"]
        self.aaaa = aaaa if aaaa is not None else []
        self.ns = ns if ns is not None else ["ns1.demo.net"]
        self.nxdomain = nxdomain
        self.rdap = rdap
        self.rdap_status = rdap_status
        self.crt = crt if crt is not None else []
        self.crt_status = crt_status
        self.urls: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.urls.append(str(request.url))
        host = request.url.host
        if host == "dns.google":
            if self.nxdomain:
                return httpx.Response(200, json={"Status": 3})
            name = request.url.params.get("name", "")
            rtype = request.url.params.get("type", "")
            if name == self.domain:
                if rtype == "A":
                    return httpx.Response(200, json=doh(0, [(1, x) for x in self.a]))
                if rtype == "AAAA":
                    return httpx.Response(200, json=doh(0, [(28, x) for x in self.aaaa]))
                if rtype == "MX":
                    return httpx.Response(200, json=doh(0, [(15, x) for x in self.mx]))
                if rtype == "TXT":
                    return httpx.Response(200, json=doh(0, [(16, x) for x in self.txt]))
                if rtype == "CAA":
                    return httpx.Response(200, json=doh(0, [(257, x) for x in self.caa]))
                if rtype == "NS":
                    return httpx.Response(200, json=doh(0, [(2, x) for x in self.ns]))
            if name == f"_dmarc.{self.domain}" and rtype == "TXT":
                return httpx.Response(200, json=doh(0, [(16, self.dmarc)] if self.dmarc else []))
            if name == f"_bimi.{self.domain}" and rtype == "TXT":
                return httpx.Response(200, json=doh(0, [(16, self.bimi)] if self.bimi else []))
            if name == f"default._bimi.{self.domain}" and rtype == "TXT":
                return httpx.Response(200, json=doh(0, [(16, self.default_bimi)] if self.default_bimi else []))
            return httpx.Response(200, json=doh(0, []))
        if host == "rdap.org":
            if self.rdap_status == 404:
                return httpx.Response(404, json={"errorCode": 404})
            if self.rdap_status != 200:
                return httpx.Response(self.rdap_status, text="upstream error")
            return httpx.Response(200, json=self.rdap or rdap_object(self.domain, expires="2030-01-01T00:00:00Z"))
        if host == "crt.sh":
            if self.crt_status != 200:
                return httpx.Response(self.crt_status, text="upstream error")
            return httpx.Response(200, json=self.crt)
        return httpx.Response(404)


class MultiRouter:
    """Route by domain to several synthetic handlers; unknown hosts 404."""

    def __init__(self, *handlers: SyntheticDomain) -> None:
        self.handlers = {h.domain: h for h in handlers}

    def __call__(self, request: httpx.Request) -> httpx.Response:
        host = request.url.host
        if host == "dns.google":
            name = request.url.params.get("name", "")
            for dom, h in self.handlers.items():
                if name == dom or name.endswith("." + dom):
                    return h(request)
            return httpx.Response(200, json={"Status": 3})
        if host == "rdap.org":
            domain = request.url.path.rsplit("/", 1)[-1]
            h = self.handlers.get(domain)
            if h:
                return h(request)
            return httpx.Response(404, json={"errorCode": 404})
        if host == "crt.sh":
            q = request.url.params.get("q", "")
            domain = q.replace("%.", "").lstrip("%.")
            h = self.handlers.get(domain)
            if h:
                return h(request)
            return httpx.Response(404, text="not found")
        return httpx.Response(404)


# --------------------------------------------------------------------------- #
# pytest fixtures
# --------------------------------------------------------------------------- #
@pytest.fixture
def client_factory():
    clients: list[TestClient] = []

    def _make(handler: Callable[[httpx.Request], httpx.Response]) -> TestClient:
        def override():
            http = httpx.Client(transport=httpx.MockTransport(handler), timeout=10.0, follow_redirects=True)
            try:
                yield SourceClient(http, cache=TTLCache(), tls_probe=fake_tls_probe)
            finally:
                http.close()

        app.dependency_overrides[get_source_client] = override
        client = TestClient(app)
        clients.append(client)
        return client

    yield _make
    app.dependency_overrides.clear()


@pytest.fixture
def api(client_factory) -> TestClient:
    return client_factory(Recorder())


def _audit(client: TestClient, **params) -> dict[str, Any]:
    r = client.get("/v1/domain-audit", params={"as_of": AS_OF, **params})
    assert r.status_code == 200, r.text
    return r.json()


def _synth_client(client_factory, handler) -> TestClient:
    return client_factory(handler)


# --------------------------------------------------------------------------- #
# unit tests — domain validation / SSRF guard
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    "raw,expected",
    [
        ("github.com", "github.com"),
        ("  GitHub.COM  ", "github.com"),
        ("example.com.", "example.com"),
        ("sub.domain.example.co.uk", "sub.domain.example.co.uk"),
        ("a-b.c-d.io", "a-b.c-d.io"),
        ("xn--mnchen-3ya.de", "xn--mnchen-3ya.de"),
        ("münchen.de", "xn--mnchen-3ya.de"),
        ("1example.com", "1example.com"),
        ("example.xn--p1ai", "example.xn--p1ai"),
    ],
)
def test_normalize_valid_domains(raw, expected):
    assert A.normalize_domain(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        "localhost",
        "foo.localhost",
        "printer.local",
        "service.internal",
        "metadata.google.internal",
        "host.home.arpa",
        "box.lan",
        "pc.corp",
        "site.localdomain",
        "intranet",
        "example.test",
        "example.invalid",
        "abc.onion",
        "example.arpa",
        "127.0.0.1",
        "10.0.0.1",
        "192.168.1.1",
        "172.16.0.1",
        "169.254.169.254",
        "0.0.0.0",
        "::1",
        "[::1]",
        "2001:4860:4860::8888",
        "2130706433",
        "0x7f.0.0.1",
        "http://example.com",
        "https://example.com/",
        "example.com:443",
        "example.com/path",
        "example.com?x=1",
        "user@example.com",
        "*.example.com",
        "-bad.com",
        "bad-.com",
        "a..b.com",
        "a_b.com",
        "singlelabel",
        "example.123",
        "example.c",
        "." + "a" * 64 + ".com",
        ("a" * 60 + ".") * 5 + "com",
        "example .com",
    ],
)
def test_normalize_rejects_unsafe_or_invalid(raw):
    with pytest.raises(A.InputError):
        A.normalize_domain(raw)


def test_band_boundaries():
    assert A.band_for(100) == "critical"
    assert A.band_for(80) == "critical"
    assert A.band_for(79) == "high"
    assert A.band_for(60) == "high"
    assert A.band_for(59) == "medium"
    assert A.band_for(40) == "medium"
    assert A.band_for(39) == "low"
    assert A.band_for(20) == "low"
    assert A.band_for(19) == "minimal"
    assert A.band_for(0) == "minimal"


# --------------------------------------------------------------------------- #
# unit tests — SPF / DMARC / MX / BIMI evaluators
# --------------------------------------------------------------------------- #
def test_spf_strict_and_soft_and_neutral():
    strict, issues = A.evaluate_spf(["v=spf1 include:_spf.google.com -all"])
    assert strict["policy_strength"] == "strict" and strict["points"] == 0 and strict["verdict"] == "pass"
    assert strict["includes"] == ["_spf.google.com"] and strict["lookup_count_estimate"] == 1
    assert issues == []

    soft, issues = A.evaluate_spf(["v=spf1 include:_spf.google.com ~all"])
    assert soft["policy_strength"] == "soft" and soft["points"] == 5 and soft["verdict"] == "warn"
    assert [i["code"] for i in issues] == ["SPF_SOFTFAIL_ALL"]

    neutral, issues = A.evaluate_spf(["v=spf1 ?all"])
    assert neutral["policy_strength"] == "neutral" and neutral["points"] == 12
    assert [i["code"] for i in issues] == ["SPF_NEUTRAL_ALL"]


def test_spf_missing_multiple_permissive():
    missing, issues = A.evaluate_spf(["google-site-verification=abc"])
    assert missing["found"] is False and missing["points"] == 20 and missing["verdict"] == "fail"
    assert [i["code"] for i in issues] == ["SPF_MISSING"]

    multiple, issues = A.evaluate_spf(["v=spf1 -all", "v=spf1 include:x -all"])
    assert multiple["record_count"] == 2 and multiple["valid"] is False
    assert multiple["points"] == 18 and multiple["policy_strength"] == "multiple_records"
    assert [i["code"] for i in issues] == ["SPF_MULTIPLE_RECORDS"]

    for record in ("v=spf1 +all", "v=spf1 all", "v=spf1 ip4:1.2.3.4 +all"):
        permissive, issues = A.evaluate_spf([record])
        assert permissive["policy_strength"] == "permissive" and permissive["points"] == 20
        assert permissive["qualifier"] == "+"
        assert issues[0]["code"] == "SPF_PERMISSIVE_ALL"


def test_spf_no_all_and_lookup_limit():
    no_all, issues = A.evaluate_spf(["v=spf1 include:a.example include:b.example"])
    assert no_all["policy_strength"] == "incomplete" and no_all["points"] == 8
    assert [i["code"] for i in issues] == ["SPF_NO_ALL_MECHANISM"]

    many = " ".join(f"include:s{i}.example" for i in range(11)) + " -all"
    over, issues = A.evaluate_spf([f"v=spf1 {many}"])
    assert over["lookup_count_estimate"] == 11
    assert over["points"] == 4  # strict -all (0) + lookup limit bonus (4)
    codes = [i["code"] for i in issues]
    assert "SPF_LOOKUP_LIMIT_EXCEEDED" in codes
    over20, _ = A.evaluate_spf(["v=spf1 ~all " + " ".join(f"include:s{i}.example" for i in range(11))])
    assert over20["points"] == 9  # 5 + 4


def test_dmarc_variants():
    missing, issues = A.evaluate_dmarc(["v=spf1 -all"])
    assert missing["found"] is False and missing["points"] == 20 and missing["verdict"] == "fail"
    assert [i["code"] for i in issues] == ["DMARC_MISSING"]

    reject, issues = A.evaluate_dmarc(["v=DMARC1; p=reject; rua=mailto:a@example.com"])
    assert reject["policy"] == "reject" and reject["points"] == 0 and reject["verdict"] == "pass"
    assert reject["enforced"] is True and reject["rua"] == ["mailto:a@example.com"]
    assert issues == []

    quarantine, issues = A.evaluate_dmarc(["v=DMARC1; p=quarantine; sp=reject; rua=mailto:d@example.com"])
    assert quarantine["policy"] == "quarantine" and quarantine["subdomain_policy"] == "reject"
    assert quarantine["points"] == 4 and quarantine["enforced"] is True
    assert [i["code"] for i in issues] == ["DMARC_POLICY_QUARANTINE"]

    none, issues = A.evaluate_dmarc(["v=DMARC1; p=none; rua=mailto:d@example.com"])
    assert none["policy"] == "none" and none["points"] == 12 and none["enforced"] is False
    assert [i["code"] for i in issues] == ["DMARC_POLICY_NONE"]

    invalid, issues = A.evaluate_dmarc(["v=DMARC1; rua=mailto:d@example.com"])
    assert invalid["valid"] is False and invalid["points"] == 14
    assert [i["code"] for i in issues] == ["DMARC_INVALID"]

    multiple, issues = A.evaluate_dmarc(["v=DMARC1; p=reject", "v=DMARC1; p=none"])
    assert multiple["valid"] is False and multiple["points"] == 14
    assert [i["code"] for i in issues] == ["DMARC_MULTIPLE_RECORDS"]

    partial, issues = A.evaluate_dmarc(["v=DMARC1; p=quarantine; pct=50"])
    assert partial["pct"] == 50 and partial["points"] == 6 and partial["enforced"] is False
    codes = [i["code"] for i in issues]
    assert "DMARC_POLICY_QUARANTINE" in codes and "DMARC_PARTIAL_PCT" in codes

    partial_reject, _ = A.evaluate_dmarc(["v=DMARC1; p=reject; pct=10"])
    assert partial_reject["points"] == 2 and partial_reject["enforced"] is False

    bad_pct, _ = A.evaluate_dmarc(["v=DMARC1; p=reject; pct=abc"])
    assert bad_pct["pct"] is None and bad_pct["points"] == 0


def test_mx_null_and_missing():
    present, issues = A.evaluate_mx(doh(0, [(15, "10 smtp.google.com."), (15, "20 alt.example.com.")]))
    assert present["found"] is True and present["count"] == 2 and present["points"] == 0
    assert present["records"][0] == {"priority": 10, "host": "smtp.google.com"}
    assert issues == []

    null_mx, issues = A.evaluate_mx(doh(0, [(15, "0 .")]))
    assert null_mx["found"] is True and null_mx["null_mx"] is True and null_mx["points"] == 0

    missing, issues = A.evaluate_mx(doh(0, []))
    assert missing["found"] is False and missing["points"] == 5
    assert [i["code"] for i in issues] == ["MX_MISSING"]

    errored, issues = A.evaluate_mx(None)
    assert errored["points"] == 5 and errored["verdict"] == "warn"


def test_bimi_variants():
    absent = A.evaluate_bimi(["google-site-verification=x"], None)
    assert absent["verdict"] == "absent" and absent["points"] == 0

    valid = A.evaluate_bimi(["v=BIMI1; l=https://example.com/logo.svg; a=https://example.com/vmc.pem"], "default._bimi")
    assert valid["verdict"] == "pass" and valid["valid"] is True and valid["selector"] == "default._bimi"

    invalid = A.evaluate_bimi(["v=BIMI1; l=; a="], "default._bimi")
    assert invalid["verdict"] == "invalid" and invalid["valid"] is False and invalid["points"] == 0


def test_email_auth_grade_status_boundaries():
    block, issues, pts = A.evaluate_email_auth(
        ["v=spf1 -all"], ["v=DMARC1; p=reject"], [], None, doh(0, [])
    )
    # example-like: strict SPF 0 + DMARC reject 0 + missing MX 5 = 5
    assert pts == 5 and block["grade"] == "B" and block["status"] == "strong" and block["spoofing_risk"] == "moderate"
    assert block["recommendations"]  # MX hint

    block, issues, pts = A.evaluate_email_auth(
        ["v=spf1 -all"], ["v=DMARC1; p=reject"], [], None, doh(0, [(15, "0 .")])
    )
    assert pts == 0 and block["grade"] == "A" and block["status"] == "protected" and block["spoofing_risk"] == "low"
    # only the optional BIMI hint remains when everything else is perfect
    assert all("BIMI" in r for r in block["recommendations"])
    assert issues == []


# --------------------------------------------------------------------------- #
# unit tests — CAA / DNSSEC / registration / TLS evaluation
# --------------------------------------------------------------------------- #
def test_caa_variants():
    present, issues = A.evaluate_caa(doh(0, [(257, '0 issue "pki.goog"'), (257, '0 issuewild "letsencrypt.org"')]))
    assert present["found"] is True and present["verdict"] == "pass" and present["points"] == 0
    assert present["issue"] == ["pki.goog"] and present["issuewild"] == ["letsencrypt.org"]

    missing, issues = A.evaluate_caa(doh(0, []))
    assert missing["found"] is False and missing["points"] == 8 and missing["verdict"] == "fail"
    assert [i["code"] for i in issues] == ["CAA_MISSING"]

    no_issue, issues = A.evaluate_caa(doh(0, [(257, '0 iodef "mailto:sec@example.com"')]))
    assert no_issue["found"] is True and no_issue["points"] == 4 and no_issue["verdict"] == "warn"
    assert [i["code"] for i in issues] == ["CAA_NO_ISSUE_TAG"]

    wildcard_only, issues = A.evaluate_caa(doh(0, [(257, '0 issuewild "letsencrypt.org"')]))
    assert wildcard_only["points"] == 4 and [i["code"] for i in issues] == ["CAA_NO_ISSUE_TAG"]


def test_dnssec_variants():
    signed, issues, pts = A.evaluate_dnssec({"secureDNS": {"delegationSigned": True}}, "registered")
    assert signed["status"] == "signed" and signed["signed"] is True and pts == 0 and issues == []

    unsigned, issues, pts = A.evaluate_dnssec(
        {"secureDNS": {"delegationSigned": False, "dsData": []}}, "registered"
    )
    assert unsigned["status"] == "unsigned" and unsigned["signed"] is False and pts == 12
    assert [i["code"] for i in issues] == ["DNSSEC_UNSIGNED"]

    unavailable, issues, pts = A.evaluate_dnssec(None, "unavailable")
    assert unavailable["status"] == "unavailable" and pts == 0 and issues == []

    not_found, issues, pts = A.evaluate_dnssec(None, "not_found")
    assert not_found["status"] == "unavailable" and pts == 0

    missing_block, issues, pts = A.evaluate_dnssec({}, "registered")
    assert missing_block["status"] == "unavailable" and pts == 0


@pytest.mark.parametrize(
    "expires,expected_days,expected_urgency,expected_pts",
    [
        ("2026-12-22T00:00:00Z", -1, "expired", 14),
        ("2026-12-23T00:00:00Z", 0, "expired", 14),
        ("2026-12-24T00:00:00Z", 1, "critical", 13),
        ("2027-01-22T00:00:00Z", 30, "critical", 13),
        ("2027-01-23T00:00:00Z", 31, "soon", 11),
        ("2027-02-21T00:00:00Z", 60, "soon", 11),
        ("2027-02-22T00:00:00Z", 61, "watch", 8),
        ("2027-03-23T00:00:00Z", 90, "watch", 8),
        ("2027-03-24T00:00:00Z", 91, "approaching", 4),
        ("2027-06-21T00:00:00Z", 180, "approaching", 4),
        ("2027-06-22T00:00:00Z", 181, "ok", 1),
        ("2027-12-23T00:00:00Z", 365, "ok", 1),
        ("2027-12-24T00:00:00Z", 366, "ok", 0),
    ],
)
def test_registration_expiry_thresholds(expires, expected_days, expected_urgency, expected_pts):
    rdap = rdap_object("demo.com", expires=expires, status=("client transfer prohibited",), signed=True)
    reg, issues, pts = A.evaluate_registration(rdap, "registered", TODAY, True)
    assert reg["days_until_expiry"] == expected_days
    assert reg["expiry_urgency"] == expected_urgency
    assert reg["transfer_lock"] is True
    assert reg["points"] == expected_pts == pts


def test_registration_lock_missing_and_pending_delete():
    rdap = rdap_object("demo.com", expires="2030-01-01T00:00:00Z", status=("active",), signed=True)
    reg, issues, pts = A.evaluate_registration(rdap, "registered", TODAY, True)
    assert reg["transfer_lock"] is False and reg["points"] == 6 and reg["verdict"] == "warn"
    assert [i["code"] for i in issues] == ["TRANSFER_LOCK_MISSING"]

    rdap = rdap_object(
        "demo.com", expires="2030-01-01T00:00:00Z", status=("pending delete", "client transfer prohibited")
    )
    reg, issues, pts = A.evaluate_registration(rdap, "registered", TODAY, True)
    assert reg["points"] == 20 and reg["verdict"] == "fail"
    assert [i["code"] for i in issues] == ["REGISTRATION_PENDING_DELETE"]

    rdap = rdap_object("demo.com", expires="2030-01-01T00:00:00Z", status=("redemption period",))
    reg, issues, pts = A.evaluate_registration(rdap, "registered", TODAY, True)
    assert reg["points"] == 20 and "REGISTRATION_PENDING_DELETE" in [i["code"] for i in issues]


def test_registration_not_found_and_unavailable():
    reg, issues, pts = A.evaluate_registration(None, "not_found", TODAY, False)
    assert reg["status"] == "not_found" and pts == 20 and reg["verdict"] == "fail"
    assert [i["code"] for i in issues] == ["DOMAIN_NOT_FOUND"]

    reg, issues, pts = A.evaluate_registration(None, "unavailable", TODAY, None)
    assert reg["status"] == "unavailable" and pts == 0 and reg["verdict"] == "unknown"
    assert [i["code"] for i in issues] == ["RDAP_UNAVAILABLE"]

    reg, issues, pts = A.evaluate_registration(
        rdap_object("demo.com", expires="2030-01-01T00:00:00Z"), "registered", TODAY, True
    )
    assert reg["registrar"] == "Demo Registrar LLC" and reg["dnssec_delegation_signed"] is True


def test_tls_expiry_thresholds():
    cases = [
        ("2026-12-22T00:00:00", -1, "expired", 15, "TLS_EXPIRED"),
        ("2026-12-23T00:00:00", 0, "expired", 15, "TLS_EXPIRED"),
        ("2026-12-24T00:00:00", 1, "expiring_critical", 12, "TLS_EXPIRING_CRITICAL"),
        ("2026-12-30T00:00:00", 7, "expiring_critical", 12, "TLS_EXPIRING_CRITICAL"),
        ("2026-12-31T00:00:00", 8, "expiring_soon", 9, "TLS_EXPIRING_SOON"),
        ("2027-01-06T00:00:00", 14, "expiring_soon", 9, "TLS_EXPIRING_SOON"),
        ("2027-01-07T00:00:00", 15, "expiring_watch", 5, "TLS_EXPIRING_WATCH"),
        ("2027-01-22T00:00:00", 30, "expiring_watch", 5, "TLS_EXPIRING_WATCH"),
        ("2027-01-23T00:00:00", 31, "ok", 0, None),
    ]
    for na, expected_days, status, pts, code in cases:
        # Expiry thresholds are evaluated from the live certificate (or the newest unexpired CT entry).
        # An expired CT-only row is stale data -> unavailable, not TLS_EXPIRED (tested separately).
        tls, issues, p = A.evaluate_tls(
            [], TODAY, True, None, live_cert={"not_after": na[:10], "issuer": "CA X", "common_name": "example.com"}
        )
        assert tls["days_until_expiry"] == expected_days, na
        assert tls["status"] == status and tls["points"] == pts == p
        assert tls["source"] == "live_tls_handshake"
        if code:
            assert code in [i["code"] for i in issues]
        else:
            assert issues == []


def test_tls_latest_issued_beats_outlier_furthest_expiry():
    rows = crt_rows(
        [
            ("2020-01-01T00:00:00", "2033-01-01T00:00:00", "Outlier CA"),  # old 13-year outlier
            ("2026-10-01T00:00:00", "2027-01-04T00:00:00", "Recent CA"),   # 12 days left
            ("2024-01-01T00:00:00", "2025-01-01T00:00:00", "Old CA"),
        ]
    )
    tls, issues, pts = A.evaluate_tls(rows, TODAY, True, None)
    assert tls["latest_issuer"] == "Recent CA"
    assert tls["latest_expiry"] == "2027-01-04"
    assert tls["furthest_expiry"] == "2033-01-01"
    assert tls["days_until_expiry"] == 12 and tls["status"] == "expiring_soon" and pts == 9
    assert tls["latest_issued_at"] == "2026-10-01"
    assert [i["code"] for i in issues] == ["TLS_EXPIRING_SOON"]
    assert tls["unique_issuer_count"] == 3 and tls["certificate_count"] == 3
    assert tls["issuers"][0]["issuer"] in ("Outlier CA", "Recent CA", "Old CA")


def test_tls_no_certificates_unavailable_skipped():
    empty, issues, pts = A.evaluate_tls([], TODAY, True, None)
    assert empty["status"] == "no_certificates" and pts == 8
    assert [i["code"] for i in issues] == ["TLS_NO_CERTIFICATES"]

    unavailable, issues, pts = A.evaluate_tls(None, TODAY, True, "crt.sh request timed out: timeout after 15.0s")
    assert unavailable["status"] == "unavailable" and pts == 0 and unavailable["verdict"] == "unknown"
    assert [i["code"] for i in issues] == ["TLS_UNAVAILABLE"]
    assert "timed out" in unavailable["message"]

    skipped, issues, pts = A.evaluate_tls(None, TODAY, False, None)
    assert skipped["status"] == "skipped" and skipped["checked"] is False and pts == 0 and issues == []

    unparseable, issues, pts = A.evaluate_tls([{"not_after": "garbage"}], TODAY, True, None)
    assert unparseable["status"] == "unavailable" and pts == 0


# --------------------------------------------------------------------------- #
# reviewer-note regression tests (2026-12-24): SPF +, DMARC inheritance, RDAP, TLS
# --------------------------------------------------------------------------- #
def test_registrable_domain_extraction():
    assert A.registrable_domain("mail.google.com") == "google.com"
    assert A.registrable_domain("docs.github.com") == "github.com"
    assert A.registrable_domain("github.com") == "github.com"
    assert A.registrable_domain("a.b.example.co.uk") == "example.co.uk"
    assert A.registrable_domain("spiegel.de") == "spiegel.de"
    assert A.registrable_domain("vercel.io") == "vercel.io"


def test_spf_plus_qualifier_include_parsing():
    bbc = "v=spf1 +include:spf.sis.bbc.co.uk +include:spf.messagelabs.com -all"
    bl, issues = A.evaluate_spf([bbc])
    assert bl["includes"] == ["spf.sis.bbc.co.uk", "spf.messagelabs.com"]
    assert bl["lookup_count_estimate"] == 2
    assert bl["points"] == 0 and bl["verdict"] == "pass" and bl["policy_strength"] == "strict"
    assert issues == []

    many = "v=spf1 " + " ".join(f"+include:s{i}.example" for i in range(11)) + " -all"
    bl2, iss2 = A.evaluate_spf([many])
    assert bl2["includes"][0] == "s0.example"
    assert bl2["lookup_count_estimate"] == 11
    assert "SPF_LOOKUP_LIMIT_EXCEEDED" in [i["code"] for i in iss2]
    assert bl2["points"] == 4


def test_tls_prefers_newest_unexpired_ct_entry_and_stale_ct_is_unavailable():
    rows = crt_rows(
        [
            ("2026-12-20T00:00:00", "2026-12-22T00:00:00", "Expired Later"),
            ("2026-12-01T00:00:00", "2027-01-01T00:00:00", "Unexpired Older"),
        ]
    )
    tls, issues, pts = A.evaluate_tls(rows, TODAY, True, None)
    assert tls["status"] == "expiring_soon" and tls["latest_issuer"] == "Unexpired Older"
    assert tls["days_until_expiry"] == 9 and tls["points"] == 9 and tls["source"] == "ct"

    tls2, iss2, pts2 = A.evaluate_tls(
        crt_rows([("2026-01-01T00:00:00", "2026-12-22T00:00:00", "Old")]), TODAY, True, None
    )
    assert tls2["status"] == "unavailable" and pts2 == 0 and tls2["verdict"] == "unknown"
    assert tls2["ct_data_partial"] is True and tls2["source"] is None
    assert [i["code"] for i in iss2] == ["TLS_UNAVAILABLE"]

    tls3, iss3, pts3 = A.evaluate_tls(
        crt_rows([("2026-01-01T00:00:00", "2026-12-22T00:00:00", "Old")]),
        TODAY,
        True,
        None,
        live_cert={"not_after": "2027-02-22", "issuer": "GTS"},
    )
    assert tls3["status"] == "ok" and tls3["source"] == "live_tls_handshake"
    assert tls3["latest_expiry"] == "2027-02-22" and pts3 == 0 and iss3 == []


def _subdomain_handler(apex: str, slug: str, sub: str):
    base = Recorder()
    dns_fix = fixture(f"dns_{slug}")
    sub_fqdn = f"{sub}.{apex}"

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "dns.google":
            name = request.url.params.get("name", "")
            rtype = request.url.params.get("type", "")
            if name == f"_dmarc.{sub_fqdn}":
                return httpx.Response(200, json={"Status": 3})
            if name == sub_fqdn and f"{apex}|{rtype}" in dns_fix:
                return httpx.Response(200, json=dns_fix[f"{apex}|{rtype}"])
            if name in (f"_bimi.{sub_fqdn}", f"default._bimi.{sub_fqdn}"):
                return httpx.Response(200, json={"Status": 3})
        return base(request)

    return handler


def test_email_auth_check_subdomain_dmarc_inherits_sp(client_factory):
    client = client_factory(_subdomain_handler("github.com", "github", "docs"))
    r = client.get("/v1/email-auth-check", params={"domain": "docs.github.com"})
    assert r.status_code == 200, r.text
    body = r.json()
    dm = body["email_auth"]["dmarc"]
    assert dm["inherited"] is True
    assert dm["inherited_from"] == "github.com"
    assert dm["policy_source"] == "sp"
    assert dm["policy"] == "reject" and dm["points"] == 0 and dm["verdict"] == "pass"
    assert dm["parent_policy"] == "quarantine" and dm["parent_subdomain_policy"] == "reject"
    assert "inherited from github.com" in dm["message"]
    assert "DMARC_MISSING" not in [i["code"] for i in body["issues"]]
    assert body["email_auth"]["grade"] != "F"
    assert body["email_spoofing_risk_score"] < 50
    assert body["email_spoofing_risk"] == body["email_auth"]["spoofing_risk"]
    assert any(q["name"] == "_dmarc.github.com" for q in body["evidence"]["dns_queries"])


def test_email_auth_check_subdomain_dmarc_inherits_p(client_factory):
    client = client_factory(_subdomain_handler("google.com", "google", "mail"))
    body = client.get("/v1/email-auth-check", params={"domain": "mail.google.com"}).json()
    dm = body["email_auth"]["dmarc"]
    assert dm["inherited"] is True and dm["inherited_from"] == "google.com"
    assert dm["policy_source"] == "p" and dm["policy"] == "reject" and dm["points"] == 0
    assert dm["verdict"] == "pass"
    assert body["email_auth"]["grade"] == "B"
    assert body["email_auth"]["status"] == "strong"
    assert "DMARC_MISSING" not in [i["code"] for i in body["issues"]]
    assert body["email_spoofing_risk"] == body["email_auth"]["spoofing_risk"]


def test_domain_audit_subdomain_inherits_dmarc_and_registrable_rdap(client_factory):
    client = client_factory(_subdomain_handler("github.com", "github", "docs"))
    body = _audit(client, domain="docs.github.com")
    dm = body["email_auth"]["dmarc"]
    assert dm["inherited"] is True and dm["inherited_from"] == "github.com"
    assert dm["policy_source"] == "sp" and dm["policy"] == "reject" and dm["points"] == 0
    # RDAP is queried for the registrable domain, not the subdomain
    reg = body["registration"]
    assert reg["status"] == "registered"
    assert reg["looked_up_domain"] == "github.com"
    assert reg["is_subdomain"] is True
    assert body["evidence"]["rdap_url"] == "https://rdap.org/domain/github.com"
    assert "DOMAIN_NOT_FOUND" not in [i["code"] for i in body["issues"]]


@pytest.mark.parametrize("dom", ["spiegel.de", "vercel.io"])
def test_registered_domain_without_rdap_tld_is_unavailable_not_not_found(client_factory, dom):
    handler = SyntheticDomain(dom, rdap_status=404, a=["1.2.3.4"], mx=[], crt=[])
    client = client_factory(handler)
    body = _audit(client, domain=dom)
    reg = body["registration"]
    assert reg["status"] == "unavailable"
    assert reg["points"] == 0 and reg["verdict"] == "unknown"
    assert reg["looked_up_domain"] == dom
    codes = [i["code"] for i in body["issues"]]
    assert "DOMAIN_NOT_FOUND" not in codes
    assert "RDAP_UNAVAILABLE" in codes


def test_crt_sh_failure_uses_live_tls_handshake(client_factory):
    rec = Recorder(overrides=[(lambda r: r.url.host == "crt.sh", httpx.Response(502, text="bad gateway"))])
    client = client_factory(rec)
    body = _audit(client, domain="google.com")
    tls = body["tls_summary"]
    assert tls["status"] == "ok" and tls["source"] == "live_tls_handshake"
    assert tls["latest_expiry"] == "2027-02-22" and tls["days_until_expiry"] == 61 and tls["points"] == 0
    assert body["evidence"]["tls_source"] == "live_tls_handshake"
    assert body["evidence"]["tls_handshake_requests"] == 1
    assert any(e["source"] == "crt.sh" for e in body["evidence"]["lookup_errors"])
    assert "TLS_UNAVAILABLE" not in [i["code"] for i in body["issues"]]
    assert body["trust_risk_score"] == 17


def test_batch_audit_google_not_tls_expired(api):
    r = api.get("/v1/batch-audit", params={"domains": "google.com", "as_of": AS_OF})
    assert r.status_code == 200, r.text
    item = r.json()["items"][0]
    assert item["tls_status"] == "ok"
    assert "TLS_EXPIRED" not in [i["code"] for i in item["top_issues"]]
    assert item["trust_risk_score"] == 17


def test_source_client_tls_certificate_cache_and_error():
    calls: list[str] = []

    def probe(domain: str) -> dict[str, Any]:
        calls.append(domain)
        return {"not_after": "2027-01-01", "issuer": "CA X", "common_name": domain}

    http = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(404)))
    try:
        sc = SourceClient(http, cache=TTLCache(), tls_probe=probe)
        a = sc.tls_certificate("example.com")
        b = sc.tls_certificate("example.com")
        assert a == b and calls == ["example.com"] and sc.tls_handshakes == 1

        def bad(domain: str) -> dict[str, Any]:
            raise SourceError("handshake boom")

        sc2 = SourceClient(http, cache=TTLCache(), tls_probe=bad)
        with pytest.raises(SourceError):
            sc2.tls_certificate("down.example")
    finally:
        http.close()


# --------------------------------------------------------------------------- #
# endpoint tests — /health, /, /openapi.json, proxy secret
# --------------------------------------------------------------------------- #
def test_health_and_index(api):
    r = api.get("/health")
    assert r.status_code == 200
    body = r.json()
    assert body == {"status": "ok", "service": API_NAME, "version": "1.0.0", "sources": body["sources"]}
    assert any("dns.google" in s for s in body["sources"])

    r = api.get("/")
    assert r.status_code == 200
    idx = r.json()
    assert idx["service"] == API_NAME
    assert idx["endpoints"] == [
        "GET /health",
        "GET /v1/domain-audit",
        "GET /v1/batch-audit",
        "GET /v1/email-auth-check",
    ]
    assert idx["scoring"]["formula"].startswith("trust_risk_score")
    assert idx["max_batch_domains"] == 20
    assert "disclaimer" in idx


def test_openapi_operation_ids(api):
    schema = api.get("/openapi.json").json()
    assert schema["openapi"].startswith("3.1")
    op_ids = set()
    for path, methods in schema["paths"].items():
        for method, spec in methods.items():
            if method in ("get", "post", "put", "delete"):
                op_ids.add(spec.get("operationId"))
    assert {"health_check", "service_index", "domain_trust_audit", "domain_trust_batch_audit", "domain_email_auth_check"} <= op_ids
    # parameter names
    def _qparams(path):
        params = schema["paths"][path]["get"]["parameters"]
        assert any(p["name"] == "X-RapidAPI-Proxy-Secret" and p["in"] == "header" for p in params)
        return {p["name"] for p in params if p["in"] == "query"}

    assert _qparams("/v1/domain-audit") == {"domain", "include_tls", "as_of"}
    assert _qparams("/v1/batch-audit") == {
        "domains",
        "include_tls",
        "fail_on_bands",
        "fail_on_score",
        "fail_on_unresolved",
        "fail_on_invalid",
        "as_of",
    }
    assert _qparams("/v1/email-auth-check") == {"domain"}


def test_openapi_response_examples(api):
    spec = api.get("/openapi.json").json()
    for path, methods in spec["paths"].items():
        for method, info in methods.items():
            if method not in ("get", "post"):
                continue
            content = info["responses"]["200"]["content"]["application/json"]
            assert "example" in content, (path, method)
            assert isinstance(content["example"], dict)
    ex = spec["paths"]["/v1/email-auth-check"]["get"]["responses"]["200"]["content"]["application/json"]["example"]
    assert ex["domain"] == "github.com"
    assert ex["email_spoofing_risk"] == "moderate"
    assert ex["email_auth_grade"] == "B"
    assert ex["email_auth_status"] == "partial"
    audit_ex = spec["paths"]["/v1/domain-audit"]["get"]["responses"]["200"]["content"]["application/json"]["example"]
    assert audit_ex["registration"]["looked_up_domain"] == "github.com"


def test_proxy_secret_enforced_when_configured(api, monkeypatch):
    monkeypatch.setenv("RAPIDAPI_PROXY_SECRET", "s3cr3t")
    assert api.get("/v1/domain-audit", params={"domain": "example.com"}).status_code == 401
    assert (
        api.get("/v1/domain-audit", params={"domain": "example.com"}, headers={"X-RapidAPI-Proxy-Secret": "wrong"}).status_code
        == 401
    )
    ok = api.get(
        "/v1/domain-audit",
        params={"domain": "example.com", "include_tls": "false", "as_of": AS_OF},
        headers={"X-RapidAPI-Proxy-Secret": "s3cr3t"},
    )
    assert ok.status_code == 200
    # health stays open
    assert api.get("/health").status_code == 200
    monkeypatch.delenv("RAPIDAPI_PROXY_SECRET", raising=False)
    assert api.get("/v1/domain-audit", params={"domain": "example.com", "include_tls": "false", "as_of": AS_OF}).status_code == 200


# --------------------------------------------------------------------------- #
# endpoint tests — /v1/domain-audit (fixtures)
# --------------------------------------------------------------------------- #
def test_domain_audit_github_full(api):
    r = api.get("/v1/domain-audit", params={"domain": "GitHub.com", "as_of": AS_OF})
    assert r.status_code == 200, r.text
    body = r.json()

    # envelope
    assert body["api_version"] == "1.0.0"
    assert body["service"] == API_NAME
    assert body["endpoint"] == "domain_trust_audit"
    assert len(body["request_id"]) == 12
    assert body["generated_at"].endswith("Z")
    assert body["query"] == {"domain": "github.com", "include_tls": True, "as_of": AS_OF}
    assert body["as_of"] == AS_OF
    assert "Informational only" in body["disclaimer"]

    # score
    assert body["domain"] == "github.com"
    assert body["domain_exists"] is True
    assert body["trust_risk_score"] == 26
    assert body["risk_band"] == "low"
    comps = body["score_breakdown"]["components"]
    assert {k: v["points"] for k, v in comps.items()} == {
        "email_auth": 9,
        "dns_security": 12,
        "registration": 0,
        "tls": 5,
    }
    assert body["score_breakdown"]["max_points"] == {"email_auth": 45, "dns_security": 20, "registration": 20, "tls": 15}
    assert body["score_breakdown"]["max_applicable"] == 100
    assert body["score_breakdown"]["tls_included"] is True

    # email_auth
    ea = body["email_auth"]
    assert ea["points"] == 9 and ea["grade"] == "B" and ea["status"] == "partial"
    assert ea["spoofing_risk"] == "moderate"
    assert ea["spf"]["found"] is True
    assert ea["spf"]["record"].startswith("v=spf1 ")
    assert ea["spf"]["record"].endswith("~all")
    assert ea["spf"]["policy_strength"] == "soft" and ea["spf"]["points"] == 5
    assert ea["spf"]["lookup_count_estimate"] == 8
    assert ea["dmarc"]["found"] is True
    assert ea["dmarc"]["policy"] == "quarantine" and ea["dmarc"]["points"] == 4
    assert ea["dmarc"]["subdomain_policy"] == "reject" and ea["dmarc"]["pct"] == 100
    assert ea["dmarc"]["rua"] == ["mailto:dmarc@github.com"]
    assert ea["mx"]["found"] is True and ea["mx"]["count"] == 1
    assert ea["mx"]["records"][0] == {"priority": 0, "host": "github-com.mail.protection.outlook.com"}
    assert ea["bimi"]["found"] is False and ea["bimi"]["verdict"] == "absent"
    assert ea["recommendations"]

    # dns_security
    ds = body["dns_security"]
    assert ds["status"] == "weak" and ds["points"] == 12
    assert ds["caa"]["found"] is True and ds["caa"]["verdict"] == "pass"
    assert "digicert.com" in ds["caa"]["issue"] and "letsencrypt.org" in ds["caa"]["issuewild"]
    assert ds["dnssec"]["status"] == "unsigned" and ds["dnssec"]["signed"] is False and ds["dnssec"]["points"] == 12

    # registration
    reg = body["registration"]
    assert reg["status"] == "registered"
    assert reg["registrar"] == "MarkMonitor Inc."
    assert reg["expires_at"] == "2028-10-09T18:20:50Z"
    assert reg["days_until_expiry"] == 656
    assert reg["expiry_urgency"] == "ok"
    assert reg["transfer_lock"] is True and reg["delete_lock"] is True
    assert reg["points"] == 0 and reg["verdict"] == "pass"
    assert "client transfer prohibited" in reg["status_codes"]

    # tls
    tls = body["tls_summary"]
    assert tls["status"] == "expiring_watch" and tls["points"] == 5
    assert tls["days_until_expiry"] == 19
    assert tls["latest_expiry"] == "2027-01-11"
    assert tls["latest_issued_at"] == "2026-10-14"
    assert "Sectigo" in tls["latest_issuer"]
    assert tls["certificate_count"] == 40 and tls["unique_issuer_count"] == 6
    assert tls["furthest_expiry"] == "2027-03-31"

    # issues / remediation
    codes = [i["code"] for i in body["issues"]]
    assert codes == ["DNSSEC_UNSIGNED", "SPF_SOFTFAIL_ALL", "TLS_EXPIRING_WATCH", "DMARC_POLICY_QUARANTINE"]
    assert body["issue_counts"]["medium"] == 1 and body["issue_counts"]["low"] == 3
    assert body["remediation_steps"][0].startswith("[MEDIUM]")
    assert any("DNSSEC" in s or "DS record" in s for s in body["remediation_steps"])

    # evidence
    ev = body["evidence"]
    assert ev["rdap_url"] == "https://rdap.org/domain/github.com"
    assert ev["crt_sh_url"] == "https://crt.sh/?q=%25.github.com&output=json"
    assert ev["lookup_errors"] == []
    assert len(ev["dns_queries"]) == 9
    assert all(q["dns_status"] == 0 for q in ev["dns_queries"])
    assert "digicert.com" not in ev["dns_records"]["ns"]
    assert "ns-1707.awsdns-21.co.uk" in ev["dns_records"]["ns"]
    assert len(ev["dns_records"]["a"]) >= 1


def test_domain_audit_example(api):
    body = _audit(api, domain="example.com")
    assert body["trust_risk_score"] == 9 and body["risk_band"] == "minimal"
    assert body["email_auth"]["points"] == 0 and body["email_auth"]["grade"] == "A"
    assert body["email_auth"]["status"] == "protected"
    assert body["email_auth"]["spf"]["policy_strength"] == "strict"
    assert body["email_auth"]["dmarc"]["policy"] == "reject"
    assert body["email_auth"]["mx"]["null_mx"] is True
    assert body["dns_security"]["caa"]["found"] is False
    assert body["dns_security"]["dnssec"]["status"] == "signed"
    assert body["registration"]["days_until_expiry"] == 233
    assert body["registration"]["expiry_urgency"] == "ok"
    assert body["registration"]["points"] == 1
    assert body["tls_summary"]["status"] == "ok"
    assert body["tls_summary"]["days_until_expiry"] == 221
    assert [i["code"] for i in body["issues"]] == ["CAA_MISSING"]
    assert [i["severity"] for i in body["issues"]] == ["medium"]


def test_domain_audit_google(api):
    body = _audit(api, domain="google.com")
    assert body["domain"] == "google.com"
    assert body["email_auth"]["spf"]["policy_strength"] == "soft"
    assert body["email_auth"]["dmarc"]["policy"] == "reject"
    assert body["email_auth"]["dmarc"]["points"] == 0
    assert body["email_auth"]["bimi"]["found"] is True
    assert body["email_auth"]["bimi"]["verdict"] == "invalid"
    assert body["dns_security"]["caa"]["issue"] == ["pki.goog"]
    assert body["dns_security"]["dnssec"]["status"] == "unsigned"
    assert body["registration"]["days_until_expiry"] == 631
    assert body["registration"]["registrar"] == "MarkMonitor Inc."
    # fixture CT rows are old/expired certs -> stale CT data -> live TLS handshake fallback (fake probe: 2027-02-22)
    tls = body["tls_summary"]
    assert tls["status"] == "ok" and tls["source"] == "live_tls_handshake"
    assert tls["latest_expiry"] == "2027-02-22" and tls["days_until_expiry"] == 61
    assert tls["ct_data_partial"] is True and tls["ct_certificate_count"] == 40
    codes = [i["code"] for i in body["issues"]]
    assert "TLS_EXPIRED" not in codes and "TLS_UNAVAILABLE" not in codes
    assert body["evidence"]["tls_source"] == "live_tls_handshake"
    # 5 email + 12 DNSSEC unsigned + 0 CAA + 0 registration + 0 TLS
    assert body["trust_risk_score"] == 17 and body["risk_band"] == "minimal"


def test_domain_audit_include_tls_false(api):
    body = _audit(api, domain="github.com", include_tls="false")
    assert body["query"]["include_tls"] is False
    assert body["tls_summary"]["status"] == "skipped" and body["tls_summary"]["points"] == 0
    assert body["score_breakdown"]["max_applicable"] == 85
    assert body["trust_risk_score"] == 21
    assert body["evidence"]["crt_sh_url"] is None


def test_domain_audit_as_of_changes_expiry_math(api):
    body = _audit(api, domain="example.com", as_of="2027-08-01", include_tls="false")
    assert body["registration"]["days_until_expiry"] == 12
    assert body["registration"]["expiry_urgency"] == "critical"
    assert body["registration"]["points"] == 13
    assert "REGISTRATION_EXPIRING_CRITICAL" in [i["code"] for i in body["issues"]]


@pytest.mark.parametrize(
    "bad",
    [
        "127.0.0.1",
        "169.254.169.254",
        "localhost",
        "metadata.google.internal",
        "printer.local",
        "example.test",
        "http://github.com",
        "github.com:443",
        "*.github.com",
        "singlelabel",
        "10.0.0.5",
    ],
)
def test_domain_audit_rejects_unsafe_input_422(api, bad):
    r = api.get("/v1/domain-audit", params={"domain": bad})
    assert r.status_code == 422, r.text
    assert "detail" in r.json()


def test_domain_audit_missing_domain_422(api):
    assert api.get("/v1/domain-audit").status_code == 422


# --------------------------------------------------------------------------- #
# fault isolation tests
# --------------------------------------------------------------------------- #
def test_audit_isolates_crt_sh_failure(client_factory):
    rec = Recorder(
        overrides=[(lambda r: r.url.host == "crt.sh", httpx.Response(502, text="bad gateway"))]
    )
    client = client_factory(rec)
    r = client.get("/v1/domain-audit", params={"domain": "github.com", "as_of": AS_OF})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["tls_summary"]["status"] == "unavailable"
    assert body["tls_summary"]["points"] == 0
    assert body["tls_summary"]["checked"] is True
    assert "TLS_UNAVAILABLE" in [i["code"] for i in body["issues"]]
    assert body["trust_risk_score"] == 21  # 9 email + 12 dns + 0 reg + 0 tls
    errs = body["evidence"]["lookup_errors"]
    assert any(e["source"] == "crt.sh" for e in errs)
    # other components intact
    assert body["email_auth"]["points"] == 9
    assert body["registration"]["status"] == "registered"


def test_audit_isolates_crt_sh_timeout(client_factory):
    def timeout_override():
        raise httpx.ReadTimeout("simulated timeout")

    rec = Recorder(overrides=[(lambda r: r.url.host == "crt.sh", timeout_override)])
    client = client_factory(rec)
    body = _audit(client, domain="example.com")
    assert body["tls_summary"]["status"] == "unavailable"
    assert body["trust_risk_score"] == 9
    assert any("timed out" in e["error"] for e in body["evidence"]["lookup_errors"])


def test_audit_isolates_rdap_failure(client_factory):
    rec = Recorder(
        overrides=[(lambda r: r.url.host == "rdap.org", httpx.Response(503, text="rdap down"))]
    )
    client = client_factory(rec)
    body = _audit(client, domain="github.com")
    assert body["registration"]["status"] == "unavailable"
    assert body["registration"]["points"] == 0
    assert body["dns_security"]["dnssec"]["status"] == "unavailable"
    assert body["dns_security"]["points"] == 0
    codes = [i["code"] for i in body["issues"]]
    assert "RDAP_UNAVAILABLE" in codes
    assert body["trust_risk_score"] == 14  # email 9 + tls 5
    assert any(e["source"] == "rdap.org" for e in body["evidence"]["lookup_errors"])


def test_audit_isolates_single_doh_failure(client_factory):
    def is_dmarc(request: httpx.Request) -> bool:
        return request.url.host == "dns.google" and request.url.params.get("name") == "_dmarc.github.com"

    rec = Recorder(overrides=[(is_dmarc, httpx.Response(500, text="dns error"))])
    client = client_factory(rec)
    body = _audit(client, domain="github.com")
    assert body["email_auth"]["dmarc"]["found"] is False
    assert body["email_auth"]["dmarc"]["points"] == 20
    assert "DMARC_MISSING" in [i["code"] for i in body["issues"]]
    assert body["email_auth"]["points"] == min(45, 5 + 20 + 0)  # SPF 5 + DMARC 20 + MX 0
    assert any(e["source"] == "dns.google" and "_dmarc.github.com" in e["query"] for e in body["evidence"]["lookup_errors"])
    assert body["trust_risk_score"] == 42  # 25 email (5 SPF + 20 DMARC missing) + 12 dns + 0 reg + 5 tls


def test_audit_all_doh_down_still_returns_200(client_factory):
    rec = Recorder(overrides=[(lambda r: r.url.host == "dns.google", httpx.Response(500, text="dns down"))])
    client = client_factory(rec)
    r = client.get("/v1/domain-audit", params={"domain": "github.com", "as_of": AS_OF, "include_tls": "false"})
    assert r.status_code == 200
    body = r.json()
    assert body["domain_exists"] is None
    assert body["email_auth"]["spf"]["found"] is False
    assert body["email_auth"]["dmarc"]["found"] is False
    assert body["email_auth"]["points"] == 45
    assert len(body["evidence"]["lookup_errors"]) == 9
    assert body["trust_risk_score"] == 65  # 45 email + 8 CAA missing + 12 dnssec (RDAP ok) + 0 reg + 0 tls
    assert body["risk_band"] == "high"


def test_audit_nxdomain_domain(client_factory):
    handler = SyntheticDomain("this-domain-does-not-exist-xyz.com", nxdomain=True, rdap_status=404, crt=[])
    client = client_factory(handler)
    body = _audit(client, domain="this-domain-does-not-exist-xyz.com")
    assert body["domain_exists"] is False
    assert body["registration"]["status"] == "not_found"
    assert body["email_auth"]["points"] == 45
    codes = [i["code"] for i in body["issues"]]
    assert "DOMAIN_NXDOMAIN" in codes and "DOMAIN_NOT_FOUND" in codes
    assert "TLS_NO_CERTIFICATES" in codes
    assert body["trust_risk_score"] == 81  # 45 email + 8 CAA missing + 20 reg not_found + 8 tls no_certificates
    assert body["risk_band"] == "critical"


def test_audit_weak_domain_full_risk(client_factory):
    handler = SyntheticDomain(
        "weak-demo.com",
        txt=["v=spf1 +all"],
        dmarc="v=DMARC1; p=none; pct=100",
        mx=[],  # no MX
        caa=[],
        rdap=rdap_object(
            "weak-demo.com",
            expires="2027-01-12T00:00:00Z",  # 20 days after AS_OF
            status=("active",),  # no transfer lock
            signed=False,
        ),
        crt=crt_rows([("2026-11-01T00:00:00", "2026-12-26T00:00:00", "Let's Encrypt")]),  # 3 days left
    )
    c = client_factory(handler)
    r = c.get("/v1/domain-audit", params={"domain": "weak-demo.com", "as_of": AS_OF})
    assert r.status_code == 200, r.text
    body = r.json()

    comps = {k: v["points"] for k, v in body["score_breakdown"]["components"].items()}
    assert comps == {"email_auth": 37, "dns_security": 20, "registration": 19, "tls": 12}
    assert body["trust_risk_score"] == 88 and body["risk_band"] == "critical"
    assert body["email_auth"]["grade"] == "F" and body["email_auth"]["status"] == "critical"
    codes = [i["code"] for i in body["issues"]]
    for expected in (
        "SPF_PERMISSIVE_ALL",
        "DMARC_POLICY_NONE",
        "MX_MISSING",
        "CAA_MISSING",
        "DNSSEC_UNSIGNED",
        "REGISTRATION_EXPIRING_CRITICAL",
        "TRANSFER_LOCK_MISSING",
        "TLS_EXPIRING_CRITICAL",
    ):
        assert expected in codes, expected
    assert body["issues"][0]["severity"] == "critical"
    assert body["remediation_steps"]
    assert body["remediation_steps"][0].startswith("[CRITICAL]")


def test_audit_score_capped_at_100():
    handler = SyntheticDomain(
        "max-risk-demo.com",
        txt=["v=spf1 +all"],
        dmarc=None,
        mx=[],
        caa=[],
        rdap=rdap_object(
            "max-risk-demo.com",
            expires="2027-01-01T00:00:00Z",
            status=("pending delete",),
            signed=False,
        ),
        crt=crt_rows([("2025-01-01T00:00:00", "2026-01-01T00:00:00", "CA")]),
    )

    def override():
        http = httpx.Client(transport=httpx.MockTransport(handler), timeout=10.0, follow_redirects=True)
        try:
            yield SourceClient(http, cache=TTLCache(), tls_probe=fake_tls_probe)
        finally:
            http.close()

    app.dependency_overrides[get_source_client] = override
    try:
        c = TestClient(app)
        body = c.get("/v1/domain-audit", params={"domain": "max-risk-demo.com", "as_of": AS_OF}).json()
    finally:
        app.dependency_overrides.clear()
    assert body["email_auth"]["points"] == 45
    assert body["dns_security"]["points"] == 20
    assert body["registration"]["points"] == 20
    # expired CT-only rows + no live handshake -> unavailable 0 (never TLS_EXPIRED from stale CT data)
    assert body["tls_summary"]["status"] == "unavailable"
    assert body["tls_summary"]["points"] == 0
    assert body["trust_risk_score"] == 85 and body["risk_band"] == "critical"


def test_audit_default_bimi_selector_is_used(client_factory):
    handler = SyntheticDomain(
        "bimi-demo.com",
        txt=["v=spf1 -all"],
        dmarc="v=DMARC1; p=reject",
        mx=["0 ."],
        caa=['0 issue "letsencrypt.org"'],
        default_bimi="v=BIMI1; l=https://bimi-demo.com/logo.svg; a=",
        rdap=rdap_object("bimi-demo.com", expires="2030-01-01T00:00:00Z", signed=True),
        crt=crt_rows([("2026-12-01T00:00:00", "2027-12-01T00:00:00", "CA")]),
    )
    client = client_factory(handler)
    body = _audit(client, domain="bimi-demo.com")
    assert body["email_auth"]["bimi"]["found"] is True
    assert body["email_auth"]["bimi"]["selector"] == "default._bimi"
    assert body["email_auth"]["bimi"]["verdict"] == "pass"
    assert body["trust_risk_score"] == 0 and body["risk_band"] == "minimal"
    assert body["issues"] == [] and body["remediation_steps"] == []


# --------------------------------------------------------------------------- #
# endpoint tests — /v1/batch-audit
# --------------------------------------------------------------------------- #
def test_batch_audit_ranked_and_duplicates_removed(api):
    r = api.get(
        "/v1/batch-audit",
        params={"domains": "example.com, GitHub.com ,example.com", "include_tls": "false", "as_of": AS_OF},
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["endpoint"] == "domain_trust_batch_audit"
    assert body["query"]["domains"] == "example.com, GitHub.com ,example.com"
    assert [it["domain"] for it in body["items"]] == ["github.com", "example.com"]
    assert [it["trust_risk_score"] for it in body["items"]] == [21, 9]
    assert [it["risk_band"] for it in body["items"]] == ["low", "minimal"]
    assert body["summary"]["requested"] == 3
    assert body["summary"]["unique_domains"] == 2
    assert body["summary"]["audited"] == 2
    assert body["summary"]["duplicates_removed"] == 1
    assert body["summary"]["invalid_count"] == 0
    assert body["summary"]["max_score"] == 21
    assert body["summary"]["mean_score"] == 15.0
    assert body["summary"]["worst_domain"] == "github.com"
    assert body["summary"]["band_counts"]["low"] == 1 and body["summary"]["band_counts"]["minimal"] == 1
    assert body["summary"]["clean_domains"] == ["example.com"]
    assert body["invalid_domains"] == []
    assert body["ci_should_fail"] is False and body["ci_exit_code"] == 0 and body["ci_reasons"] == []
    assert body["ci_gate"]["fail_on_bands"] == ["critical", "high"]
    assert body["ci_gate"]["fail_on_score"] == 80

    item = body["items"][0]
    assert item["domain"] == "github.com"
    assert item["email_auth_grade"] == "B"
    assert item["spf_policy"] == "soft" and item["dmarc_policy"] == "quarantine"
    assert item["dnssec_status"] == "unsigned" and item["caa_found"] is True
    assert item["registration_status"] == "registered"
    assert item["days_until_expiry"] == 656
    assert item["tls_status"] == "skipped"
    assert item["score_breakdown"] == {"email_auth": 9, "dns_security": 12, "registration": 0, "tls": 0}
    assert item["issue_count"] == 3  # excludes nothing here (no info issues; tls skipped)
    assert item["top_issues"][0]["code"] == "DNSSEC_UNSIGNED"
    assert len(item["remediation_steps"]) >= 1
    assert "email_auth" not in item  # condensed summary, not the full audit blob


def test_batch_audit_ci_gate_fails_on_critical(client_factory):
    weak = SyntheticDomain(
        "weak-demo.com",
        txt=["v=spf1 +all"],
        dmarc="v=DMARC1; p=none",
        mx=[],
        caa=[],
        rdap=rdap_object("weak-demo.com", expires="2027-01-12T00:00:00Z", status=("active",), signed=False),
        crt=crt_rows([("2026-11-01T00:00:00", "2026-12-26T00:00:00", "Let's Encrypt")]),
    )
    example = SyntheticDomain(
        "example.com",
        txt=["v=spf1 -all"],
        dmarc="v=DMARC1; p=reject",
        mx=["0 ."],
        caa=[],
        rdap=rdap_object("example.com", expires="2030-01-01T00:00:00Z", signed=True),
        crt=crt_rows([("2026-12-01T00:00:00", "2027-12-01T00:00:00", "CA")]),
    )
    client = client_factory(MultiRouter(weak, example))
    r = client.get(
        "/v1/batch-audit",
        params={"domains": "example.com,weak-demo.com", "as_of": AS_OF},
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert [it["domain"] for it in body["items"]] == ["weak-demo.com", "example.com"]
    assert body["items"][0]["trust_risk_score"] == 88 and body["items"][0]["risk_band"] == "critical"
    assert body["items"][1]["trust_risk_score"] == 8  # example fixture: CAA missing only
    assert body["ci_should_fail"] is True and body["ci_exit_code"] == 1
    assert body["ci_reasons"][0].startswith("band:weak-demo.com:critical")
    assert body["summary"]["worst_domain"] == "weak-demo.com"
    assert body["summary"]["band_counts"]["critical"] == 1
    assert body["summary"]["domains_needing_attention"][0]["domain"] == "weak-demo.com"
    assert body["summary"]["clean_domains"] == ["example.com"]


def test_batch_audit_gate_thresholds_and_disabling(api):
    # example=9, github=21 (tls skipped)
    r = api.get(
        "/v1/batch-audit",
        params={"domains": "github.com,example.com", "include_tls": "false", "as_of": AS_OF, "fail_on_bands": ""},
    )
    assert r.json()["ci_should_fail"] is False

    r = api.get(
        "/v1/batch-audit",
        params={"domains": "github.com,example.com", "include_tls": "false", "as_of": AS_OF, "fail_on_bands": "", "fail_on_score": 9},
    )
    body = r.json()
    assert body["ci_should_fail"] is True
    assert any(reason.startswith("score:github.com:21") for reason in body["ci_reasons"])
    assert body["ci_reasons"] == ["score:github.com:21>=9", "score:example.com:9>=9"]

    r = api.get(
        "/v1/batch-audit",
        params={"domains": "github.com", "include_tls": "false", "as_of": AS_OF, "fail_on_bands": "low"},
    )
    assert r.json()["ci_should_fail"] is True
    assert r.json()["ci_reasons"] == ["band:github.com:low(score=21)"]


def test_batch_audit_invalid_domains_and_gate(api):
    r = api.get(
        "/v1/batch-audit",
        params={"domains": "example.com,127.0.0.1,localhost", "include_tls": "false", "as_of": AS_OF},
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert [it["domain"] for it in body["items"]] == ["example.com"]
    assert [d["input"] for d in body["invalid_domains"]] == ["127.0.0.1", "localhost"]
    assert body["summary"]["invalid_count"] == 2
    assert body["ci_should_fail"] is True
    assert "invalid_domain:127.0.0.1" in body["ci_reasons"]
    assert "invalid_domain:localhost" in body["ci_reasons"]

    r = api.get(
        "/v1/batch-audit",
        params={
            "domains": "example.com,127.0.0.1",
            "include_tls": "false",
            "as_of": AS_OF,
            "fail_on_invalid": "false",
        },
    )
    assert r.json()["ci_should_fail"] is False


def test_batch_audit_unresolved_gate(client_factory):
    nx = SyntheticDomain("nx-demo.com", nxdomain=True, rdap_status=404, crt=[])
    client = client_factory(nx)
    r = client.get("/v1/batch-audit", params={"domains": "nx-demo.com", "as_of": AS_OF})
    body = r.json()
    assert body["items"][0]["domain_exists"] is False
    assert body["items"][0]["trust_risk_score"] == 81  # 45 email + 8 CAA + 20 reg + 8 tls no_certificates
    assert body["items"][0]["risk_band"] == "critical"
    assert body["ci_should_fail"] is True
    r = client.get(
        "/v1/batch-audit",
        params={"domains": "nx-demo.com", "as_of": AS_OF, "fail_on_bands": "", "fail_on_score": 100, "fail_on_unresolved": "true"},
    )
    body = r.json()
    assert body["ci_should_fail"] is True
    assert body["ci_reasons"] == ["nxdomain:nx-demo.com"]


@pytest.mark.parametrize(
    "params",
    [
        {"domains": ""},
        {"domains": "127.0.0.1,localhost"},
        {"domains": ",".join(f"d{i}.example.com" for i in range(21))},
        {"domains": "example.com", "fail_on_bands": "bogus"},
        {"domains": "example.com", "fail_on_score": 101},
    ],
)
def test_batch_audit_invalid_requests_422(api, params):
    p = {"as_of": AS_OF, "include_tls": "false", **params}
    r = api.get("/v1/batch-audit", params=p)
    assert r.status_code == 422, r.text


def test_batch_audit_newline_separated(api):
    r = api.get(
        "/v1/batch-audit",
        params={"domains": "github.com\nexample.com", "include_tls": "false", "as_of": AS_OF},
    )
    assert r.status_code == 200
    assert [it["domain"] for it in r.json()["items"]] == ["github.com", "example.com"]


# --------------------------------------------------------------------------- #
# endpoint tests — /v1/email-auth-check
# --------------------------------------------------------------------------- #
def test_email_auth_check_github_fast_path(api, client_factory):
    rec = Recorder()
    client = client_factory(rec)
    r = client.get("/v1/email-auth-check", params={"domain": "github.com"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["endpoint"] == "domain_email_auth_check"
    assert body["domain"] == "github.com"
    assert body["email_spoofing_risk_score"] == 20  # round(9 / 45 * 100)
    assert body["email_spoofing_risk"] == "moderate"
    assert body["email_auth_grade"] == "B"
    assert body["email_auth_status"] == "partial"
    assert body["email_auth"]["spf"]["policy_strength"] == "soft"
    assert body["email_auth"]["dmarc"]["policy"] == "quarantine"
    assert [i["code"] for i in body["issues"]] == ["SPF_SOFTFAIL_ALL", "DMARC_POLICY_QUARANTINE"]
    assert body["remediation_steps"]
    # fast path: DNS only — no RDAP, no crt.sh
    assert rec.urls and all("dns.google" in u for u in rec.urls)
    assert len([q for q in body["evidence"]["dns_queries"]]) == 5
    assert body["query"] == {"domain": "github.com"}
    assert "disclaimer" in body


def test_email_auth_check_google_and_example(api):
    body = api.get("/v1/email-auth-check", params={"domain": "google.com"}).json()
    assert body["email_spoofing_risk_score"] == 11  # round(5/45*100)
    # top-level risk now matches email_auth.spoofing_risk (ratio-based, reviewer note)
    assert body["email_spoofing_risk"] == body["email_auth"]["spoofing_risk"] == "moderate"
    assert body["email_auth_grade"] == "B"
    assert body["email_auth_status"] == "strong"
    assert body["email_auth"]["dmarc"]["policy"] == "reject"

    body = api.get("/v1/email-auth-check", params={"domain": "example.com"}).json()
    assert body["email_spoofing_risk_score"] == 0
    assert body["email_spoofing_risk"] == "low"
    assert body["email_auth_grade"] == "A"
    assert body["email_auth_status"] == "protected"
    assert body["issues"] == []
    assert body["remediation_steps"] == []


def test_email_auth_check_weak_domain(client_factory):
    handler = SyntheticDomain(
        "weak-demo.com",
        txt=["v=spf1 +all"],
        dmarc="v=DMARC1; p=none",
        mx=[],
    )
    client = client_factory(handler)
    body = client.get("/v1/email-auth-check", params={"domain": "weak-demo.com"}).json()
    assert body["email_auth"]["points"] == 37
    assert body["email_spoofing_risk_score"] == 82
    assert body["email_spoofing_risk"] == "high"
    assert body["email_auth_grade"] == "F"
    assert body["email_auth_status"] == "critical"
    codes = [i["code"] for i in body["issues"]]
    assert codes == ["SPF_PERMISSIVE_ALL", "DMARC_POLICY_NONE", "MX_MISSING"]


@pytest.mark.parametrize("bad", ["127.0.0.1", "localhost", "service.internal", "http://example.com", "a..b.com"])
def test_email_auth_check_rejects_unsafe_input(api, bad):
    assert api.get("/v1/email-auth-check", params={"domain": bad}).status_code == 422


# --------------------------------------------------------------------------- #
# source client tests — cache, retries, error isolation helpers
# --------------------------------------------------------------------------- #
def test_ttl_cache_basic():
    cache = TTLCache()
    assert cache.get("k") is not None
    cache.set("k", {"v": 1}, 60)
    assert cache.get("k") == {"v": 1}
    assert len(cache) == 1
    cache.set("zero", 1, 0)
    assert len(cache) == 1  # ttl 0 not stored
    cache.clear()
    assert len(cache) == 0


def test_source_client_caches_doh_and_rdap():
    rec = Recorder()
    shared_cache = TTLCache()
    clients: list[SourceClient] = []

    def override():
        http = httpx.Client(transport=httpx.MockTransport(rec), timeout=10.0, follow_redirects=True)
        sc = SourceClient(http, cache=shared_cache)
        clients.append(sc)
        try:
            yield sc
        finally:
            http.close()

    app.dependency_overrides[get_source_client] = override
    try:
        c = TestClient(app)
        c.get("/v1/email-auth-check", params={"domain": "example.com"})
        first_urls = len(rec.urls)
        assert first_urls == 5  # TXT, _dmarc, _bimi, default._bimi, MX
        c.get("/v1/email-auth-check", params={"domain": "example.com"})
        assert len(rec.urls) == first_urls  # second request served from the shared TTL cache
        assert clients[-1].cache_hits == 5
    finally:
        app.dependency_overrides.clear()


def test_source_client_retries_5xx_then_succeeds():
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] == 1:
            return httpx.Response(503, text="busy")
        return httpx.Response(200, json={"Status": 0})

    http = httpx.Client(transport=httpx.MockTransport(handler))
    sc = SourceClient(http, cache=TTLCache())
    res = sc.doh_resolve("example.com", "A")
    assert res["Status"] == 0
    assert sc.requests == 2 and sc.retries == 1 and sc.errors == 1


def test_source_client_dns_status_servfail_is_source_error():
    http = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"Status": 2})))
    sc = SourceClient(http, cache=TTLCache())
    with pytest.raises(SourceError):
        sc.doh_resolve("example.com", "A")


def test_source_client_crt_sh_non_json_and_oversize():
    http = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, text="<html>error</html>")))
    sc = SourceClient(http, cache=TTLCache())
    with pytest.raises(SourceError):
        sc.crt_sh("example.com")

    big = "[" + "0," * 5 + "0]"
    http = httpx.Client(
        transport=httpx.MockTransport(lambda r: httpx.Response(200, content=big.encode(), headers={"content-type": "application/json"}))
    )
    sc = SourceClient(http, cache=TTLCache())
    import app.sources as S

    old = S.MAX_CRT_RESPONSE_BYTES
    S.MAX_CRT_RESPONSE_BYTES = 10
    try:
        with pytest.raises(SourceError):
            sc.crt_sh("example.com")
    finally:
        S.MAX_CRT_RESPONSE_BYTES = old


def test_source_client_rdap_404_returns_none():
    http = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(404, json={"errorCode": 404})))
    sc = SourceClient(http, cache=TTLCache())
    assert sc.rdap_domain("missing.example") is None
    assert sc.rdap_requests == 0 and sc.requests == 1


# --------------------------------------------------------------------------- #
# live smoke tests (real dns.google / rdap.org / crt.sh)
# --------------------------------------------------------------------------- #
def _live_client() -> TestClient:
    clear_cache()
    return TestClient(app)


@pytest.mark.live
def test_live_health_and_index():
    c = _live_client()
    r = c.get("/health")
    assert r.status_code == 200 and r.json()["status"] == "ok"
    assert c.get("/openapi.json").status_code == 200


@pytest.mark.live
@pytest.mark.parametrize("domain", ["github.com", "google.com", "example.com"])
def test_live_domain_audit_dns_rdap(domain):
    c = _live_client()
    r = c.get("/v1/domain-audit", params={"domain": domain, "include_tls": "false", "as_of": AS_OF})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["domain"] == domain
    assert body["domain_exists"] is True
    assert 0 <= body["trust_risk_score"] <= 85
    assert body["risk_band"] in A.RISK_BANDS
    assert body["registration"]["status"] == "registered"
    assert body["registration"]["registrar"]
    assert body["tls_summary"]["status"] == "skipped"
    assert body["email_auth"]["spf"]["found"] is True
    assert body["email_auth"]["dmarc"]["found"] is True
    assert body["dns_security"]["caa"]["found"] is True or domain == "example.com"


@pytest.mark.live
def test_live_domain_audit_with_tls_summary():
    c = _live_client()
    r = c.get("/v1/domain-audit", params={"domain": "example.com", "include_tls": "true", "as_of": AS_OF})
    assert r.status_code == 200, r.text
    body = r.json()
    tls = body["tls_summary"]
    # crt.sh is flaky — the API must stay 200 and either summarize or isolate as unavailable
    assert tls["status"] in (
        "ok",
        "expiring_watch",
        "expiring_soon",
        "expiring_critical",
        "expired",
        "no_certificates",
        "unavailable",
    )
    if tls["status"] == "unavailable":
        assert "TLS_UNAVAILABLE" in [i["code"] for i in body["issues"]]


@pytest.mark.live
def test_live_email_auth_check():
    c = _live_client()
    r = c.get("/v1/email-auth-check", params={"domain": "example.com"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["email_auth"]["spf"]["found"] is True
    assert body["email_auth"]["dmarc"]["found"] is True
    assert body["email_auth"]["dmarc"]["policy"] in ("reject", "quarantine", "none")
    assert body["email_spoofing_risk_score"] <= 100


@pytest.mark.live
def test_live_batch_audit():
    c = _live_client()
    r = c.get(
        "/v1/batch-audit",
        params={"domains": "github.com,example.com", "include_tls": "false", "as_of": AS_OF},
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert len(body["items"]) == 2
    assert body["ci_should_fail"] is False
    assert body["ci_exit_code"] == 0


@pytest.mark.live
def test_live_nxdomain_is_isolated():
    c = _live_client()
    r = c.get(
        "/v1/domain-audit",
        params={"domain": "this-domain-does-not-exist-xyz-2026.com", "include_tls": "false", "as_of": AS_OF},
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["domain_exists"] is False
    assert body["registration"]["status"] in ("not_found", "unavailable")
    assert body["trust_risk_score"] >= 45
