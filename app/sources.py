"""Keyless public data-source clients — DNS-over-HTTPS, RDAP and crt.sh.

Three public, free, unauthenticated sources feed the Domain & Email Trust Posture Audit API:

  * Google Public DNS-over-HTTPS  GET https://dns.google/resolve?name={name}&type={type}
        -> {"Status": 0, "Answer": [{"name": ..., "type": 16, "TTL": 300, "data": "..."}], ...}
        Status 0 = NOERROR (may have no Answer = NODATA), 3 = NXDOMAIN, 2/5 = SERVFAIL/REFUSED.
  * RDAP bootstrap redirector   GET https://rdap.org/domain/{domain}
        -> 302 to the authoritative registry RDAP server, then a standard RDAP JSON object
           (events[] registration/expiration, entities[] registrar, status[], secureDNS).
        404 = domain not registered. Followed redirects are required.
  * crt.sh Certificate Transparency search
        GET https://crt.sh/?q=%25.{domain}&output=json
        -> [{"issuer_name": ..., "common_name": ..., "not_before": "2026-09-26T22:49:11",
             "not_after": "2026-12-25T22:56:35", ...}, ...]
        Best-effort only: crt.sh is regularly slow or returns 502/404. A timeout or error is
        isolated by the caller as ``tls_status: unavailable`` and never fails the audit.

No API key, no login, no scraping of protected pages. Responses are cached in-process for a
short TTL. Nothing is stored server-side.
"""

from __future__ import annotations

import os
import socket
import ssl
import threading
import time
from datetime import datetime, timezone
from typing import Any, Callable

import httpx

USER_AGENT = "domain-trust-radar/1.0 (+https://api.market)"

DOH_URL = "https://dns.google/resolve"
RDAP_BASE = "https://rdap.org/domain"
CRT_SH_TEMPLATE = "https://crt.sh/?q=%25.{domain}&output=json"

# Hard ceiling on a crt.sh JSON body (bytes) — large shared-hosting domains return tens of
# thousands of rows. Above this we isolate the source instead of buffering it.
MAX_CRT_RESPONSE_BYTES = 8_000_000

_MISSING = object()


class SourceError(Exception):
    """An upstream source failed, timed out or returned an unusable response."""


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    if raw is None or str(raw).strip() == "":
        return default
    try:
        return float(raw)
    except ValueError:
        return default


class TTLCache:
    """Tiny thread-safe in-process cache with per-entry expiry."""

    def __init__(self) -> None:
        self._data: dict[Any, tuple[float, Any]] = {}
        self._lock = threading.Lock()

    def get(self, key: Any) -> Any:
        with self._lock:
            item = self._data.get(key)
            if item is None:
                return _MISSING
            expires_at, value = item
            if expires_at <= time.monotonic():
                self._data.pop(key, None)
                return _MISSING
            return value

    def set(self, key: Any, value: Any, ttl: float) -> None:
        if ttl <= 0:
            return
        with self._lock:
            self._data[key] = (time.monotonic() + ttl, value)

    def clear(self) -> None:
        with self._lock:
            self._data.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._data)


_CACHE = TTLCache()


def clear_cache() -> None:
    _CACHE.clear()


def default_tls_probe(domain: str, timeout: float | None = None) -> dict[str, Any]:
    """Direct TLS handshake fallback when crt.sh is unavailable or its CT rows are stale.

    Returns the live leaf certificate's ``not_after`` (YYYY-MM-DD), issuer and common name.
    Raises :class:`SourceError` when the handshake fails.
    """
    wait = timeout if timeout is not None else _env_float("TLS_HANDSHAKE_TIMEOUT_SECONDS", 5.0)
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((domain, 443), timeout=wait) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
    except Exception as exc:  # noqa: BLE001 - network/SSL errors are all fallback failures
        raise SourceError(f"live TLS handshake failed for '{domain}': {exc.__class__.__name__}: {exc}") from exc
    not_after_raw = cert.get("notAfter") if isinstance(cert, dict) else None
    if not not_after_raw:
        raise SourceError(f"live TLS handshake for '{domain}' returned no certificate expiry.")
    try:
        not_after = datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after_raw), tz=timezone.utc).date().isoformat()
    except (ValueError, TypeError, OverflowError) as exc:
        raise SourceError(f"live TLS handshake for '{domain}' returned an unparseable expiry: {not_after_raw!r}") from exc
    issuer_parts = []
    for rdn in cert.get("issuer", ()) or ():
        for key, value in rdn:
            if key in ("organizationName", "commonName"):
                issuer_parts.append(str(value))
    subject_cn = None
    for rdn in cert.get("subject", ()) or ():
        for key, value in rdn:
            if key == "commonName":
                subject_cn = str(value)
    return {
        "not_after": not_after,
        "issuer": ", ".join(issuer_parts) or "live TLS certificate",
        "common_name": subject_cn or domain,
        "source": "live_tls_handshake",
    }


def rdap_url(domain: str) -> str:
    return f"{RDAP_BASE}/{domain}"


def crt_sh_url(domain: str) -> str:
    return CRT_SH_TEMPLATE.format(domain=domain)


def _short_error(resp: httpx.Response) -> str:
    try:
        body = resp.json()
        if isinstance(body, dict):
            return str(body.get("message") or body.get("error") or body)[:300]
        return str(body)[:300]
    except ValueError:
        return (resp.text or "").strip()[:300]


class SourceClient:
    """httpx-backed client for dns.google, rdap.org and crt.sh, with TTL cache + counters."""

    def __init__(
        self,
        http: httpx.Client,
        cache: TTLCache | None = None,
        tls_probe: Callable[[str], dict[str, Any]] | None = None,
    ) -> None:
        self.http = http
        self.cache = cache if cache is not None else _CACHE
        self._tls_probe = tls_probe or default_tls_probe
        self._lock = threading.Lock()
        self.requests = 0  # upstream HTTP calls actually sent
        self.doh_requests = 0
        self.rdap_requests = 0
        self.crt_requests = 0
        self.tls_handshakes = 0
        self.cache_hits = 0
        self.errors = 0
        self.retries = 0

    # ------------------------------------------------------------------ #
    # internal: GET with bounded retries on 429/5xx/transport errors
    # ------------------------------------------------------------------ #
    def _get(
        self,
        url: str,
        *,
        params: dict[str, str] | None = None,
        accept_404: bool = False,
        attempts: int = 2,
        timeout: float | None = None,
        source: str = "upstream",
    ) -> httpx.Response | None:
        last_error = ""
        for attempt in range(1, attempts + 1):
            try:
                kwargs: dict[str, Any] = {}
                if params is not None:
                    kwargs["params"] = params
                if timeout is not None:
                    kwargs["timeout"] = httpx.Timeout(timeout, connect=min(5.0, timeout))
                resp = self.http.get(url, **kwargs)
            except httpx.TimeoutException as exc:
                with self._lock:
                    self.errors += 1
                last_error = f"timeout after {timeout}s" if timeout else f"timeout ({exc.__class__.__name__})"
                if attempt < attempts:
                    with self._lock:
                        self.retries += 1
                    time.sleep(0.2 * attempt)
                    continue
                raise SourceError(f"{source} request timed out: {last_error}") from exc
            except httpx.HTTPError as exc:
                with self._lock:
                    self.errors += 1
                last_error = f"{exc.__class__.__name__}: {exc}"
                if attempt < attempts:
                    with self._lock:
                        self.retries += 1
                    time.sleep(0.2 * attempt)
                    continue
                raise SourceError(f"{source} request failed: {last_error}") from exc

            with self._lock:
                self.requests += 1
            status = resp.status_code

            if status == 200:
                return resp

            if status == 404 and accept_404:
                return None

            if status == 429 or status >= 500:
                with self._lock:
                    self.errors += 1
                last_error = f"HTTP {status}: {_short_error(resp)}"
                if attempt < attempts:
                    with self._lock:
                        self.retries += 1
                    retry_after = resp.headers.get("Retry-After")
                    wait = 0.3 * attempt
                    if retry_after:
                        try:
                            wait = min(2.0, float(retry_after))
                        except ValueError:
                            pass
                    time.sleep(max(0.1, wait))
                    continue
                raise SourceError(f"{source} is unavailable (HTTP {status}): {_short_error(resp)}")

            with self._lock:
                self.errors += 1
            raise SourceError(f"{source} returned HTTP {status}: {_short_error(resp)}")

        raise SourceError(f"{source} request failed: {last_error}")

    # ------------------------------------------------------------------ #
    # DNS-over-HTTPS: GET /resolve?name={name}&type={type}
    # ------------------------------------------------------------------ #
    def doh_resolve(self, name: str, rtype: str) -> dict[str, Any]:
        rtype = rtype.upper()
        key = ("doh", name.lower(), rtype)
        cached = self.cache.get(key)
        if cached is not _MISSING:
            with self._lock:
                self.cache_hits += 1
            return cached

        resp = self._get(
            DOH_URL,
            params={"name": name, "type": rtype},
            accept_404=False,
            attempts=2,
            timeout=_env_float("DOH_TIMEOUT_SECONDS", 8.0),
            source="dns.google",
        )
        assert resp is not None
        with self._lock:
            self.doh_requests += 1
        try:
            data = resp.json()
        except ValueError as exc:
            with self._lock:
                self.errors += 1
            raise SourceError(f"dns.google returned invalid JSON for {name} {rtype}.") from exc
        if not isinstance(data, dict) or "Status" not in data:
            with self._lock:
                self.errors += 1
            raise SourceError(f"dns.google returned an unexpected response shape for {name} {rtype}.")
        dns_status = data.get("Status")
        if dns_status not in (0, 3):
            with self._lock:
                self.errors += 1
            raise SourceError(f"dns.google returned DNS status {dns_status} for {name} {rtype}.")
        if not isinstance(data.get("Answer", []), list):
            with self._lock:
                self.errors += 1
            raise SourceError(f"dns.google returned a non-list Answer for {name} {rtype}.")
        self.cache.set(key, data, _env_float("CACHE_TTL_SECONDS", 300.0))
        return data

    # ------------------------------------------------------------------ #
    # RDAP: GET /domain/{domain} (follows 302 to registry RDAP server)
    # ------------------------------------------------------------------ #
    def rdap_domain(self, domain: str) -> dict[str, Any] | None:
        key = ("rdap", domain)
        cached = self.cache.get(key)
        if cached is not _MISSING:
            with self._lock:
                self.cache_hits += 1
            return cached

        resp = self._get(
            rdap_url(domain),
            accept_404=True,
            attempts=2,
            timeout=_env_float("RDAP_TIMEOUT_SECONDS", 10.0),
            source="rdap.org",
        )
        if resp is None:
            self.cache.set(key, None, _env_float("CACHE_TTL_SECONDS", 300.0))
            return None
        with self._lock:
            self.rdap_requests += 1
        try:
            data = resp.json()
        except ValueError as exc:
            with self._lock:
                self.errors += 1
            raise SourceError(f"RDAP returned invalid JSON for '{domain}'.") from exc
        if not isinstance(data, dict):
            with self._lock:
                self.errors += 1
            raise SourceError(f"RDAP returned an unexpected response shape for '{domain}'.")
        self.cache.set(key, data, _env_float("CACHE_TTL_SECONDS", 300.0))
        return data

    # ------------------------------------------------------------------ #
    # crt.sh: GET /?q=%25.{domain}&output=json  (best-effort, bounded)
    # ------------------------------------------------------------------ #
    def crt_sh(self, domain: str) -> list[dict[str, Any]]:
        key = ("crt", domain)
        cached = self.cache.get(key)
        if cached is not _MISSING:
            with self._lock:
                self.cache_hits += 1
            return cached

        resp = self._get(
            crt_sh_url(domain),
            accept_404=False,
            attempts=2,
            timeout=_env_float("CRT_SH_TIMEOUT_SECONDS", 15.0),
            source="crt.sh",
        )
        assert resp is not None
        with self._lock:
            self.crt_requests += 1
        if len(resp.content) > MAX_CRT_RESPONSE_BYTES:
            with self._lock:
                self.errors += 1
            raise SourceError(
                f"crt.sh response too large for '{domain}' ({len(resp.content)} bytes > {MAX_CRT_RESPONSE_BYTES})."
            )
        try:
            data = resp.json()
        except ValueError:
            # crt.sh serves an HTML "no results" / error page with HTTP 200 in some cases.
            text = (resp.text or "").strip()
            if text.startswith("[") or text == "":
                return []
            with self._lock:
                self.errors += 1
            raise SourceError(f"crt.sh returned non-JSON content for '{domain}'.")
        if not isinstance(data, list):
            with self._lock:
                self.errors += 1
            raise SourceError(f"crt.sh returned an unexpected response shape for '{domain}'.")
        rows = [row for row in data if isinstance(row, dict)]
        self.cache.set(key, rows, _env_float("CRT_SH_TTL_SECONDS", 900.0))
        return rows

    # ------------------------------------------------------------------ #
    # Direct TLS handshake fallback (when crt.sh is down or CT rows are stale)
    # ------------------------------------------------------------------ #
    def tls_certificate(self, domain: str) -> dict[str, Any]:
        key = ("tls", domain)
        cached = self.cache.get(key)
        if cached is not _MISSING:
            with self._lock:
                self.cache_hits += 1
            return cached
        try:
            cert = self._tls_probe(domain)
        except SourceError:
            raise
        except Exception as exc:  # noqa: BLE001 - normalize probe failures
            with self._lock:
                self.errors += 1
            raise SourceError(f"live TLS handshake failed for '{domain}': {exc.__class__.__name__}: {exc}") from exc
        if not isinstance(cert, dict) or not cert.get("not_after"):
            with self._lock:
                self.errors += 1
            raise SourceError(f"live TLS handshake for '{domain}' returned an unusable certificate record.")
        with self._lock:
            self.tls_handshakes += 1
        self.cache.set(key, cert, _env_float("TLS_HANDSHAKE_TTL_SECONDS", 900.0))
        return cert
