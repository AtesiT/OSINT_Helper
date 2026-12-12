"""Transport layer.

Everything that touches the network goes through :class:`HttpClient` or
:func:`dns_query`. Both are deliberately thin and both are injectable, because:

* tests must never hit the network;
* a source's raw bytes must survive to disk so a bundle can be re-verified;
* a failure has to arrive as a typed :class:`SourceFailure`, not as a bare
  exception that some caller silently swallows.

Only the standard library is used. That is a product decision: an OSINT tool
that drags in forty transitive dependencies is an OSINT tool nobody audits.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import random
import socket
import ssl
import struct
import time
import urllib.error
import urllib.request
import zlib
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping
from urllib.parse import urlencode

from .errors import NotFound, RateLimited, SourceFailure

__all__ = ["Response", "HttpClient", "dns_query", "TcpTLSTransport", "StaticTransport"]

USER_AGENT = "attestkit/0.1 (+https://github.com/AtesiT/OSINT_Helper)"


# --------------------------------------------------------------------------- #
# HTTP
# --------------------------------------------------------------------------- #


@dataclass
class Response:
    """Raw answer from a remote service, with the provenance we need."""

    status: int
    body: bytes
    url: str
    headers: Mapping[str, str] = field(default_factory=dict)
    elapsed_ms: int = 0
    from_cache: bool = False

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.body).hexdigest()

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    def json(self) -> Any:
        try:
            return json.loads(self.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise SourceFailure(f"response was not valid JSON: {exc}", outcome="failed") from exc

    def header(self, name: str, default: str = "") -> str:
        for k, v in self.headers.items():
            if k.lower() == name.lower():
                return v
        return default


class HttpClient:
    """Minimal HTTP client with retries, size caps and honest error typing.

    ``transport`` exists so tests can substitute canned bytes. In production it
    is :class:`TcpTLSTransport`, which rides on ``urllib``.
    """

    def __init__(
        self,
        *,
        timeout: float = 15.0,
        retries: int = 2,
        max_bytes: int = 8 * 1024 * 1024,
        user_agent: str = USER_AGENT,
        transport: "Callable[[str, Mapping[str, str], float, int], Response] | None" = None,
        headers: Mapping[str, str] | None = None,
        backoff: float = 0.4,
    ) -> None:
        self.timeout = timeout
        self.retries = retries
        self.max_bytes = max_bytes
        self.user_agent = user_agent
        self._transport = transport or TcpTLSTransport()
        self._base_headers = {"User-Agent": user_agent, "Accept": "*/*"}
        if headers:
            self._base_headers.update(headers)
        self.backoff = backoff

    def get(self, url: str, *, params: Mapping[str, Any] | None = None, headers: Mapping[str, str] | None = None) -> Response:
        if params:
            sep = "&" if "?" in url else "?"
            url = f"{url}{sep}{urlencode(params, doseq=True)}"
        hdrs = dict(self._base_headers)
        if headers:
            hdrs.update(headers)

        last: Exception | None = None
        for attempt in range(self.retries + 1):
            try:
                return self._transport(url, hdrs, self.timeout, self.max_bytes)
            except RateLimited as exc:
                last = exc
                if attempt >= self.retries:
                    raise
                time.sleep(min(exc.retry_after or self.backoff * (2**attempt), 5.0))
            except SourceFailure as exc:
                last = exc
                # 4xx are not worth retrying except 429 (handled above).
                if exc.outcome == "failed" and "status 4" in str(exc):
                    raise
                if attempt >= self.retries:
                    raise
                time.sleep(self.backoff * (2**attempt) + random.uniform(0, 0.1))
            except Exception as exc:  # defensive: never leak a raw socket error
                last = exc
                if attempt >= self.retries:
                    raise SourceFailure(f"request failed: {type(exc).__name__}: {exc}") from exc
                time.sleep(self.backoff * (2**attempt))
        raise SourceFailure(f"request failed: {last}")  # pragma: no cover

    def post_json(self, url: str, payload: Mapping[str, Any], *, headers: Mapping[str, str] | None = None) -> Response:
        """POST a small JSON body. Used by DNS-over-HTTPS style endpoints."""
        hdrs = dict(self._base_headers)
        hdrs["Content-Type"] = "application/json"
        if headers:
            hdrs.update(headers)
        data = json.dumps(payload).encode("utf-8")
        return self._transport(f"POST {url} {data.decode('utf-8')}", hdrs, self.timeout, self.max_bytes)


class TcpTLSTransport:
    """``urllib``-based transport. Callable so it can be swapped out."""

    def __call__(self, url: str, headers: Mapping[str, str], timeout: float, max_bytes: int) -> Response:
        method = "GET"
        body: bytes | None = None
        if url.startswith("POST "):
            _, rest = url.split(" ", 1)
            target, payload = rest.split(" ", 1)
            url = target
            method = "POST"
            body = payload.encode("utf-8")

        req = urllib.request.Request(url, data=body, method=method)
        for k, v in headers.items():
            req.add_header(k, v)

        ctx = ssl.create_default_context()
        started = time.monotonic()
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                raw = resp.read(max_bytes + 1)
                status = resp.status
                hdrs = dict(resp.headers.items())
                final_url = resp.geturl()
        except urllib.error.HTTPError as exc:
            elapsed = int((time.monotonic() - started) * 1000)
            hint = exc.headers.get("Retry-After") if exc.headers else None
            try:
                retry_after = float(hint) if hint else None
            except (TypeError, ValueError):
                retry_after = None
            if exc.code == 429:
                raise RateLimited(f"HTTP 429 from {url}", retry_after=retry_after) from exc
            if exc.code in (404, 410):
                raise NotFound(f"HTTP {exc.code} from {url}: nothing there") from exc
            raise SourceFailure(f"HTTP status {exc.code} from {url}", detail=str(exc)) from exc
        except (urllib.error.URLError, TimeoutError, ssl.SSLError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            raise SourceFailure(f"network error for {url}: {reason}") from exc

        elapsed = int((time.monotonic() - started) * 1000)
        if len(raw) > max_bytes:
            raise SourceFailure(f"response from {url} exceeded {max_bytes} bytes")
        enc = ""
        for k, v in hdrs.items():
            if k.lower() == "content-encoding":
                enc = v.lower()
        if enc == "gzip":
            raw = gzip.decompress(raw)
        elif enc == "deflate":
            try:
                raw = zlib.decompress(raw)
            except zlib.error:
                raw = zlib.decompress(raw, -zlib.MAX_WBITS)
        return Response(status=status, body=raw, url=final_url, headers=hdrs, elapsed_ms=elapsed)


class StaticTransport:
    """Deterministic transport for tests and for the bundled demo.

    ``routes`` maps a URL prefix (or exact URL) to either bytes, a
    :class:`Response`, or a callable returning either. Unmatched URLs fail the
    way a dead network would, which is what lets the tests exercise the
    "source did not answer" path for real.
    """

    def __init__(self, routes: Mapping[str, Any] | None = None) -> None:
        self.routes = dict(routes or {})
        self.calls: list[str] = []

    def __call__(self, url: str, headers: Mapping[str, str], timeout: float, max_bytes: int) -> Response:
        self.calls.append(url)
        if url.startswith("POST "):
            key_candidates = [url, url.split(" ")[1]]
        else:
            key_candidates = [url]
        for key in key_candidates:
            if key in self.routes:
                return self._materialise(self.routes[key], url)
        # longest prefix wins, so /v1/foo can override /v1/
        for key in sorted(self.routes, key=len, reverse=True):
            if url.startswith(key):
                return self._materialise(self.routes[key], url)
        raise SourceFailure(f"network error for {url}: no route in static transport")

    @staticmethod
    def _materialise(value: Any, url: str) -> Response:
        """Turn a route into a Response, raising for error statuses.

        This mirrors :class:`TcpTLSTransport` exactly. A test double that treats
        a 404 as a successful response would let source bugs pass CI while
        failing in production -- the precise class of dishonesty this project
        exists to prevent, applied to its own tests.
        """
        if callable(value):
            value = value(url)
        if isinstance(value, Response):
            resp = value
        elif isinstance(value, bytes):
            resp = Response(status=200, body=value, url=url)
        elif isinstance(value, str):
            resp = Response(status=200, body=value.encode("utf-8"), url=url)
        elif isinstance(value, (dict, list)):
            resp = Response(status=200, body=json.dumps(value).encode("utf-8"), url=url)
        else:
            raise TypeError(f"unsupported route value: {type(value)!r}")
        if resp.status == 429:
            raise RateLimited(f"HTTP 429 from {url}")
        if resp.status in (404, 410):
            raise NotFound(f"HTTP {resp.status} from {url}: nothing there")
        if resp.status >= 400:
            raise SourceFailure(f"HTTP status {resp.status} from {url}")
        return resp


# --------------------------------------------------------------------------- #
# DNS
# --------------------------------------------------------------------------- #

_TYPE = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "MX": 15, "TXT": 16, "AAAA": 28}


def _encode_name(name: str) -> bytes:
    out = b""
    for part in name.rstrip(".").split("."):
        if not part:
            continue
        raw = part.encode("idna")
        if len(raw) > 63:
            raise SourceFailure(f"DNS label too long: {part!r}")
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def _decode_name(data: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    jumped = False
    end = offset
    hops = 0
    while True:
        if offset >= len(data):
            raise SourceFailure("truncated DNS message")
        length = data[offset]
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                raise SourceFailure("truncated DNS pointer")
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if not jumped:
                end = offset + 2
                jumped = True
            if pointer >= len(data) or hops > 50:
                raise SourceFailure("bad DNS compression pointer")
            offset = pointer
            hops += 1
            continue
        if length == 0:
            offset += 1
            if not jumped:
                end = offset
            break
        labels.append(data[offset + 1 : offset + 1 + length].decode("utf-8", "replace"))
        offset += 1 + length
    return ".".join(labels), end


def dns_query(
    name: str,
    rtype: str = "A",
    *,
    server: str = "8.8.8.8",
    port: int = 53,
    timeout: float = 8.0,
    attempts: int = 2,
) -> dict[str, Any]:
    """Raw DNS over UDP. Returns a dict with ``rcode``/``status``/``answers``.

    Written by hand (no dnspython) to keep the dependency count at zero and to
    make sure we always keep the raw message bytes for provenance.
    """
    rtype = rtype.upper()
    if rtype not in _TYPE:
        raise SourceFailure(f"unsupported DNS record type {rtype}")
    qname = _encode_name(name)
    query_id = random.randint(0, 0xFFFF)
    header = struct.pack(">HHHHHH", query_id, 0x0100, 1, 0, 0, 0)
    packet = header + qname + struct.pack(">HH", _TYPE[rtype], 1)

    last: Exception | None = None
    for _ in range(attempts):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        try:
            sock.sendto(packet, (server, port))
            data, _src = sock.recvfrom(4096)
        except (socket.timeout, TimeoutError, OSError) as exc:
            last = exc
            continue
        finally:
            sock.close()

        if len(data) < 12:
            last = SourceFailure("DNS response too short")
            continue
        rid, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", data[:12])
        if rid != query_id:
            last = SourceFailure("DNS response id mismatch")
            continue
        rcode = flags & 0x000F
        offset = 12
        for _ in range(qd):
            _, offset = _decode_name(data, offset)
            offset += 4
        answers: list[dict[str, Any]] = []
        for _ in range(an):
            rname, offset = _decode_name(data, offset)
            if offset + 10 > len(data):
                break
            rtype_i, rclass, _ttl, rdlen = struct.unpack(">HHIH", data[offset : offset + 10])
            offset += 10
            rdata = data[offset : offset + rdlen]
            offset += rdlen
            value: Any
            if rtype_i in (1, 28):
                try:
                    value = socket.inet_ntop(socket.AF_INET if rtype_i == 1 else socket.AF_INET6, rdata)
                except OSError:
                    value = rdata.hex()
            elif rtype_i == 5 or rtype_i == 2:
                value, _ = _decode_name(data, offset - rdlen)
            elif rtype_i == 15:
                pref = struct.unpack(">H", rdata[:2])[0]
                host, _ = _decode_name(data, offset - rdlen + 2)
                value = f"{pref} {host}"
            elif rtype_i == 16:
                parts = []
                i = 0
                while i < len(rdata):
                    ln = rdata[i]
                    parts.append(rdata[i + 1 : i + 1 + ln].decode("utf-8", "replace"))
                    i += 1 + ln
                value = "".join(parts)
            else:
                value = rdata.hex()
            answers.append({"name": rname.rstrip("."), "type": rtype, "value": value})
        return {
            "status": "NOERROR" if rcode == 0 else f"RCODE{rcode}",
            "rcode": rcode,
            "answers": answers,
            "raw": hashlib.sha256(data).hexdigest(),
            "raw_bytes": len(data),
            # The actual wire bytes, so a bundle can carry the evidence itself.
            # A bundle that ships only a hash of a DNS reply cannot be
            # re-examined later, which defeats its purpose.
            "wire": data,
        }
    raise SourceFailure(f"DNS query for {name}/{rtype} failed: {last}")
