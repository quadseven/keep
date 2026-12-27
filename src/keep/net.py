"""The one way Keep reads a network API.

Every call has a connect timeout and a hard total deadline, TLS is mandatory
and always verified, and redirects are not followed. Failures become
SourceError with a fixed reason, so a reason can never carry a URL, an address
or a credential.
"""

from __future__ import annotations

import http.client
import json
import re
import socket
import ssl
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from functools import lru_cache
from typing import Any, NoReturn
from urllib.parse import SplitResult, urlsplit

from keep.model import SourceError

CONNECT_TIMEOUT = 5.0
READ_TIMEOUT = 15.0
TOTAL_TIMEOUT = 30.0
MAX_BYTES = 32 * 1024 * 1024


@dataclass(frozen=True)
class Limits:
    connect_timeout: float = CONNECT_TIMEOUT
    read_timeout: float = READ_TIMEOUT
    total_timeout: float = TOTAL_TIMEOUT
    max_bytes: int = MAX_BYTES


@lru_cache(maxsize=16)
def _context(trust_pem: str | None) -> ssl.SSLContext:
    if not trust_pem:
        return ssl.create_default_context()
    # A self-signed console leaf cannot chain to a CA and carries no usable
    # name, so that one exact certificate becomes the only trust anchor. The
    # chain is still verified, including expiry.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_verify_locations(cadata=trust_pem)
    context.verify_flags = ssl.VERIFY_X509_PARTIAL_CHAIN
    return context


def _timed_out() -> NoReturn:
    raise TimeoutError("total deadline passed")


def _remaining(deadline: float) -> float:
    """Seconds left before the total deadline, or TimeoutError when none are."""
    left = deadline - time.monotonic()
    if left <= 0:
        _timed_out()
    return left


def _resolve(host: str, port: int, deadline: float) -> list[tuple[Any, ...]]:
    """getaddrinfo, waited on only until the total deadline.

    The lookup cannot be interrupted, so it runs on a daemon thread and a
    stalled one is left to the resolver's own limits while the read fails now.
    """
    found: list[tuple[Any, ...]] = []
    failed: list[Exception] = []

    def lookup() -> None:
        try:
            found.extend(socket.getaddrinfo(host, port, type=socket.SOCK_STREAM))
        except Exception as error:  # noqa: BLE001 - re-raised on the caller's thread
            failed.append(error)

    thread = threading.Thread(target=lookup, name="keep-resolve", daemon=True)
    thread.start()
    thread.join(_remaining(deadline))
    if thread.is_alive():
        _timed_out()
    if failed:
        error = failed[0]
        if isinstance(error, UnicodeError):
            # The lookup cannot encode the address: nothing was written, so
            # the failure is certain and the text carries no part of it.
            raise SourceError("URL has a host name that cannot be encoded") from error
        raise error
    return found


def _connect(parts: SplitResult, limits: Limits, deadline: float) -> socket.socket:
    """A connected socket, with resolution and every attempt inside the deadline."""
    last: OSError = OSError("no address")
    for family, kind, proto, _, address in _resolve(parts.hostname, parts.port or 443, deadline):
        sock = socket.socket(family, kind, proto)
        try:
            sock.settimeout(min(limits.connect_timeout, _remaining(deadline)))
            sock.connect(address)
            return sock
        except OSError as error:
            sock.close()
            if isinstance(error, TimeoutError) and deadline <= time.monotonic():
                raise
            last = error
    raise last


@contextmanager
def _verified_socket(
    parts: SplitResult,
    trust_pem: str | None,
    limits: Limits,
    expired: threading.Event,
    deadline: float,
) -> Iterator[ssl.SSLSocket]:
    """A TLS socket past verification, closed by force at the total deadline.

    The deadline is set before the name lookup, so resolution, every connect
    attempt, the secure context, the handshake and the exchange all share the
    one total budget.
    """
    raw = _connect(parts, limits, deadline)
    raw.settimeout(limits.read_timeout)
    tls = _context(trust_pem).wrap_socket(
        raw, server_hostname=parts.hostname, do_handshake_on_connect=False
    )
    try:
        # After the context, not before: building it is work inside the same
        # budget, and a slow first parse must fail at the time limit.
        left = _remaining(deadline)
    except TimeoutError:
        tls.close()
        raise

    def expire() -> None:
        expired.set()
        try:
            # The plain socket call: SSLSocket.shutdown drops its TLS state
            # while another thread may still be reading through it.
            socket.socket.shutdown(tls, socket.SHUT_RDWR)
        except OSError:
            pass  # The peer already closed; the reader fails either way.

    timer = threading.Timer(left, expire)
    timer.daemon = True
    timer.start()
    try:
        tls.do_handshake()
        yield tls
    finally:
        timer.cancel()
        tls.close()


def _read_body(response: http.client.HTTPResponse, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    size = 0
    while chunk := response.read1(65536):
        size += len(chunk)
        if size > max_bytes:
            # The answer head arrived, so the peer took the request; only the
            # body is unusable, and the delivery cannot be called refused.
            raise SourceError("response too large", uncertain=True)
        chunks.append(chunk)
    if response.length not in (None, 0):
        raise SourceError("response truncated", uncertain=True)
    return b"".join(chunks)


def _answer_error(status: int, any_success: bool) -> SourceError | None:
    """The error for a refused answer, or None for an acceptable one.

    A refused answer is known not to have been taken, except a 408 (the peer
    may still act on what arrived), any 5xx (peer-side), and any 3xx - after
    a post, a redirect may answer a request the peer already took, so it is
    uncertain like a 408."""
    taken = status == 408 or status >= 500 or 300 <= status < 400
    if status in (401, 403):
        return SourceError(f"auth refused (HTTP {status})", uncertain=taken)
    if status != 200 and not (any_success and 200 <= status < 300):
        return SourceError(f"unexpected HTTP {status}", uncertain=taken)
    return None


def _exchange(
    tls: ssl.SSLSocket,
    parts: SplitResult,
    headers: dict[str, str] | None,
    body: bytes | None,
    max_bytes: int,
    *,
    any_success: bool = False,
    write_state: list[bool] | None = None,
) -> bytes:
    """One request/response exchange. Flags ``write_state`` once the request
    began to go out; fetch_json decides uncertainty from that one flag."""
    connection = http.client.HTTPSConnection(parts.hostname, parts.port or 443, context=tls.context)
    connection.sock = tls
    target = parts.path + (f"?{parts.query}" if parts.query else "")
    method = "POST" if body is not None else "GET"
    if write_state is not None:
        write_state[0] = True
    connection.request(method, target, body=body, headers=headers or {})
    response = connection.getresponse()
    error = _answer_error(response.status, any_success)
    if error is not None:
        raise error
    if any_success:
        # The 2xx answer already is the delivery: the body need not be read to
        # the end, and nothing that breaks out of reading it can unsend.
        try:
            return _read_body(response, max_bytes)
        except (OSError, http.client.HTTPException, SourceError):
            return b""
    return _read_body(response, max_bytes)


_HEADER_NAME_RE = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")


def _validate_headers(headers: dict[str, str] | None) -> None:
    """Refuse invalid header names and control-char or non-latin-1 values.

    http.client raises ValueError or UnicodeEncodeError on these inputs,
    quoting the value or escaping fetch_json as an unexpected error. Refusing
    them here keeps header values out of every message and off the wire.
    """
    for name, value in (headers or {}).items():
        if not _HEADER_NAME_RE.fullmatch(name):
            raise SourceError("refused: invalid header name")
        if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
            raise SourceError(f"refused: header {name} has a control character")
        if any(ord(char) > 0xFF for char in value):
            raise SourceError(f"refused: header {name} is not latin-1")


# The request line travels as ASCII: anything outside printable ASCII cannot
# go into it, whether a control character, white space or a letter beyond it.
_URL_PCHAR_RE = re.compile(r"[^\x21-\x7e]")


def _malformed_refusal(url: str) -> str | None:
    """Why the address cannot even be parsed, or None when it can."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return "URL cannot be parsed"
    try:
        # Read for its side effect: a port that is not a number, or one out
        # of range, raises here - before anything is sent - instead of
        # mid-connect with the port text in the error.
        _ = parts.port
    except ValueError:
        return "URL has an unreadable port"
    return None


def url_refusal(url: str) -> str | None:
    """Why the request line cannot carry this address, or None when it can.

    White space, control characters and letters outside ASCII cannot go into
    a request line: the client library refuses them only mid-exchange, past
    the write flag, so they are refused here instead - where the headers are
    - and a post that never left stays a confirmed failure. A malformed
    address - a bracket that does not close, a port that cannot be read, a
    host name that cannot be encoded for the name lookup - is refused the
    same way, with fixed text: no part of the address reaches a reason."""
    malformed = _malformed_refusal(url)
    if malformed is not None:
        return malformed
    parts = urlsplit(url)  # Safe: the probe above parsed this very string.
    if parts.scheme != "https" or not parts.hostname:
        return "not an https URL"
    if any(len(label) > 63 for label in parts.hostname.split(".")):
        return "URL has a host name that cannot be encoded"
    if _URL_PCHAR_RE.search(parts.path or "") or _URL_PCHAR_RE.search(parts.query or ""):
        return "URL has a character the request line cannot carry"
    return None


def _reason(error: Exception) -> str:
    """The fixed, displayable reason for a failed exchange."""
    if isinstance(error, TimeoutError):
        return "timed out"
    if isinstance(error, ssl.SSLError):
        return "TLS error"
    if isinstance(error, http.client.HTTPException):
        return "bad HTTP response"
    return "connection failed"


def _document(data: bytes, any_success: bool) -> Any:
    """The answer body under the strict or the lenient reading.

    Only ``any_success`` - the sender's reading - may take an empty body or
    a body that is not JSON; a reader gets a failed read for both, and both
    failures say the peer took the request."""
    if not data:
        if any_success:
            return None
        raise SourceError("malformed JSON", uncertain=True)
    try:
        return json.loads(data)
    except ValueError as error:
        if any_success:
            return data.decode("utf-8", "replace")
        raise SourceError("malformed JSON", uncertain=True) from error


def fetch_json(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    trust_pem: str | None = None,
    limits: Limits = Limits(),  # noqa: B008 - frozen, shared safely
    any_success: bool = False,
) -> Any:
    """GET, or POST when body is given, and return the parsed JSON document.

    Only a 200 counts, unless ``any_success`` accepts every 2xx with whatever
    body arrives (a webhook owes no JSON) - readers stay strict, senders ask
    for the lenient reading, and a lenient send is delivered once a 2xx is
    seen, even if the time limit fires on the rest of the answer. With
    trust_pem, that certificate is the only one accepted; without it, the
    system trust store and hostname checks apply.
    Errors carry ``uncertain``: true once the request began to go out, false
    only when the peer is known not to have taken it.
    """
    refusal = url_refusal(url)
    if refusal is not None:
        raise SourceError(f"refused: {refusal}")
    parts = urlsplit(url)
    _validate_headers(headers)
    expired = threading.Event()
    deadline = time.monotonic() + limits.total_timeout
    write_state = [False]
    try:
        with _verified_socket(parts, trust_pem, limits, expired, deadline) as tls:
            data = _exchange(
                tls,
                parts,
                headers,
                body,
                limits.max_bytes,
                any_success=any_success,
                write_state=write_state,
            )
    except SourceError:
        raise
    except (OSError, http.client.HTTPException) as error:
        # The one place uncertainty is decided from how far the exchange got:
        # before the first written byte the peer is known not to have taken
        # the request; past it, whether it took it is unknown.
        raise SourceError(
            "timed out" if expired.is_set() else _reason(error), uncertain=write_state[0]
        ) from error
    # The late limit is the reader's alone: a lenient exchange only returns
    # after a 2xx was seen, and a seen 2xx already is the delivery.
    if expired.is_set() and not any_success:
        raise SourceError("timed out", uncertain=write_state[0])
    return _document(data, any_success)
