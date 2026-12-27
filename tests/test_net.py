import errno
import functools
import json
import re
import socket
import ssl
import threading
import time
from contextlib import contextmanager
from http.client import HTTPException
from urllib.parse import urlsplit

import pytest
import trustme

from keep import net
from keep.model import SourceError
from keep.net import Limits, _context, fetch_json


@functools.cache
def _tls_identity(name: str = "default") -> tuple[ssl.SSLContext, str]:
    ca = trustme.CA()
    cert = ca.issue_cert("keep.test")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    cert.configure_cert(context)
    return context, cert.cert_chain_pems[0].bytes().decode()


class Server:
    """One local TLS listener that records what it received."""

    def __init__(self, reply=None, stall=False, cert="default", hold=None):
        context, pem = _tls_identity(cert)
        self.pem = pem
        self.received = b""
        self.reply = reply
        self.stall = stall
        self.hold = hold
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        self.context = context
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        try:
            raw, _ = self.listener.accept()
            tls = self.context.wrap_socket(raw, server_side=True)
            self.received = tls.recv(65536)
            # The body can come after the headers. An answer to half a request
            # closes the line on the other half, and the answer is lost.
            length = re.search(rb"(?i)content-length: (\d+)", self.received)
            while length and len(self.received.partition(b"\r\n\r\n")[2]) < int(length[1]):
                if not (more := tls.recv(65536)):
                    break
                self.received += more
            if self.hold is not None:
                self.hold.wait(5)
            if self.stall:
                tls.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
                while True:
                    tls.sendall(b" ")
                    time.sleep(0.01)
            tls.sendall(self.reply)
            tls.close()
        except OSError:
            pass

    def close(self):
        """Stop a server no request reached: connect once so the blocked accept
        returns, let the handshake fail on the closed peer, then join."""
        try:
            socket.create_connection(("127.0.0.1", self.port), timeout=1).close()
        except OSError:
            pass  # Nothing listening any more; the thread has already ended.
        self.thread.join(2)
        self.listener.close()

    @property
    def url(self):
        return f"https://127.0.0.1:{self.port}/api?x=1"


def http(status, body):
    return (f"HTTP/1.1 {status} X\r\nContent-Length: {len(body)}\r\n\r\n").encode() + body


def test_the_trusted_certificate_reads_json():
    server = Server(http(200, json.dumps({"ok": 1}).encode()))
    assert fetch_json(server.url, trust_pem=server.pem) == {"ok": 1}


def test_any_other_certificate_never_gets_the_credential():
    server = Server(http(200, b"{}"))
    other = Server(http(200, b"{}"), cert="other")
    with pytest.raises(SourceError) as caught:
        fetch_json(server.url, headers={"X-API-KEY": "TEST-KEY"}, trust_pem=other.pem)
    assert caught.value.reason == "TLS error"
    server.thread.join(2)
    assert b"TEST-KEY" not in server.received


def test_an_unverified_certificate_is_refused_without_a_trust_pem():
    server = Server(http(200, b"{}"))
    with pytest.raises(SourceError) as caught:
        fetch_json(server.url, headers={"X-API-KEY": "TEST-KEY"})
    assert caught.value.reason == "TLS error"
    assert b"TEST-KEY" not in server.received


def test_plain_http_is_refused():
    with pytest.raises(SourceError) as caught:
        fetch_json("http://192.0.2.1/api", headers={"X-API-KEY": "TEST-KEY"})
    assert caught.value.reason == "refused: not an https URL"


@pytest.mark.parametrize(
    "status,reason",
    [
        (401, "auth refused (HTTP 401)"),
        (403, "auth refused (HTTP 403)"),
        (302, "unexpected HTTP 302"),
        (500, "unexpected HTTP 500"),
    ],
)
def test_only_a_200_counts(status, reason):
    server = Server(http(status, b"{}"))
    with pytest.raises(SourceError) as caught:
        fetch_json(server.url, trust_pem=server.pem)
    assert caught.value.reason == reason


def test_a_bad_payload_is_a_failure():
    server = Server(http(200, b"<html>not json"))
    with pytest.raises(SourceError) as caught:
        fetch_json(server.url, trust_pem=server.pem)
    assert caught.value.reason == "malformed JSON"


def test_a_truncated_body_is_a_failure():
    server = Server(b"HTTP/1.1 200 X\r\nContent-Length: 100\r\n\r\n{}")
    with pytest.raises(SourceError) as caught:
        fetch_json(server.url, trust_pem=server.pem)
    assert caught.value.reason in ("response truncated", "bad HTTP response")


def test_an_oversized_body_is_a_failure():
    server = Server(http(200, b"[" + b"1," * 1000 + b"1]"))
    with pytest.raises(SourceError) as caught:
        fetch_json(server.url, trust_pem=server.pem, limits=Limits(max_bytes=100))
    assert caught.value.reason == "response too large"


def test_a_server_that_drips_forever_hits_the_total_deadline():
    server = Server(stall=True)
    started = time.monotonic()
    try:
        with pytest.raises(SourceError) as caught:
            fetch_json(
                server.url, trust_pem=server.pem, limits=Limits(read_timeout=5, total_timeout=0.05)
            )
    finally:
        server.close()
    assert caught.value.reason == "timed out"
    assert time.monotonic() - started < 1


def test_a_silent_server_times_out():
    listener = socket.create_server(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    try:
        with pytest.raises(SourceError) as caught:
            fetch_json(
                f"https://127.0.0.1:{port}/", limits=Limits(read_timeout=0.05, total_timeout=1)
            )
    finally:
        listener.close()
    assert caught.value.reason == "timed out"


def test_a_refused_connection_is_a_failure():
    probe = socket.create_server(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    with pytest.raises(SourceError) as caught:
        fetch_json(f"https://127.0.0.1:{port}/")
    assert caught.value.reason == "connection failed"


def test_ssl_context_is_reused_for_the_same_trust_anchor():
    first = Server(http(200, b"{}"))
    second = Server(http(200, b"{}"), cert="other")
    assert _context(None) is _context(None)
    assert _context(first.pem) is _context(first.pem)
    assert _context(first.pem) is not _context(second.pem)


@pytest.mark.parametrize(
    "value", ["TEST-KEY\n", "TEST-KEY\r\n", "TEST\nKEY", "TEST-KEY\x00", "TEST-KEY\x7f"]
)
def test_a_header_value_with_a_control_character_fails_closed_without_the_value(value):
    # A secret mounted from a file often ends in a newline. http.client refuses
    # it with a ValueError that quotes the whole value, which escaped as an
    # unexpected error and was logged with its traceback.
    server = Server(http(200, b"{}"))
    try:
        with pytest.raises(SourceError) as caught:
            fetch_json(server.url, headers={"X-API-KEY": value}, trust_pem=server.pem)
    finally:
        server.close()
    assert caught.value.reason == "refused: header X-API-KEY has a control character"
    assert "TEST" not in caught.value.reason
    assert b"TEST" not in server.received
    assert not server.thread.is_alive()


@pytest.mark.parametrize("value", ["TEST\u2014KEY", "TEST-KEY\u200b"])
def test_a_header_value_with_a_non_latin1_character_fails_closed_without_the_value(value):
    # A smart dash or zero-width space pasted into a credential makes
    # http.client raise UnicodeEncodeError, which would escape fetch_json.
    server = Server(http(200, b"{}"))
    try:
        with pytest.raises(SourceError) as caught:
            fetch_json(server.url, headers={"X-API-KEY": value}, trust_pem=server.pem)
        assert server.thread.is_alive()
    finally:
        server.close()
    assert caught.value.reason == "refused: header X-API-KEY is not latin-1"
    assert "TEST" not in caught.value.reason
    assert server.received == b""
    assert not server.thread.is_alive()


@pytest.mark.parametrize(
    "name",
    [
        "",
        "X-API-KEY\r\nX-Extra: 1",
        "X-API-KEY\n",
        "X API KEY",
        "X-API-KEY:extra",
        "X-API-\u00e9",
    ],
)
def test_an_invalid_header_name_fails_closed_before_connecting(name):
    server = Server(http(200, b"{}"))
    try:
        with pytest.raises(SourceError) as caught:
            fetch_json(server.url, headers={name: "TEST-KEY"}, trust_pem=server.pem)
        assert server.thread.is_alive()
    finally:
        server.close()
    assert caught.value.reason == "refused: invalid header name"
    assert "TEST" not in caught.value.reason
    assert server.received == b""
    assert not server.thread.is_alive()


def test_a_slow_name_lookup_counts_against_the_total_deadline(monkeypatch):
    """The total deadline started only once the connection was open, so name
    resolution and every connect attempt ran outside it, and a resolver that
    stalled held the collector past TOTAL_TIMEOUT."""
    server = Server(http(200, json.dumps({"ok": 1}).encode()))
    real = socket.getaddrinfo
    release = threading.Event()

    def slow(*args, **kwargs):
        release.wait(2)
        return real(*args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", slow)
    started = time.monotonic()
    try:
        with pytest.raises(SourceError) as caught:
            fetch_json(server.url, trust_pem=server.pem, limits=Limits(total_timeout=0.05))
    finally:
        release.set()
        monkeypatch.undo()
        server.close()
    assert caught.value.reason == "timed out"
    assert time.monotonic() - started < 1


def test_a_slow_connect_counts_against_the_total_deadline(monkeypatch):
    """A connect that takes most of its own timeout leaves the exchange only
    what is left of the total deadline, not a fresh one."""
    server = Server(http(200, json.dumps({"ok": 1}).encode()))
    real = socket.socket.connect

    def slow(self, address):
        time.sleep(0.08)
        return real(self, address)

    monkeypatch.setattr(socket.socket, "connect", slow)
    started = time.monotonic()
    try:
        with pytest.raises(SourceError) as caught:
            fetch_json(server.url, trust_pem=server.pem, limits=Limits(total_timeout=0.05))
    finally:
        monkeypatch.undo()
        server.close()
    assert caught.value.reason == "timed out"
    assert time.monotonic() - started < 1


def test_a_dns_resolution_failure_fails_closed(monkeypatch):
    def fail_resolve(*args, **kwargs):
        raise socket.gaierror(socket.EAI_NONAME, "name not known")

    monkeypatch.setattr(socket, "getaddrinfo", fail_resolve)
    with pytest.raises(SourceError) as caught:
        fetch_json("https://missing.example.test/api")
    assert caught.value.reason == "connection failed"
    assert isinstance(caught.value.__cause__, socket.gaierror)


def test_connect_closes_failed_socket_and_falls_back_to_next_address(monkeypatch):
    server = Server(http(200, json.dumps({"ok": 1}).encode()))
    attempted = []
    failed_sockets = []
    closed_sockets = []
    real_connect = socket.socket.connect
    real_close = socket.socket.close

    def fake_getaddrinfo(host, port, type=0):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("192.0.2.1", server.port)),
            (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("127.0.0.1", server.port)),
        ]

    def spy_connect(self, address):
        attempted.append(address)
        if address == ("192.0.2.1", server.port):
            failed_sockets.append(self)
            raise ConnectionRefusedError("refused")
        return real_connect(self, address)

    def spy_close(self):
        closed_sockets.append(self)
        return real_close(self)

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr(socket.socket, "connect", spy_connect)
    monkeypatch.setattr(socket.socket, "close", spy_close)
    try:
        result = fetch_json(f"https://keep.test:{server.port}/api", trust_pem=server.pem)
    finally:
        server.thread.join(2)
        server.listener.close()

    assert result == {"ok": 1}
    assert attempted == [("192.0.2.1", server.port), ("127.0.0.1", server.port)]
    assert len(failed_sockets) == 1
    assert failed_sockets[0] in closed_sockets


def test_connect_stops_after_timeout_when_total_deadline_has_elapsed(monkeypatch):
    created = []
    attempted = []
    closed = []
    real_socket = socket.socket

    class TrackingSocket(real_socket):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            created.append(self)

        def connect(self, address):
            attempted.append(address)
            time.sleep(0.08)
            raise TimeoutError("timed out")

        def close(self):
            closed.append(self)
            super().close()

    def fake_getaddrinfo(host, port, type=0):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("192.0.2.1", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("192.0.2.2", 443)),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr(socket, "socket", TrackingSocket)

    with pytest.raises(SourceError) as caught:
        fetch_json("https://keep.test/api", limits=Limits(connect_timeout=0.05, total_timeout=0.05))
    assert caught.value.reason == "timed out"
    assert len(created) == 1
    assert attempted == [("192.0.2.1", 443)]
    assert created[0] in closed


def test_a_malformed_http_response_fails_closed():
    server = Server(b"NOT-HTTP\r\n\r\n")
    try:
        with pytest.raises(SourceError) as caught:
            fetch_json(server.url, trust_pem=server.pem)
    finally:
        server.thread.join(2)
        server.listener.close()
    assert caught.value.reason == "bad HTTP response"
    assert isinstance(caught.value.__cause__, HTTPException)


def test_total_deadline_expiry_during_exchange_raises_timed_out():
    hold = threading.Event()
    server = Server(reply=b"", hold=hold)
    started = time.monotonic()
    try:
        with pytest.raises(SourceError) as caught:
            fetch_json(
                server.url,
                trust_pem=server.pem,
                limits=Limits(read_timeout=5, total_timeout=0.1),
            )
    finally:
        hold.set()
        server.thread.join(2)
        server.listener.close()
    assert caught.value.reason == "timed out"
    assert time.monotonic() - started < 1.0


def test_total_deadline_expiry_just_as_exchange_returns_raises_timed_out(monkeypatch):
    server = Server(http(200, json.dumps({"ok": 1}).encode()))
    timer_fired = threading.Event()
    real_shutdown = socket.socket.shutdown
    real_exchange = net._exchange

    def spy_shutdown(self, how):
        try:
            return real_shutdown(self, how)
        finally:
            timer_fired.set()

    def slow_return(*args, **kwargs):
        data = real_exchange(*args, **kwargs)
        assert timer_fired.wait(2)
        return data

    monkeypatch.setattr(socket.socket, "shutdown", spy_shutdown)
    monkeypatch.setattr(net, "_exchange", slow_return)
    try:
        with pytest.raises(SourceError) as caught:
            fetch_json(server.url, trust_pem=server.pem, limits=Limits(total_timeout=0.05))
    finally:
        server.thread.join(2)
        server.listener.close()
    assert caught.value.reason == "timed out"


def test_exchange_does_not_create_a_default_ssl_context(monkeypatch):
    server = Server(http(200, json.dumps({"ok": 1}).encode()))
    _context(server.pem)

    def fail_default_context(*args, **kwargs):
        raise AssertionError("unexpected default SSLContext creation")

    monkeypatch.setattr(ssl, "_create_default_https_context", fail_default_context)
    monkeypatch.setattr(ssl, "create_default_context", fail_default_context)
    try:
        assert fetch_json(server.url, trust_pem=server.pem) == {"ok": 1}
    finally:
        server.close()


def test_verified_socket_expire_ignores_oserror_from_shutdown(monkeypatch):
    shutdown_calls = []
    timers = []

    class FakeRawSocket:
        def __init__(self):
            self.timeout = None
            self.closed = False

        def settimeout(self, timeout):
            self.timeout = timeout

        def close(self):
            self.closed = True

    class FakeTLSSocket:
        def __init__(self):
            self.handshake_done = False
            self.closed = False

        def do_handshake(self):
            self.handshake_done = True

        def close(self):
            self.closed = True

    class FakeContext:
        def __init__(self, tls_sock):
            self.tls_sock = tls_sock

        def wrap_socket(self, sock, *, server_hostname=None, do_handshake_on_connect=True):
            assert sock is raw_sock
            assert server_hostname == "example.com"
            assert do_handshake_on_connect is False
            return self.tls_sock

    class FakeTimer:
        def __init__(self, interval, function):
            self.interval = interval
            self.function = function
            self.daemon = False
            self.started = False
            self.cancelled = False
            timers.append(self)

        def start(self):
            self.started = True

        def cancel(self):
            self.cancelled = True

    def failing_shutdown(sock, how):
        shutdown_calls.append((sock, how))
        raise OSError(errno.ENOTCONN, "transport endpoint is not connected")

    raw_sock = FakeRawSocket()
    tls_sock = FakeTLSSocket()
    expired = threading.Event()
    parts = urlsplit("https://example.com/api")

    monkeypatch.setattr(net, "_connect", lambda *args, **kwargs: raw_sock)
    monkeypatch.setattr(net, "_context", lambda trust_pem: FakeContext(tls_sock))
    monkeypatch.setattr(threading, "Timer", FakeTimer)
    monkeypatch.setattr(socket.socket, "shutdown", failing_shutdown)

    with net._verified_socket(parts, None, Limits(), expired, time.monotonic() + 5.0) as tls:
        assert tls is tls_sock
        assert tls_sock.handshake_done is True
        assert len(timers) == 1
        assert timers[0].daemon is True
        assert timers[0].started is True
        assert not expired.is_set()
        timers[0].function()
        assert expired.is_set()

    assert shutdown_calls == [(tls_sock, socket.SHUT_RDWR)]
    assert timers[0].cancelled is True
    assert tls_sock.closed is True


def test_fetch_json_times_out_cleanly_when_expire_shutdown_raises_oserror(monkeypatch):
    server = Server(http(200, json.dumps({"ok": 1}).encode()))
    timer_fired = threading.Event()
    timers = []
    thread_errors = []
    real_timer = threading.Timer
    real_exchange = net._exchange

    def capture_timer(interval, function, *args, **kwargs):
        timer = real_timer(interval, function, *args, **kwargs)
        timers.append(timer)
        return timer

    def failing_shutdown(self, how):
        timer_fired.set()
        raise OSError(errno.ENOTCONN, "transport endpoint is not connected")

    def slow_return(*args, **kwargs):
        data = real_exchange(*args, **kwargs)
        assert timer_fired.wait(2)
        return data

    monkeypatch.setattr(threading, "Timer", capture_timer)
    monkeypatch.setattr(threading, "excepthook", thread_errors.append)
    monkeypatch.setattr(socket.socket, "shutdown", failing_shutdown)
    monkeypatch.setattr(net, "_exchange", slow_return)
    try:
        with pytest.raises(SourceError) as caught:
            fetch_json(server.url, trust_pem=server.pem, limits=Limits(total_timeout=0.05))
    finally:
        for timer in timers:
            timer.join(2)
        server.thread.join(2)
        server.listener.close()

    assert caught.value.reason == "timed out"
    assert thread_errors == []


@pytest.mark.parametrize(
    "status,taken",
    [
        (303, True),
        (307, True),
        (400, False),
        (403, False),
        (408, True),
        (500, True),
        (503, True),
    ],
)
def test_an_answer_says_whether_the_peer_may_have_taken_the_message(status, taken):
    # A refused answer is known not to have been taken, except a 408 (the
    # peer may still act on what arrived), the 5xx family, and a 3xx: after
    # a post, a redirect may answer a request the peer already took.
    server = Server(http(status, b"no"))
    try:
        with pytest.raises(SourceError) as caught:
            fetch_json(server.url, trust_pem=server.pem)
    finally:
        server.close()
    assert caught.value.uncertain is taken


def test_an_address_the_request_line_cannot_carry_is_refused_before_a_byte(monkeypatch):
    # White space or a control character cannot go into a request line. The
    # refusal belongs with the header refusals - before the write flag - so
    # a post that never left is a confirmed failure, not an uncertainty.
    monkeypatch.setattr(
        net,
        "_verified_socket",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("no socket expected")),
    )
    for bad in ("https://hooks.example.com/a b", "https://hooks.example.com/a?x=1\x7f"):
        with pytest.raises(SourceError) as caught:
            fetch_json(bad, body=b"x")
        assert caught.value.uncertain is False
        assert caught.value.reason.startswith("refused: ")


@pytest.mark.parametrize(
    "bad",
    ["https://hooks.example.com:TEST-NOT-A-PORT/x", "https://[::1/x"],
)
def test_a_url_the_parser_cannot_read_is_refused_with_a_fixed_reason(bad):
    # A port that is not a number, or a bracket that does not close, makes
    # the parser itself raise - and the raw error carries part of the URL.
    # The refusal belongs where the other address refusals live: fixed text,
    # certain failure, nothing of the address in the reason.
    with pytest.raises(SourceError) as caught:
        fetch_json(bad, body=b"x")
    assert caught.value.uncertain is False
    assert caught.value.reason.startswith("refused: ")
    assert "TEST-NOT-A-PORT" not in caught.value.reason
    assert "::1" not in caught.value.reason


@pytest.mark.parametrize(
    "bad",
    ["https://hooks.example.com/caf\xe9", "https://hooks.example.com/a?x=\u2014"],
)
def test_an_address_with_a_character_outside_the_request_line_is_refused_before_a_byte(
    monkeypatch, bad
):
    # The request line travels as ASCII: a letter outside it makes the client
    # library raise mid-exchange, past the write flag, and a message that
    # never left would stay quiet as an uncertainty. The refusal belongs in
    # the gate, with the other address refusals.
    monkeypatch.setattr(
        net,
        "_verified_socket",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("no socket expected")),
    )
    with pytest.raises(SourceError) as caught:
        fetch_json(bad, body=b"x")
    assert caught.value.uncertain is False
    assert caught.value.reason.startswith("refused: ")


def test_a_host_name_of_an_unencodable_length_is_refused_before_a_byte(monkeypatch):
    # A host label longer than 63 letters cannot be encoded for the name
    # lookup at all: the refusal belongs in the gate, before any socket.
    monkeypatch.setattr(
        net,
        "_verified_socket",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("no socket expected")),
    )
    with pytest.raises(SourceError) as caught:
        fetch_json("https://" + "a" * 64 + ".example.com/", body=b"x")
    assert caught.value.uncertain is False
    assert caught.value.reason.startswith("refused: ")


def test_a_host_name_only_the_name_lookup_refuses_is_a_fixed_failure():
    # A label the gate lets through - within the 63-letter limit - can grow
    # past that limit when the name lookup encodes it: the lookup's refusal
    # is a fixed, certain failure, never a raw encoder error.
    with pytest.raises(SourceError) as caught:
        fetch_json("https://" + "\xe9" * 63 + ".example.com/", body=b"x")
    assert caught.value.uncertain is False
    assert caught.value.reason == "URL has a host name that cannot be encoded"


def test_time_spent_building_the_tls_context_counts_against_the_total_limit(monkeypatch):
    server = Server(http(200, json.dumps({"ok": 1}).encode()))
    real_context = net._context

    def slow_context(trust_pem):
        time.sleep(0.2)
        return real_context(trust_pem)

    monkeypatch.setattr(net, "_context", slow_context)
    try:
        with pytest.raises(SourceError) as caught:
            fetch_json(
                server.url, trust_pem=server.pem, limits=Limits(read_timeout=5, total_timeout=0.05)
            )
    finally:
        server.close()
    assert caught.value.reason == "timed out"


def test_a_failed_handshake_is_known_not_taken():
    server = Server(http(200, b"{}"))
    other = Server(http(200, b"{}"), cert="other")
    try:
        with pytest.raises(SourceError) as caught:
            fetch_json(server.url, trust_pem=other.pem)
    finally:
        other.close()
        server.thread.join(2)
        server.listener.close()
    assert caught.value.reason == "TLS error"
    assert caught.value.uncertain is False


def test_a_sender_gets_any_2xx_with_whatever_body_arrives():
    # A webhook owes no JSON: the lenient reading accepts every 2xx and
    # hands back what came, parsed when it parses.
    empty = Server(http(204, b""))
    try:
        assert fetch_json(empty.url, trust_pem=empty.pem, any_success=True) is None
    finally:
        empty.close()
    plain = Server(http(202, b"ok"))
    try:
        assert fetch_json(plain.url, trust_pem=plain.pem, any_success=True) == "ok"
    finally:
        plain.close()
    payload = Server(http(200, b'{"sent":true}'))
    try:
        assert fetch_json(payload.url, trust_pem=payload.pem, any_success=True) == {"sent": True}
    finally:
        payload.close()


def test_a_strict_reader_still_rejects_a_non_json_2xx_as_uncertain():
    # Readers keep the strict 200-and-JSON reading; the field still says the
    # peer took the message.
    server = Server(http(200, b"ok"))
    try:
        with pytest.raises(SourceError) as caught:
            fetch_json(server.url, trust_pem=server.pem)
    finally:
        server.close()
    assert caught.value.reason == "malformed JSON"
    assert caught.value.uncertain is True


def _wired_read(monkeypatch, status, read1):
    """A connection whose answer head arrives on its own but whose body read
    is whatever ``read1`` does - for breaks that a clean FIN never produces."""

    class Reply:
        length = None

        def __init__(self):
            self.status = status

        def read1(self, size):
            return read1(size)

    class Connection:
        def __init__(self, *args, **kwargs):
            pass

        def request(self, *args, **kwargs):
            pass

        def getresponse(self):
            return Reply()

    class Plug:
        context = None

    @contextmanager
    def verified(*args, **kwargs):
        yield Plug()

    monkeypatch.setattr(net, "_verified_socket", verified)
    monkeypatch.setattr(net.http.client, "HTTPSConnection", Connection)


def test_a_strict_reader_refuses_an_empty_answer():
    # Only the lenient sender reading may take an empty body; for a reader an
    # empty answer is a broken one, never a document.
    server = Server(http(200, b""))
    try:
        with pytest.raises(SourceError) as caught:
            fetch_json(server.url, trust_pem=server.pem)
    finally:
        server.close()
    assert caught.value.reason == "malformed JSON"


def test_an_empty_answer_still_satisfies_a_lenient_sender():
    server = Server(http(200, b""))
    try:
        assert fetch_json(server.url, trust_pem=server.pem, any_success=True) is None
    finally:
        server.close()


@pytest.mark.parametrize("error", [ConnectionResetError, TimeoutError])
def test_a_break_while_the_answer_is_read_is_never_confirmed_not_taken(monkeypatch, error):
    # The answer head arrived, so the request went out; however the body read
    # breaks, nobody may call the delivery known not to have been taken.
    def broken(size):
        raise error()

    _wired_read(monkeypatch, 200, broken)
    with pytest.raises(SourceError) as caught:
        fetch_json("https://reader.example.com/devices")
    assert caught.value.uncertain is True


def test_a_lenient_sender_whose_answer_breaks_while_being_read_is_delivered(monkeypatch):
    # The 2xx head already is the delivery: the body need not be read to the
    # end, and a break out of it cannot unsend the message.
    def broken(size):
        raise ConnectionResetError()

    _wired_read(monkeypatch, 200, broken)
    assert fetch_json("https://hooks.example.com/x", body=b"{}", any_success=True) is None


def _wired_answer_that_outlives_its_limit(monkeypatch):
    """A 2xx answer whose body read outlasts the total time limit: the limit
    fires while the body is still being read."""

    class Reply:
        status = 200
        length = None

        def read1(self, size):
            time.sleep(0.3)
            raise ConnectionResetError()

    class Connection:
        def __init__(self, *args, **kwargs):
            pass

        def request(self, *args, **kwargs):
            pass

        def getresponse(self):
            return Reply()

    class Plug:
        context = None

    @contextmanager
    def verified(parts, pem, limits, expired, deadline):
        threading.Timer(0.1, expired.set).start()
        yield Plug()

    monkeypatch.setattr(net, "_verified_socket", verified)
    monkeypatch.setattr(net.http.client, "HTTPSConnection", Connection)


def test_a_slow_answer_after_a_2xx_head_is_still_a_delivery(monkeypatch):
    # The time limit firing while a lenient body is still arriving cannot
    # turn a seen 2xx into a failure: the message is already out.
    _wired_answer_that_outlives_its_limit(monkeypatch)
    assert fetch_json("https://hooks.example.com/x", body=b"{}", any_success=True) is None


def test_a_reader_out_of_time_while_the_body_is_read_still_fails(monkeypatch):
    # Readers keep the time limit exactly as it is: past the limit a strict
    # read is a timed-out failure, and it says the request went out.
    _wired_answer_that_outlives_its_limit(monkeypatch)
    with pytest.raises(SourceError) as caught:
        fetch_json("https://reader.example.com/devices")
    assert caught.value.reason == "timed out"
    assert caught.value.uncertain is True
