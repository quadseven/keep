import json
import socket
import threading
from ipaddress import ip_network

import pytest

from fixtures import TAILNET_CLIENT, TEST_TAILNET
from keep.identity import Gate, Who, localapi_whois

PROXY = "192.0.2.0/31"
PEER = "192.0.2.1"
CLIENT = TAILNET_CLIENT
TEST_IPV6_TAILNET = (ip_network("2001:db8::/32"),)
TOKEN = "TEST-PROXY-TOKEN"


OPERATOR = Who("operator@example.com", "TEST-NODE-1")


def gate(who=OPERATOR, **over):
    fields = dict(
        proxy_token=TOKEN,
        trusted_proxies=[PROXY],
        allowed_logins={"Operator@example.com"},
        allowed_nodes={"TEST-NODE-2"},
        whois=lambda _: who,
        tailnet=TEST_TAILNET,
    )
    fields.update(over)
    return Gate(**fields)


def test_an_allowed_login_gets_in():
    verdict = gate().check(PEER, CLIENT, TOKEN)
    assert verdict.identity == "operator@example.com" and verdict.reason == "ok"


def test_an_allowed_tagged_node_gets_in():
    verdict = gate(Who(None, "TEST-NODE-2", tagged=True)).check(PEER, CLIENT, TOKEN)
    assert verdict.identity == "node:TEST-NODE-2"


@pytest.mark.parametrize(
    "peer,forwarded,token,reason",
    [
        ("203.0.113.9", CLIENT, TOKEN, "untrusted_peer"),
        (None, CLIENT, TOKEN, "untrusted_peer"),
        (PEER, CLIENT, "wrong", "bad_proxy_token"),
        (PEER, CLIENT, None, "bad_proxy_token"),
        (PEER, None, TOKEN, "no_client"),
        (
            PEER,
            f"{CLIENT}, {CLIENT}",
            TOKEN,
            "no_client",
        ),
        (PEER, "not-an-address", TOKEN, "no_client"),
        (PEER, "203.0.113.9", TOKEN, "not_tailnet"),
    ],
)
def test_a_bad_request_is_refused_before_whois(peer, forwarded, token, reason):
    def never(_):
        raise AssertionError("whois must not run")

    verdict = gate(whois=never).check(peer, forwarded, token)
    assert verdict.identity is None and verdict.reason == reason


def test_an_allowed_ipv6_client_gets_in():
    verdict = gate(tailnet=TEST_IPV6_TAILNET).check(PEER, "2001:db8::1", TOKEN)
    assert verdict.identity == "operator@example.com" and verdict.reason == "ok"


@pytest.mark.parametrize(
    "forwarded",
    [
        "2001:db8::1%eth0",
        "2001:db8::1%26x=1",
        "2001:db8::1%eth0&x=1",
        "2001:db8::1%eth0?x=1",
    ],
)
def test_ipv6_scope_id_is_refused_before_whois(forwarded):
    def never(_):
        raise AssertionError("whois must not run")

    verdict = gate(whois=never, tailnet=TEST_IPV6_TAILNET).check(PEER, forwarded, TOKEN)
    assert verdict.identity is None and verdict.reason == "no_client"


@pytest.mark.parametrize(
    "who,reason",
    [
        (None, "unknown_identity"),
        (Who("stranger@example.com", "TEST-NODE-3"), "not_allowed"),
        (Who(None, "TEST-NODE-3"), "not_allowed"),
        (Who(None, "TEST-NODE-3", tagged=True), "tagged_device"),
    ],
)
def test_an_unknown_or_unlisted_identity_is_refused(who, reason):
    verdict = gate(who).check(PEER, CLIENT, TOKEN)
    assert verdict.identity is None and verdict.reason == reason


@pytest.mark.parametrize(
    "over,named",
    [
        ({"proxy_token": ""}, "KEEP_PROXY_TOKEN"),
        ({"trusted_proxies": []}, "KEEP_TRUSTED_PROXY_CIDRS"),
        ({"allowed_logins": set(), "allowed_nodes": set()}, "KEEP_ALLOWED_LOGINS or"),
    ],
)
def test_incomplete_sign_in_config_locks_everyone_out(over, named):
    locked = gate(**over)
    verdict = locked.check(PEER, CLIENT, TOKEN if over.get("proxy_token") != "" else "")
    assert verdict.identity is None and verdict.reason == "not_configured"
    assert any(item.startswith(named) for item in locked.missing)


def serve_whois(path, status, body, received=None):
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(str(path))
    listener.listen(1)

    def run():
        connection, _ = listener.accept()
        request = connection.recv(65536)
        if received is not None:
            received.append(request)
        connection.sendall(
            f"HTTP/1.1 {status} X\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body
        )
        connection.close()

    threading.Thread(target=run, daemon=True).start()


def short(tmp_path_factory):
    return tmp_path_factory.mktemp("w", numbered=True) / "s"


def test_whois_reads_a_login(tmp_path_factory):
    path = short(tmp_path_factory)
    serve_whois(
        path,
        200,
        json.dumps(
            {"Node": {"StableID": "TEST-NODE-1"}, "UserProfile": {"LoginName": "o@example.com"}}
        ).encode(),
    )
    assert localapi_whois(str(path))(CLIENT) == Who("o@example.com", "TEST-NODE-1")


def test_whois_marks_a_tagged_node(tmp_path_factory):
    path = short(tmp_path_factory)
    serve_whois(
        path,
        200,
        json.dumps(
            {
                "Node": {"StableID": "TEST-NODE-1", "Tags": ["tag:x"]},
                "UserProfile": {"LoginName": "o@example.com"},
            }
        ).encode(),
    )
    assert localapi_whois(str(path))(CLIENT) == Who(None, "TEST-NODE-1", tagged=True)


@pytest.mark.parametrize(
    "status,body", [(404, b"{}"), (200, b"not json"), (200, b"{}"), (200, b"[]")]
)
def test_whois_failure_is_no_identity(tmp_path_factory, status, body):
    path = short(tmp_path_factory)
    serve_whois(path, status, body)
    assert localapi_whois(str(path))(CLIENT) is None


def test_a_missing_socket_is_no_identity(tmp_path):
    assert localapi_whois(str(tmp_path / "gone"))(CLIENT) is None


@pytest.mark.parametrize(
    "ip,expected_addr",
    [
        (CLIENT, "198.51.100.5%3A1"),
        ("2001:db8::1", "%5B2001%3Adb8%3A%3A1%5D%3A1"),
        ("2001:db8::1%eth0&x=1", "%5B2001%3Adb8%3A%3A1%25eth0%26x%3D1%5D%3A1"),
    ],
)
def test_whois_url_encodes_addr_query_parameter(tmp_path_factory, ip, expected_addr):
    path = short(tmp_path_factory)
    received = []
    serve_whois(
        path,
        200,
        json.dumps(
            {"Node": {"StableID": "TEST-NODE-1"}, "UserProfile": {"LoginName": "o@example.com"}}
        ).encode(),
        received=received,
    )
    assert localapi_whois(str(path))(ip) == Who("o@example.com", "TEST-NODE-1")
    request_line = received[0].split(b"\r\n", 1)[0].decode()
    assert request_line == f"GET /localapi/v0/whois?addr={expected_addr} HTTP/1.1"


@pytest.mark.parametrize(
    "payload",
    [
        {"Node": "not-a-dict", "UserProfile": {"LoginName": "o@example.com"}},
        {"Node": [], "UserProfile": {"LoginName": "o@example.com"}},
        {"Node": {"StableID": "TEST-NODE-1"}, "UserProfile": "not-a-dict"},
        {"Node": {"StableID": "TEST-NODE-1"}, "UserProfile": []},
        {"Node": {"StableID": ["TEST-NODE-1"]}, "UserProfile": {"LoginName": "o@example.com"}},
        {"Node": {"StableID": 123}, "UserProfile": {"LoginName": "o@example.com"}},
        {"Node": {"StableID": "TEST-NODE-1"}, "UserProfile": {"LoginName": 123}},
        {"Node": {"StableID": "TEST-NODE-1"}, "UserProfile": {"LoginName": ["o@example.com"]}},
        {
            "Node": {"StableID": "TEST-NODE-1", "Tags": "tag:x"},
            "UserProfile": {"LoginName": "o@example.com"},
        },
        {
            "Node": {"StableID": "TEST-NODE-1", "Tags": 1},
            "UserProfile": {"LoginName": "o@example.com"},
        },
        {"Node": {"StableID": ""}, "UserProfile": {"LoginName": ""}},
    ],
)
def test_whois_malformed_field_types_fail_closed(tmp_path_factory, payload):
    path = short(tmp_path_factory)
    serve_whois(path, 200, json.dumps(payload).encode())
    verdict = gate(whois=localapi_whois(str(path))).check(PEER, CLIENT, TOKEN)
    assert verdict.identity is None and verdict.reason == "unknown_identity"


def _whois_body(login: str, node: str) -> bytes:
    return json.dumps({"Node": {"StableID": node}, "UserProfile": {"LoginName": login}}).encode()


class FakeWhoisServer:
    def __init__(self, path, handler):
        self._handler = handler
        self._lock = threading.Lock()
        self.connections = 0
        self._listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._listener.bind(str(path))
        self._listener.listen(16)
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    def _accept_loop(self):
        while True:
            try:
                connection, _ = self._listener.accept()
            except OSError:
                return
            with self._lock:
                self.connections += 1
            threading.Thread(target=self._handle, args=(connection,), daemon=True).start()

    def _handle(self, connection):
        try:
            request = connection.recv(65536)
            status, body = self._handler(request)
            connection.sendall(
                f"HTTP/1.1 {status} X\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body
            )
        finally:
            connection.close()

    def close(self):
        self._listener.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def test_whois_caches_positive_result_within_ttl(tmp_path_factory):
    path = short(tmp_path_factory)
    body = _whois_body("o@example.com", "TEST-NODE-1")
    with FakeWhoisServer(path, lambda _: (200, body)) as server:
        whois = localapi_whois(str(path), ttl_seconds=30.0, clock=lambda: 100.0)
        first = whois(CLIENT)
        second = whois(CLIENT)
        assert first == Who("o@example.com", "TEST-NODE-1")
        assert second == first
        assert server.connections == 1


def test_whois_refreshes_entry_after_ttl_expires(tmp_path_factory):
    path = short(tmp_path_factory)
    now = [100.0]
    responses = iter(
        [
            (200, _whois_body("first@example.com", "TEST-NODE-1")),
            (200, _whois_body("second@example.com", "TEST-NODE-2")),
        ]
    )
    with FakeWhoisServer(path, lambda _: next(responses)) as server:
        whois = localapi_whois(str(path), ttl_seconds=30.0, clock=lambda: now[0])
        assert whois(CLIENT) == Who("first@example.com", "TEST-NODE-1")
        assert server.connections == 1

        now[0] = 129.9
        assert whois(CLIENT) == Who("first@example.com", "TEST-NODE-1")
        assert server.connections == 1

        now[0] = 130.0
        assert whois(CLIENT) == Who("second@example.com", "TEST-NODE-2")
        assert server.connections == 2

        now[0] = 135.0
        assert whois(CLIENT) == Who("second@example.com", "TEST-NODE-2")
        assert server.connections == 2


@pytest.mark.parametrize(
    ("status", "body"),
    [(404, b"{}"), (200, b"not json"), (200, b"{}")],
)
def test_whois_does_not_cache_negative_responses(tmp_path_factory, status, body):
    path = short(tmp_path_factory)
    responses = iter([(status, body), (200, _whois_body("o@example.com", "TEST-NODE-1"))])
    with FakeWhoisServer(path, lambda _: next(responses)) as server:
        whois = localapi_whois(str(path), ttl_seconds=30.0, clock=lambda: 100.0)
        assert whois(CLIENT) is None
        assert server.connections == 1
        assert whois(CLIENT) == Who("o@example.com", "TEST-NODE-1")
        assert server.connections == 2


def test_whois_does_not_cache_missing_socket(tmp_path_factory):
    path = short(tmp_path_factory)
    whois = localapi_whois(str(path), ttl_seconds=30.0, clock=lambda: 100.0)
    assert whois(CLIENT) is None
    with FakeWhoisServer(path, lambda _: (200, _whois_body("o@example.com", "TEST-NODE-1"))) as srv:
        assert whois(CLIENT) == Who("o@example.com", "TEST-NODE-1")
        assert srv.connections == 1


def test_whois_evicts_least_recently_used_entry(tmp_path_factory):
    path = short(tmp_path_factory)
    ip_a, ip_b, ip_c = "198.51.100.1", "198.51.100.2", "198.51.100.3"
    body = _whois_body("o@example.com", "TEST-NODE-1")
    with FakeWhoisServer(path, lambda _: (200, body)) as server:
        whois = localapi_whois(str(path), ttl_seconds=30.0, max_entries=2, clock=lambda: 100.0)
        assert whois(ip_a) == Who("o@example.com", "TEST-NODE-1")
        assert whois(ip_b) == Who("o@example.com", "TEST-NODE-1")
        assert server.connections == 2

        # Touch ip_a so ip_b becomes least recently used.
        assert whois(ip_a) == Who("o@example.com", "TEST-NODE-1")
        assert server.connections == 2

        # Inserting ip_c evicts ip_b, keeping ip_a and ip_c cached.
        assert whois(ip_c) == Who("o@example.com", "TEST-NODE-1")
        assert server.connections == 3
        assert whois(ip_a) == Who("o@example.com", "TEST-NODE-1")
        assert server.connections == 3

        # ip_b was evicted and triggers a fresh socket lookup.
        assert whois(ip_b) == Who("o@example.com", "TEST-NODE-1")
        assert server.connections == 4


@pytest.mark.parametrize("kwargs", [{"ttl_seconds": 0}, {"ttl_seconds": -5.0}, {"max_entries": 0}])
def test_whois_disables_cache_when_ttl_or_max_entries_non_positive(tmp_path_factory, kwargs):
    path = short(tmp_path_factory)
    body = _whois_body("o@example.com", "TEST-NODE-1")
    with FakeWhoisServer(path, lambda _: (200, body)) as server:
        whois = localapi_whois(str(path), clock=lambda: 100.0, **kwargs)
        assert whois(CLIENT) == Who("o@example.com", "TEST-NODE-1")
        assert whois(CLIENT) == Who("o@example.com", "TEST-NODE-1")
        assert server.connections == 2


def test_whois_releases_cache_lock_during_socket_io(tmp_path_factory):
    path = short(tmp_path_factory)
    ip_slow, ip_cached = "198.51.100.1", "198.51.100.2"
    slow_started = threading.Event()
    release_slow = threading.Event()
    slow_who = Who("slow@example.com", "TEST-NODE-1")
    cached_who = Who("cached@example.com", "TEST-NODE-2")

    def handler(request: bytes):
        if ip_slow.encode() in request:
            slow_started.set()
            release_slow.wait(timeout=5.0)
            return 200, _whois_body("slow@example.com", "TEST-NODE-1")
        return 200, _whois_body("cached@example.com", "TEST-NODE-2")

    with FakeWhoisServer(path, handler) as server:
        whois = localapi_whois(str(path), ttl_seconds=30.0, clock=lambda: 100.0)
        assert whois(ip_cached) == cached_who
        assert server.connections == 1

        result = []
        worker = threading.Thread(target=lambda: result.append(whois(ip_slow)))
        worker.start()
        assert slow_started.wait(timeout=2.0)

        # Cache hit for ip_cached must complete without waiting for ip_slow's socket I/O.
        assert whois(ip_cached) == cached_who
        assert server.connections == 2

        release_slow.set()
        worker.join(timeout=2.0)
        assert not worker.is_alive()
        assert result == [slow_who]
