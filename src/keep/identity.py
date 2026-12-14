"""Who is asking: the tailnet login behind a request, or no one.

A proxy on the tailnet edge sets X-Forwarded-For to the client's tailnet
address and sends a shared secret. The header is believed only with that
secret and only from a trusted proxy address; the address alone is forgeable
by anything sharing the proxy's network namespace. The client address is then
resolved by the node's tailscaled LocalAPI. Everything else is refused.
"""

from __future__ import annotations

import hmac
import http.client
import ipaddress
import json
import logging
import math
import socket
import threading
import time
import urllib.parse
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass

log = logging.getLogger("keep.identity")

TAILNET = (
    ipaddress.ip_network("100.64.0.0/10"),  # leak-guard-allow: reserved range, not a host
    ipaddress.ip_network("fd7a:115c:a1e0::/48"),
)
WHOIS_TIMEOUT = 3.0
MAX_WHOIS_BYTES = 1024 * 1024
DEFAULT_WHOIS_CACHE_TTL_SECONDS = 30.0
DEFAULT_WHOIS_CACHE_MAX_ENTRIES = 256


@dataclass(frozen=True)
class Who:
    login: str | None
    node: str | None
    tagged: bool = False


@dataclass(frozen=True)
class Verdict:
    identity: str | None
    reason: str


def _ip(value: str | None):
    if not value:
        return None
    try:
        addr = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.scope_id is not None:
        return None
    return addr


class Gate:
    def __init__(
        self,
        proxy_token: str,
        trusted_proxies: list[str],
        allowed_logins: set[str],
        allowed_nodes: set[str],
        whois: Callable[[str], Who | None],
        tailnet: tuple = TAILNET,
    ):
        self.token = proxy_token.encode()
        self.trusted = [ipaddress.ip_network(cidr) for cidr in trusted_proxies]
        self.allowed_logins = {login.lower() for login in allowed_logins}
        self.allowed_nodes = set(allowed_nodes)
        self.whois = whois
        self.tailnet = tailnet

    @property
    def missing(self) -> list[str]:
        """The sign-in settings still absent. Any one of them locks the site."""
        gaps = []
        if not self.token:
            gaps.append("KEEP_PROXY_TOKEN")
        if not self.trusted:
            gaps.append("KEEP_TRUSTED_PROXY_CIDRS")
        if not self.allowed_logins and not self.allowed_nodes:
            gaps.append("KEEP_ALLOWED_LOGINS or KEEP_ALLOWED_NODES")
        return gaps

    def _client(self, peer: str | None, forwarded: str | None, token: str | None):
        """The proven client address, or the reason there is none."""
        peer_ip = _ip(peer)
        if peer_ip is None or not any(peer_ip in network for network in self.trusted):
            return None, "untrusted_peer"
        if not hmac.compare_digest((token or "").encode(), self.token):
            return None, "bad_proxy_token"
        client = _ip(forwarded)
        if client is None:
            return None, "no_client"
        if not any(client in network for network in self.tailnet):
            return None, "not_tailnet"
        return client, "ok"

    def _admit(self, who: Who | None) -> Verdict:
        if who is None:
            return Verdict(None, "unknown_identity")
        if who.node and who.node in self.allowed_nodes:
            return Verdict(f"node:{who.node}", "ok")
        if who.tagged:
            return Verdict(None, "tagged_device")
        if not who.login or who.login.lower() not in self.allowed_logins:
            return Verdict(None, "not_allowed")
        return Verdict(who.login, "ok")

    def check(self, peer: str | None, forwarded: str | None, token: str | None) -> Verdict:
        if self.missing:
            return Verdict(None, "not_configured")
        client, reason = self._client(peer, forwarded, token)
        if client is None:
            return Verdict(None, reason)
        return self._admit(self.whois(str(client)))


class _UnixConnection(http.client.HTTPConnection):
    def __init__(self, path: str):
        super().__init__("local-tailscaled.sock", timeout=WHOIS_TIMEOUT)
        self.path_to_socket = path

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(WHOIS_TIMEOUT)
        self.sock.connect(self.path_to_socket)


def _optional_str(value: object) -> tuple[bool, str | None]:
    if value is None:
        return True, None
    if not isinstance(value, str):
        return False, None
    return True, value or None


def _parse_whois(document: object) -> Who | None:
    if not isinstance(document, dict):
        return None
    node = document.get("Node")
    if node is None:
        node = {}
    elif not isinstance(node, dict):
        return None
    profile = document.get("UserProfile")
    if profile is None:
        profile = {}
    elif not isinstance(profile, dict):
        return None
    ok, stable_id = _optional_str(node.get("StableID"))
    if not ok:
        return None
    tags = node.get("Tags")
    if tags is not None and not isinstance(tags, list):
        return None
    if tags:
        return Who(login=None, node=stable_id, tagged=True)
    ok, login = _optional_str(profile.get("LoginName"))
    if not ok:
        return None
    if login is None and stable_id is None:
        return None
    return Who(login=login, node=stable_id)


def _fetch_whois(socket_path: str, ip: str) -> Who | None:
    address = f"[{ip}]:1" if ":" in ip else f"{ip}:1"
    encoded = urllib.parse.quote(address, safe="")
    connection = _UnixConnection(socket_path)
    try:
        connection.request("GET", f"/localapi/v0/whois?addr={encoded}")
        response = connection.getresponse()
        if response.status != 200:
            return None
        return _parse_whois(json.loads(response.read(MAX_WHOIS_BYTES)))
    except (OSError, ValueError, AttributeError, http.client.HTTPException) as error:
        log.error("whois_failed error=%s", type(error).__name__)
        return None
    finally:
        connection.close()


class _WhoisCache:
    """Bounded short-TTL cache for positive tailscaled whois lookups."""

    def __init__(self, ttl_seconds: float, max_entries: int, clock: Callable[[], float]):
        self._ttl = ttl_seconds
        self._max_entries = max_entries
        self._clock = clock
        self._lock = threading.Lock()
        self._entries: OrderedDict[str, tuple[float, Who]] = OrderedDict()

    def get(self, ip: str) -> Who | None:
        with self._lock:
            entry = self._entries.get(ip)
            if entry is None:
                return None
            expires_at, who = entry
            if self._clock() < expires_at:
                self._entries.move_to_end(ip)
                return who
            del self._entries[ip]
            return None

    def put(self, ip: str, who: Who) -> None:
        with self._lock:
            if ip not in self._entries and len(self._entries) >= self._max_entries:
                self._entries.popitem(last=False)
            self._entries[ip] = (self._clock() + self._ttl, who)
            self._entries.move_to_end(ip)


def localapi_whois(
    socket_path: str,
    *,
    ttl_seconds: float = DEFAULT_WHOIS_CACHE_TTL_SECONDS,
    max_entries: int = DEFAULT_WHOIS_CACHE_MAX_ENTRIES,
    clock: Callable[[], float] = time.monotonic,
) -> Callable[[str], Who | None]:
    """A whois(ip) over tailscaled's LocalAPI socket. Any failure is None."""
    if not math.isfinite(ttl_seconds) or ttl_seconds <= 0 or max_entries <= 0:

        def direct_lookup(ip: str) -> Who | None:
            return _fetch_whois(socket_path, ip)

        return direct_lookup

    cache = _WhoisCache(ttl_seconds, max_entries, clock)

    def lookup(ip: str) -> Who | None:
        cached = cache.get(ip)
        if cached is not None:
            return cached
        who = _fetch_whois(socket_path, ip)
        if who is not None:
            cache.put(ip, who)
        return who

    return lookup
