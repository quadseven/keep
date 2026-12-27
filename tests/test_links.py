"""Tests for reviewed external graph and rollout links on findings (#109)."""

from __future__ import annotations

import http.server
import re
import sqlite3
import threading
from contextlib import closing, contextmanager
from dataclasses import replace
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from fixtures import TAILNET_CLIENT, TEST_TAILNET, mac
from keep import api
from keep.collectors import Collector
from keep.identity import Gate, Who
from keep.inventory import Device, Finding, Severity, View, build
from keep.links import Destinations, safe_url
from keep.model import (
    Kind,
    Observation,
    ProtectionReport,
    SourceRecord,
    SourceState,
    SupportReport,
)
from keep.page import inventory_page
from keep.runner import Runner
from keep.web import create_app
from test_appliances import _freeze_now, _storage_observation
from test_connectors import _connector_obs, _report
from test_web import HEADERS, NOW, SECURITY_SCHEMA, TOKEN, obs, ok_record


class _StaticCollector(Collector):
    name = "Action1"

    def __init__(self, observations: list[Observation]):
        self._observations = observations

    def missing(self) -> list[str]:
        return []

    def collect(self) -> list[Observation]:
        return list(self._observations)


def _make_gate() -> Gate:
    return Gate(
        proxy_token=TOKEN,
        trusted_proxies=["127.0.0.1/32"],
        allowed_logins={"operator@example.com"},
        allowed_nodes={"node-test-1"},
        whois=lambda ip: (
            Who(login="operator@example.com", node="node-test-1") if ip == TAILNET_CLIENT else None
        ),
        tailnet=TEST_TAILNET,
    )


@pytest.fixture
def owner_security_db(tmp_path: Path) -> Path:
    path = tmp_path / "security.sqlite3"
    with closing(sqlite3.connect(path)) as db:
        db.executescript(SECURITY_SCHEMA.read_text(encoding="ascii"))
        db.executescript("""
            INSERT INTO people (id, name) VALUES (1, 'TEST-OPERATOR');
            INSERT INTO device_owners (person_id, source, source_ref, label) VALUES
                (1, 'Action1', 'TEST-REF-1', 'TEST-OWNER-LABEL');
        """)
    return path


def _app_client(
    records: list[SourceRecord],
    *,
    destinations: Destinations | None = None,
    security_db=None,
) -> TestClient:
    class _StaticRunner:
        def __init__(self) -> None:
            self.thread = threading.current_thread()

        def snapshot(self):
            return records, []

        def snapshot_with_generation(self):
            return records, [], 1

    app = create_app(
        _make_gate(),
        _StaticRunner(),  # type: ignore[arg-type]
        security_db=security_db,
        destinations=destinations,
    )
    return TestClient(app, client=("127.0.0.1", 5000))


def _agree_client(owner_security_db):
    """A workstation and a switch, both linked to reviewed destinations."""
    offline_at = NOW - timedelta(hours=2)
    host = Observation(
        source="Action1",
        ref="TEST-REF-1",
        observed_at=NOW,
        kind=Kind.COMPUTER,
        name="TEST-WORKSTATION",
        serial="TEST-SERIAL-0001",
        macs=(mac(1),),
        online=False,
        last_seen=offline_at,
        updates_critical=2,
        updates_other=0,
        vulns_critical=1,
        vulns_other=0,
        reboot_required=True,
        link=None,
    )
    switch = Observation(
        source="UniFi",
        ref="TEST-SW-1",
        observed_at=NOW,
        kind=Kind.NETWORK_DEVICE,
        name="TEST-SWITCH",
        macs=(mac(2),),
        online=True,
        firmware_pending=True,
        firmware_target="7.1.0",
        link=None,
    )
    destinations = Destinations(
        graph_url="https://graphs.example.com/hosts/{ref}",
        rollout_url="https://rollout.example.com/updates?source={source}&ref={ref}",
        allowed_hosts=frozenset({"graphs.example.com", "rollout.example.com"}),
    )
    records = [ok_record(host, name="Action1"), ok_record(switch, name="UniFi")]
    return _app_client(
        records, destinations=destinations, security_db=owner_security_db
    ), offline_at


def test_reviewed_destinations_open_from_the_correct_finding_in_the_read_api(
    owner_security_db,
):
    # Ticket #109 box 1: a reviewed secure destination opens from the correct finding.
    web, _ = _agree_client(owner_security_db)

    api_devices = web.get("/api/v1/devices", headers=HEADERS).json()["devices"]
    by_name = {device["name"]: device for device in api_devices}
    ws_findings = {item["kind"]: item for item in by_name["TEST-WORKSTATION"]["findings"]}
    assert ws_findings["offline"]["action"] == "Open graph"
    assert ws_findings["offline"]["link"] == "https://graphs.example.com/hosts/TEST-REF-1"
    for kind in ("vulnerability", "updates", "reboot"):
        assert ws_findings[kind]["action"] == "Open rollout"
        assert (
            ws_findings[kind]["link"]
            == "https://rollout.example.com/updates?source=Action1&ref=TEST-REF-1"
        )
    sw_finding = by_name["TEST-SWITCH"]["findings"][0]
    assert sw_finding["kind"] == "firmware"
    assert sw_finding["action"] == "Open rollout"
    assert sw_finding["link"] == "https://rollout.example.com/updates?source=UniFi&ref=TEST-SW-1"


def test_the_inventory_and_security_pages_agree_with_the_read_api(owner_security_db):
    # Ticket #109 box 1: the page and security views agree on the action and link.
    web, offline_at = _agree_client(owner_security_db)

    # Inventory HTML page: both action label and href, preserving <time>.
    page_html = web.get("/", headers=HEADERS).text
    assert (
        '<a href="https://graphs.example.com/hosts/TEST-REF-1" rel="noreferrer" '
        'aria-label="Open graph for TEST-WORKSTATION">Open graph</a>'
    ) in page_html
    assert (
        '<a href="https://rollout.example.com/updates?source=Action1&amp;ref=TEST-REF-1" '
        'rel="noreferrer" aria-label="Open rollout for TEST-WORKSTATION">Open rollout</a>'
    ) in page_html
    assert (
        '<a href="https://rollout.example.com/updates?source=UniFi&amp;ref=TEST-SW-1" '
        'rel="noreferrer" aria-label="Open rollout for TEST-SWITCH">Open rollout</a>'
    ) in page_html
    assert f'<time datetime="{offline_at.isoformat().replace("+00:00", "Z")}">' in page_html

    # Security API and Security page agree on the linked owner device too.
    sec_api = web.get("/api/v1/security", headers=HEADERS).json()
    sec_findings = {item["kind"]: item for item in sec_api["people"][0]["devices"][0]["findings"]}
    assert sec_findings["offline"]["action"] == "Open graph"
    assert sec_findings["offline"]["link"] == "https://graphs.example.com/hosts/TEST-REF-1"
    assert sec_findings["updates"]["action"] == "Open rollout"
    assert (
        sec_findings["updates"]["link"]
        == "https://rollout.example.com/updates?source=Action1&ref=TEST-REF-1"
    )
    sec_html = web.get("/security", headers=HEADERS).text
    assert (
        '<a href="https://graphs.example.com/hosts/TEST-REF-1" rel="noreferrer" '
        'aria-label="Open graph for TEST-WORKSTATION">Open graph</a>'
    ) in sec_html


def test_only_matching_finding_gets_configured_destination():
    # Ticket #109 box 1: configuring only a graph URL links only the offline finding,
    # never the updates finding on the same device.
    host = obs(
        "TEST-MIXED",
        ref="TEST-REF-2",
        online=False,
        updates_critical=3,
        vulns_critical=0,
        link=None,
    )
    destinations = Destinations(
        graph_url="https://graphs.example.com/hosts/{ref}",
        rollout_url=None,
        allowed_hosts=frozenset({"graphs.example.com"}),
    )
    web = _app_client([ok_record(host)], destinations=destinations)

    findings = {
        item["kind"]: item
        for item in web.get("/api/v1/devices", headers=HEADERS).json()["devices"][0]["findings"]
    }
    assert findings["offline"]["action"] == "Open graph"
    assert findings["offline"]["link"] == "https://graphs.example.com/hosts/TEST-REF-2"
    assert findings["updates"]["link"] is None
    assert "action" not in findings["updates"]

    html = web.get("/", headers=HEADERS).text
    assert "Open graph" in html
    assert "Open rollout" not in html
    assert "3 critical updates missing" in html


def test_a_protection_finding_passes_the_allowlist():
    # Ticket #109: when the reviewed-host list is set, no finding link leaves it,
    # so a protection finding keeps no link to an unlisted host, on page or API.
    host = Observation(
        source="Action1",
        ref="TEST-REF-PROT",
        observed_at=NOW,
        kind=Kind.COMPUTER,
        name="TEST-A",
        serial="TEST-SERIAL-0021",
        online=True,
        link="https://unlisted.example.net/x",
        protection=ProtectionReport(
            source_kind="managed",
            provider="TEST-PROVIDER",
            realtime_enabled=False,
            definitions_current=True,
            assessed_at=NOW - timedelta(hours=1),
            installed=True,
        ),
    )
    destinations = Destinations(allowed_hosts=frozenset({"console.example.com"}))
    web = _app_client([ok_record(host, name="Action1")], destinations=destinations)

    device = web.get("/api/v1/devices", headers=HEADERS).json()["devices"][0]
    kinds = [item["kind"] for item in device["findings"]]
    assert "protection" in kinds
    assert all(item["link"] is None for item in device["findings"])
    assert "unlisted.example.net" not in web.get("/", headers=HEADERS).text


def test_an_observation_reading_keeps_no_unlisted_or_unsafe_link_in_the_api():
    # Ticket #109: the reading beside a clean finding passes the same allowlist -
    # no http, no user:password, no unlisted host.
    host = Observation(
        source="Action1",
        ref="TEST-REF-READ",
        observed_at=NOW,
        kind=Kind.COMPUTER,
        name="TEST-A",
        serial="TEST-SERIAL-0022",
        online=True,
        link="http://user:pass@unlisted.example.net/x",
    )
    destinations = Destinations(allowed_hosts=frozenset({"console.example.com"}))
    web = _app_client([ok_record(host, name="Action1")], destinations=destinations)

    devices_text = web.get("/api/v1/devices", headers=HEADERS).text
    assert "unlisted.example.net" not in devices_text
    assert '"link":null' in devices_text


def test_an_appliance_finding_passes_the_allowlist(monkeypatch):
    # Ticket #109: appliance findings from keep#110 pass the same gate - with the
    # reviewed-host list set, a degraded storage pool keeps no unlisted source link.
    _freeze_now(monkeypatch, NOW)
    raw = _storage_observation(NOW - timedelta(hours=1))
    host = replace(raw, link="https://unlisted.example.net/x")
    destinations = Destinations(allowed_hosts=frozenset({"console.example.com"}))
    web = _app_client([ok_record(host, name="ApplianceReport")], destinations=destinations)

    device = web.get("/api/v1/devices", headers=HEADERS).json()["devices"][0]
    kinds = [item["kind"] for item in device["findings"]]
    assert "storage" in kinds
    assert all(item["link"] is None for item in device["findings"])
    assert "unlisted.example.net" not in web.get("/", headers=HEADERS).text


def test_two_offline_readings_of_one_age_cannot_show_each_others_exact_time():
    # Ticket #109: two offline readings of one device with the same rounded age
    # render each reading's own exact time, even when one raw link is filtered away.
    first_seen = NOW - timedelta(minutes=30, seconds=20)
    second_seen = NOW - timedelta(minutes=30, seconds=50)
    first = Observation(
        source="Action1",
        ref="TEST-REF-T1",
        observed_at=NOW,
        kind=Kind.COMPUTER,
        name="TEST-TWIN",
        serial="TEST-SERIAL-0023",
        online=False,
        last_seen=first_seen,
        link="https://unlisted.example.net/x",
    )
    second = Observation(
        source="UniFi",
        ref="TEST-REF-T2",
        observed_at=NOW,
        kind=Kind.COMPUTER,
        name="TEST-TWIN",
        serial="TEST-SERIAL-0023",
        online=False,
        last_seen=second_seen,
        link=None,
    )
    destinations = Destinations(allowed_hosts=frozenset({"console.example.com"}))
    records = [ok_record(first, name="Action1"), ok_record(second, name="UniFi")]
    html = _app_client(records, destinations=destinations).get("/", headers=HEADERS).text

    first_marker = f'<time datetime="{first_seen.isoformat().replace("+00:00", "Z")}">'
    second_marker = f'<time datetime="{second_seen.isoformat().replace("+00:00", "Z")}">'
    assert first_marker in html
    assert second_marker in html
    # Action1 reads first in source order, so its own exact time renders first.
    assert html.index(first_marker) < html.index(second_marker)


def _time_marker(moment) -> str:
    return f'<time datetime="{moment.isoformat().replace("+00:00", "Z")}">'


def _offline_anchor_times(html: str) -> dict[str, str]:
    """The <time datetime> inside each external anchor, for offline findings."""
    return dict(re.findall(r'<a href="(https://[^"]+)"[^>]*>.*?<time datetime="([^"]+)"', html))


def _twin_records(link_a: str, link_b: str) -> list[SourceRecord]:
    seen_a = NOW - timedelta(hours=2, minutes=5)
    seen_b = NOW - timedelta(hours=2, minutes=25)
    first = Observation(
        source="Action1",
        ref="TEST-REF-Z1",
        observed_at=NOW,
        kind=Kind.COMPUTER,
        name="TEST-TWIN2",
        serial="TEST-SERIAL-0031",
        online=False,
        last_seen=seen_a,
        link=link_a,
    )
    second = Observation(
        source="Tailscale",
        ref="TEST-REF-Z2",
        observed_at=NOW,
        kind=Kind.COMPUTER,
        name="TEST-TWIN2",
        serial="TEST-SERIAL-0031",
        online=False,
        last_seen=seen_b,
        link=link_b,
    )
    return [ok_record(first, name="Action1"), ok_record(second, name="Tailscale")]


def test_two_offline_sources_keep_their_own_time_in_both_link_orders():
    # Ticket #109: rows sort by link after summary, so each finding must carry
    # its own exact time; tested with the links in both sort orders.
    value_a = (NOW - timedelta(hours=2, minutes=5)).isoformat().replace("+00:00", "Z")
    value_b = (NOW - timedelta(hours=2, minutes=25)).isoformat().replace("+00:00", "Z")

    html = (
        _app_client(_twin_records("https://z.example.com/a", "https://a.example.com/b"))
        .get("/", headers=HEADERS)
        .text
    )
    times = _offline_anchor_times(html)
    assert times["https://z.example.com/a"] == value_a
    assert times["https://a.example.com/b"] == value_b

    mirrored = (
        _app_client(_twin_records("https://a.example.com/a", "https://z.example.com/b"))
        .get("/", headers=HEADERS)
        .text
    )
    times = _offline_anchor_times(mirrored)
    assert times["https://a.example.com/a"] == value_a
    assert times["https://z.example.com/b"] == value_b


def test_offline_times_survive_an_allowlist_that_removes_one_or_both_links():
    # Ticket #109: a dropped link must not cost a reading its exact time.
    marker_a = _time_marker(NOW - timedelta(hours=2, minutes=5))
    marker_b = _time_marker(NOW - timedelta(hours=2, minutes=25))
    value_b = (NOW - timedelta(hours=2, minutes=25)).isoformat().replace("+00:00", "Z")
    records = _twin_records("https://z.example.com/a", "https://a.example.com/b")

    one_left = (
        _app_client(records, destinations=Destinations(allowed_hosts=frozenset({"a.example.com"})))
        .get("/", headers=HEADERS)
        .text
    )
    times = _offline_anchor_times(one_left)
    assert set(times) == {"https://a.example.com/b"}
    assert times["https://a.example.com/b"] == value_b
    assert marker_a in one_left
    assert "z.example.com" not in one_left

    none_left = (
        _app_client(
            records, destinations=Destinations(allowed_hosts=frozenset({"console.example.com"}))
        )
        .get("/", headers=HEADERS)
        .text
    )
    assert marker_a in none_left
    assert marker_b in none_left
    assert _offline_anchor_times(none_left) == {}


def test_a_support_link_in_the_api_passes_the_allowlist():
    # Ticket #109: the support assessment link in the read API passes the gate too.
    host = Observation(
        source="Action1",
        ref="TEST-REF-SUP",
        observed_at=NOW,
        kind=Kind.COMPUTER,
        name="TEST-SUP",
        serial="TEST-SERIAL-0032",
        online=True,
        os_family="windows",
        os_edition="Pro",
        os_release="22H2",
        support=SupportReport(
            edition="Pro",
            release="22H2",
            end_of_support_on="2020-01-01",
            published_on="2019-01-01",
            source="S",
            link="https://unlisted.example.net/x",
        ),
    )
    destinations = Destinations(allowed_hosts=frozenset({"console.example.com"}))
    web = _app_client([ok_record(host, name="Action1")], destinations=destinations)

    payload = web.get("/api/v1/devices", headers=HEADERS).json()["devices"][0]
    assert payload["findings"]
    assert "unlisted.example.net" not in str(payload)
    assert "unlisted.example.net" not in web.get("/", headers=HEADERS).text


@pytest.mark.parametrize(
    ("graph_url", "allowed_hosts"),
    [
        # Ticket #109 box 2: missing, malformed, insecure, or disallowed destinations.
        (None, frozenset({"graphs.example.com"})),
        ("", frozenset({"graphs.example.com"})),
        ("   ", frozenset({"graphs.example.com"})),
        ("http://graphs.example.com/hosts/{ref}", frozenset({"graphs.example.com"})),
        ("javascript:alert(1)", frozenset({"graphs.example.com"})),
        ("data:text/html,<script>alert(1)</script>", frozenset({"graphs.example.com"})),
        ("file:///etc/passwd", frozenset({"graphs.example.com"})),
        ("not-a-url", frozenset({"graphs.example.com"})),
        ("https://", frozenset({"graphs.example.com"})),
        ("https://graphs.example.com:99999/hosts/{ref}", frozenset({"graphs.example.com"})),
        ("https://user:pass@graphs.example.com/hosts/{ref}", frozenset({"graphs.example.com"})),
        ("https://graphs.example.com/hosts/{ref} extra", frozenset({"graphs.example.com"})),
        ("https://graphs.example.com/hosts/\n{ref}", frozenset({"graphs.example.com"})),
        ("https://graphs.example.com/hosts\\{ref}", frozenset({"graphs.example.com"})),
        ("https://graphs.example.com/../admin/{ref}", frozenset({"graphs.example.com"})),
        ("https://graphs.example.com/%2e%2e/admin/{ref}", frozenset({"graphs.example.com"})),
        ("https://graphs.example.com/hosts/{serial}", frozenset({"graphs.example.com"})),
        ("https://graphs.example.com/hosts/{unclosed", frozenset({"graphs.example.com"})),
        ("https://{name}.example.com/hosts/{ref}", frozenset({"graphs.example.com"})),
        ("https://unreviewed.example.net/hosts/{ref}", frozenset({"graphs.example.com"})),
        ("https://evil.graphs.example.com/hosts/{ref}", frozenset({"graphs.example.com"})),
        ("https://graphs.example.com.evil.test/hosts/{ref}", frozenset({"graphs.example.com"})),
        ("https://graphs.example.com:8443/hosts/{ref}", frozenset({"graphs.example.com"})),
        ("https://graphs.example.com/hosts/{ref}", None),
        ("https://graphs.example.com/hosts/{ref}", frozenset()),
    ],
)
def test_invalid_or_disallowed_destinations_yield_no_link_but_keep_finding_and_severity(
    graph_url: str | None,
    allowed_hosts: frozenset[str] | None,
):
    host = obs(
        "TEST-OFFLINE-HOST",
        ref="TEST-REF-BAD",
        online=False,
        vulns_critical=0,
        link=None,
    )
    destinations = Destinations(graph_url=graph_url, allowed_hosts=allowed_hosts)
    web = _app_client([ok_record(host)], destinations=destinations)

    [device] = web.get("/api/v1/devices", headers=HEADERS).json()["devices"]
    assert device["status"] == "attention"
    assert device["worst"] == "high"
    [finding] = device["findings"]
    assert finding["severity"] == "high"
    assert finding["kind"] == "offline"
    assert finding["link"] is None
    assert "action" not in finding

    html = web.get("/", headers=HEADERS).text
    assert '<span class="pill high">high</span> Offline' in html
    assert "Open graph" not in html
    assert '<a href="https://' not in html
    assert "javascript:" not in html


def test_disallowed_or_insecure_source_links_yield_no_link_on_api_and_page():
    # Ticket #109 box 2: page and API both suppress insecure, malformed, and disallowed
    # observation links while still showing the finding and severity.
    insecure = obs(
        "TEST-INSECURE",
        ref="r1",
        serial="TEST-SERIAL-0001",
        vulns_critical=0,
        updates_critical=1,
        link="http://console.example.com/patch",
    )
    userinfo = obs(
        "TEST-USERINFO",
        ref="r2",
        serial="TEST-SERIAL-0002",
        vulns_critical=0,
        updates_critical=1,
        link="https://user:pass@console.example.com/patch",
    )
    unlisted = obs(
        "TEST-UNLISTED",
        ref="r3",
        serial="TEST-SERIAL-0003",
        vulns_critical=0,
        updates_critical=1,
        link="https://unlisted.example.net/patch",
    )
    allowed = obs(
        "TEST-ALLOWED",
        ref="r4",
        serial="TEST-SERIAL-0004",
        vulns_critical=0,
        updates_critical=1,
        link="https://console.example.com/patch",
    )
    destinations = Destinations(allowed_hosts=frozenset({"console.example.com"}))
    web = _app_client([ok_record(insecure, userinfo, unlisted, allowed)], destinations=destinations)

    by_name = {d["name"]: d for d in web.get("/api/v1/devices", headers=HEADERS).json()["devices"]}
    for blocked in ("TEST-INSECURE", "TEST-USERINFO", "TEST-UNLISTED"):
        assert by_name[blocked]["worst"] == "high"
        assert by_name[blocked]["findings"][0]["link"] is None
        assert "action" not in by_name[blocked]["findings"][0]
    assert by_name["TEST-ALLOWED"]["findings"][0]["link"] == "https://console.example.com/patch"

    html = web.get("/", headers=HEADERS).text
    assert "http://console.example.com/patch" not in html
    assert "user:pass@" not in html
    assert "https://unlisted.example.net/patch" not in html
    assert 'href="https://console.example.com/patch"' in html


def test_destinations_from_env_parses_allowlist_ports_and_rejects_wildcards():
    # Ticket #109 box 1 & 2: allowlist supports explicit host:port and rejects wildcards.
    configured = Destinations.from_env(
        {
            "KEEP_ALLOWED_LINK_HOSTS": "graphs.example.com:8443, *.example.net, *",
            "KEEP_GRAPH_URL": "https://graphs.example.com:8443/view/{ref}",
            "KEEP_ROLLOUT_URL": "https://sub.example.net/rollout/{ref}",
        }
    )
    assert configured.allowed_hosts == frozenset({"graphs.example.com:8443"})
    host = obs("TEST-ENV", ref="r/1?x=1#y", online=False, updates_critical=1, vulns_critical=0)
    view = build([ok_record(host)], NOW, destinations=configured)
    by_kind = {f.kind: f for f in view.attention[0].findings}
    # Template values are strictly percent-encoded so ref cannot break out of a path segment.
    assert by_kind["offline"].action == "Open graph"
    assert by_kind["offline"].link == "https://graphs.example.com:8443/view/r%2F1%3Fx%3D1%23y"
    # Wildcard allowlist entry was ignored, so rollout host is disallowed.
    assert by_kind["updates"].link is None
    assert by_kind["updates"].action is None


def test_unconfigured_destinations_keeps_inventory_useful():
    # Ticket #109 "What to build": keep the inventory useful when no destination is configured.
    destinations = Destinations.from_env({})
    assert destinations == Destinations()
    host = obs("TEST-PLAIN", ref="r1", updates_critical=2, vulns_critical=0, link=None)
    web = _app_client([ok_record(host)], destinations=destinations)
    [device] = web.get("/api/v1/devices", headers=HEADERS).json()["devices"]
    assert device["status"] == "attention"
    assert device["findings"][0]["summary"] == "2 critical updates missing"
    assert device["findings"][0]["link"] is None
    html = web.get("/", headers=HEADERS).text
    assert "TEST-PLAIN" in html
    assert "2 critical updates missing" in html


def test_safe_url_direct_finding_check_matches_page_and_api():
    # Ticket #109 box 2: even if a Finding is constructed directly with a malformed URL,
    # page and API both suppress the link and action while keeping the finding and severity.
    assert safe_url("https://") is None
    assert (
        safe_url(
            "https://console.example.com:443/ok",
            allowed_hosts=frozenset({"console.example.com"}),
        )
        == "https://console.example.com:443/ok"
    )
    bad = Finding(Severity.HIGH, "offline", "Offline", link="https://", action="Open graph")
    device = Device(
        name="TEST-DIRECT",
        kinds={Kind.COMPUTER},
        observations=[obs("TEST-DIRECT", online=False, vulns_critical=0, link=None)],
        findings=[bad],
    )
    html = inventory_page(
        View(attention=[device], unknown=[], healthy=[], clients=[]),
        [SourceRecord("Action1", SourceState.OK, last_success=NOW)],
        [],
        "operator@example.com",
        NOW,
    )
    assert '<span class="pill high">high</span> Offline</li>' in html
    assert "Open graph" not in html
    assert '<a href="https://' not in html
    api_item = api.devices(View(attention=[device], unknown=[], healthy=[], clients=[]))["devices"][
        0
    ]["findings"][0]
    assert api_item == {
        "severity": "high",
        "kind": "offline",
        "summary": "Offline",
        "link": None,
    }


class _RecordingHandler(http.server.BaseHTTPRequestHandler):
    hits: list[tuple[str, str]] = []

    def do_GET(self):  # noqa: N802
        _RecordingHandler.hits.append(("GET", self.path))
        self.send_response(200)
        self.end_headers()

    def do_POST(self):  # noqa: N802
        _RecordingHandler.hits.append(("POST", self.path))
        self.send_response(200)
        self.end_headers()

    def log_message(self, format, *args):  # noqa: A002
        return


@contextmanager
def _linked_app(owner_security_db):
    """An app whose reviewed links point at a local recording server."""
    _RecordingHandler.hits = hits = []
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RecordingHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host = Observation(
            source="Action1",
            ref="TEST-REF-1",
            observed_at=NOW,
            kind=Kind.COMPUTER,
            name="TEST-SERVER",
            serial="TEST-SERIAL-9999",
            machine_id="TEST-MID-9999",
            macs=(mac(9),),
            online=False,
            last_seen=NOW - timedelta(minutes=30),
            updates_critical=4,
            updates_other=2,
            vulns_critical=3,
            vulns_other=1,
            reboot_required=False,
            link=None,
        )
        runner = Runner([_StaticCollector([host])], 60)
        runner.collect_once()
        destinations = Destinations(
            graph_url=f"https://127.0.0.1:{port}/graphs/{{ref}}",
            rollout_url=f"https://127.0.0.1:{port}/rollouts/{{ref}}",
            allowed_hosts=frozenset({f"127.0.0.1:{port}"}),
        )
        app = create_app(
            _make_gate(),
            runner,
            security_db=owner_security_db,
            destinations=destinations,
        )
        yield hits, TestClient(app, client=("127.0.0.1", 5000)), port
    finally:
        server.shutdown()
        server.server_close()


def _device_links(web) -> list[str]:
    findings = web.get("/api/v1/devices", headers=HEADERS).json()["devices"][0]["findings"]
    return [item["link"] for item in findings if item["link"]]


def test_reads_never_touch_the_linked_service_and_links_export_nothing(
    owner_security_db,
):
    # Ticket #109 box 3: zero background requests to the linked service,
    # and no inventory export in any generated link.
    with _linked_app(owner_security_db) as (hits, web, port):
        for path in ("/", "/api/v1/devices", "/api/v1/sources", "/security", "/api/v1/security"):
            assert web.get(path, headers=HEADERS).status_code == 200
        assert hits == []

        links = _device_links(web)
        assert set(links) == {
            f"https://127.0.0.1:{port}/graphs/TEST-REF-1",
            f"https://127.0.0.1:{port}/rollouts/TEST-REF-1",
        }
        for url in links:
            assert "TEST-SERIAL-9999" not in url
            assert "TEST-MID-9999" not in url
            assert mac(9) not in url
            assert "vulns" not in url
        assert hits == []


def test_the_inventory_page_is_read_only_html(owner_security_db):
    # Ticket #109 box 3: no embeds, scripts, prefetch, or state-changing forms.
    with _linked_app(owner_security_db) as (_hits, web, _port):
        page_resp = web.get("/", headers=HEADERS)
        html = page_resp.text
        assert page_resp.headers["referrer-policy"] == "no-referrer"
        assert "default-src 'none'" in page_resp.headers["content-security-policy"]
        for needle in ("<iframe", "<script", "<img", "onclick=", 'method="post"'):
            assert needle not in html.lower()
        links = _device_links(web)
        external_anchors = re.findall(r'<a\s+[^>]*href="https://[^"]+"[^>]*>', html)
        assert len(external_anchors) == len(links)
        assert all('rel="noreferrer"' in tag for tag in external_anchors)


def test_the_read_surface_exposes_no_state_changing_routes(owner_security_db):
    # Ticket #109 box 3: keep exposes no write routes that could initiate a state change.
    with _linked_app(owner_security_db) as (hits, web, _port):
        for path in ("/", "/security", "/api/v1/devices", "/api/v1/sources", "/api/v1/security"):
            for method in ("POST", "PUT", "PATCH", "DELETE"):
                assert web.request(method, path, headers=HEADERS).status_code == 405
        assert hits == []


def test_from_env_wires_configured_destinations(monkeypatch):
    # Ticket #109 box 1: from_env() passes reviewed destinations from environment into create_app.
    from keep import web as web_module

    captured: dict[str, object] = {}

    def spy_create_app(gate, runner, *, security_db=None, lifecycle=None, destinations=None):
        captured["destinations"] = destinations
        return object()

    monkeypatch.setenv("KEEP_ALLOWED_LINK_HOSTS", "graphs.example.com")
    monkeypatch.setenv("KEEP_GRAPH_URL", "https://graphs.example.com/hosts/{ref}")
    monkeypatch.delenv("KEEP_ROLLOUT_URL", raising=False)
    monkeypatch.delenv("KEEP_INVENTORY_DSN", raising=False)
    monkeypatch.delenv("KEEP_SECURITY_DB", raising=False)
    monkeypatch.setattr(web_module.Runner, "start", lambda self: None)
    monkeypatch.setattr(web_module, "create_app", spy_create_app)

    web_module.from_env()

    assert captured["destinations"] == Destinations(
        graph_url="https://graphs.example.com/hosts/{ref}",
        rollout_url=None,
        allowed_hosts=frozenset({"graphs.example.com"}),
    )


def test_the_reviewed_host_must_match_exactly():
    # Self-attack: a URL only passes when its canonical authority is spelled
    # exactly like a reviewed entry — no lookalikes, no userinfo, no ports
    # beyond the reviewed one, no trailing dot, no encoded labels.
    allowed = frozenset({"graphs.example.com"})
    assert safe_url("HTTPS://GRAPHS.EXAMPLE.COM/p", allowed_hosts=allowed) is not None
    assert safe_url("https://graphs.example.com:443/p", allowed_hosts=allowed) is not None
    for raw in (
        "https://graphs.example.com:8443/p",
        "https://graphs.example.com@evil.example/p",
        "https://evil.example\\@graphs.example.com/p",
        "https://graphs.example.com\\evil.example/p",
        "https://grаphs.example.com/p",
        "https://gr%61phs.example.com/p",
        "https://graphs.example.com./p",
        "https:///p",
        "https://graphs.example.com/p\nEvil: 1",
        "https://gr\taphs.example.com/p",
        "https://graphs.example.com:demo/p",
    ):
        assert safe_url(raw, allowed_hosts=allowed) is None, raw


def test_a_lookalike_host_yields_no_link_even_without_an_allowlist():
    # Review: the fallback path (no allowlist configured) must refuse a
    # lookalike host too - non-ASCII in the authority yields no link at all,
    # so the filtered fallback link can never carry a homograph host.
    assert safe_url("https://grаphs.example.com/p") is None
    assert safe_url("https://grаphs.example.com/p", allowed_hosts=frozenset()) is None
    assert safe_url("https://graphs.example.com/p") is not None


def test_template_values_cannot_escape_their_part():
    # Self-attack: substituted values are percent-encoded whole, a dot-dot
    # value cannot climb out of the path, braces never reach the URL, the
    # authority cannot carry a placeholder, and a missing value yields no link.
    destinations = Destinations(
        graph_url="https://graphs.example.com/hosts/{ref}?u={name}",
        rollout_url=None,
        allowed_hosts=frozenset({"graphs.example.com"}),
    )

    class _Obs:
        source = "Action1"
        ref = "../evil"
        name = "a&b=c d"

    assert destinations.resolve("offline", _Obs())[1] is None

    class _Obs2:
        source = "Action1"
        ref = "r-1"
        name = "n{ested}"

    assert destinations.resolve("offline", _Obs2())[1] == (
        "https://graphs.example.com/hosts/r-1?u=n%7Bested%7D"
    )

    authority_template = Destinations(
        graph_url="https://{ref}@graphs.example.com/x",
        rollout_url=None,
        allowed_hosts=frozenset({"graphs.example.com"}),
    )
    assert authority_template.resolve("offline", _Obs2())[1] is None


def test_templates_refuse_without_an_allowlist_and_fallback_links_are_filtered_by_it():
    # Self-attack: with a template set but no reviewed hosts, template kinds
    # get no link at all; once an allowlist exists it also filters the plain
    # observation links of kinds without a template; with nothing configured
    # the pre-change https passthrough stays.
    class _Obs:
        source = "Action1"
        ref = "r-1"
        name = "n"
        link = "https://status.example.internal/hosts/n"

    strict = Destinations(
        graph_url="https://graphs.example.com/hosts/{ref}", rollout_url=None, allowed_hosts=None
    )
    assert strict.resolve("offline", _Obs()) == (None, None)

    filtered = Destinations(
        graph_url="https://graphs.example.com/hosts/{ref}",
        rollout_url=None,
        allowed_hosts=frozenset({"graphs.example.com"}),
    )
    assert filtered.resolve("updates", _Obs()) == (None, None)

    unconfigured = Destinations()
    assert unconfigured.resolve("updates", _Obs()) == (None, _Obs.link)


def _credentialed_notice_db(tmp_path: Path) -> Path:
    """A notice store whose reviewed advisory link carries a password."""
    path = tmp_path / "security.sqlite3"
    with closing(sqlite3.connect(path)) as db:
        db.executescript(SECURITY_SCHEMA.read_text(encoding="ascii"))
        db.execute(
            "INSERT INTO products (id, name, version_scheme)"
            " VALUES (1, 'managed-connector', 'dotted')"
        )
        db.execute(
            """
            INSERT INTO product_notices
                (product_id, publisher, reference, min_safe_version, severity, action, link,
                 revised_on)
            VALUES (1, 'Connector Publisher', 'PUB-2026-004', '2.4.2', 'high',
                    'Upgrade connector to 2.4.2 or later',
                    'https://user:secret@unlisted.example.net/notices/PUB-2026-004',
                    '2026-05-01')
            """
        )
        db.commit()
    return path


def test_a_connector_advisory_link_passes_the_allowlist(tmp_path, monkeypatch):
    # Ticket #109: a connector advisory's own link passes the gate too - with the
    # reviewed-host list set, a credentialed link on an unlisted host is dropped
    # from the finding and the advisories list, and shows on neither page.
    _freeze_now(monkeypatch, NOW)
    hit = _connector_obs(
        "conn-advisory.example", _report(installed_build="2.4.1", enrollment_ref="ENR-GATE")
    )
    destinations = Destinations(allowed_hosts=frozenset({"console.example.com"}))
    web = _app_client(
        [ok_record(hit, name="ConnectorInventory")],
        destinations=destinations,
        security_db=_credentialed_notice_db(tmp_path),
    )

    device = web.get("/api/v1/devices", headers=HEADERS).json()["devices"][0]
    [finding] = [item for item in device["findings"] if item["kind"] == "connector"]
    assert finding["severity"] == "high"
    assert finding["link"] is None
    assert device["connector"]["advisories"][0]["link"] is None
    assert "user:secret" not in web.get("/", headers=HEADERS).text


def _row_with(html: str, needle: str) -> str:
    """The one <li> row of the page that contains needle."""
    at = html.index(needle)
    return html[html.rfind("<li>", 0, at) : html.index("</li>", at) + len("</li>")]


def test_graph_links_for_two_offline_sources_keep_each_sources_own_time():
    # Ticket #109: two offline sources of one device behind one graph template -
    # each reviewed link keeps its own reading's exact time, never the other's.
    seen_a = NOW - timedelta(minutes=30, seconds=20)
    seen_b = NOW - timedelta(minutes=30, seconds=50)
    first = Observation(
        source="Action1",
        ref="TEST-REF-G2",
        observed_at=NOW,
        kind=Kind.COMPUTER,
        name="TEST-TWIN3",
        serial="TEST-SERIAL-0041",
        online=False,
        last_seen=seen_a,
        link=None,
    )
    second = Observation(
        source="UniFi",
        ref="TEST-REF-G1",
        observed_at=NOW,
        kind=Kind.COMPUTER,
        name="TEST-TWIN3",
        serial="TEST-SERIAL-0041",
        online=False,
        last_seen=seen_b,
        link=None,
    )
    destinations = Destinations(
        graph_url="https://graphs.example.com/hosts/{ref}",
        allowed_hosts=frozenset({"console.example.com", "graphs.example.com"}),
    )
    records = [ok_record(first, name="Action1"), ok_record(second, name="UniFi")]
    html = _app_client(records, destinations=destinations).get("/", headers=HEADERS).text

    # The action anchor sits after the <time> in its row, so pair them per row.
    later_row = _row_with(html, 'href="https://graphs.example.com/hosts/TEST-REF-G2"')
    earlier_row = _row_with(html, 'href="https://graphs.example.com/hosts/TEST-REF-G1"')
    assert _time_marker(seen_a) in later_row
    assert _time_marker(seen_b) not in later_row
    assert _time_marker(seen_b) in earlier_row
    assert _time_marker(seen_a) not in earlier_row
