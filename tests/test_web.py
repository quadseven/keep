import asyncio
import logging
import os
import re
import shutil
import sqlite3
import threading
from contextlib import closing
from datetime import UTC, datetime, timedelta
from html.parser import HTMLParser
from ipaddress import ip_network
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from fixtures import TAILNET_CLIENT, TEST_TAILNET, mac
from keep import security as security_module
from keep import web as web_module
from keep.collectors.appliance import ApplianceReportCollector
from keep.collectors.unifi import UnifiCollector
from keep.identity import Gate, Who
from keep.inventory import build
from keep.model import Kind, Observation, SourceFailure, SourceRecord, SourceState
from keep.page import CSS, _shell, _time_age, _time_date, _time_moment, inventory_page
from keep.runner import Runner
from keep.web import (
    DEFAULT_INTERVAL_SECONDS,
    _SecurityHeadersMiddleware,
    _words,
    create_app,
    from_env,
)

TOKEN = "TEST-PROXY-TOKEN"
NOW = datetime(2026, 1, 2, tzinfo=UTC)
HEADERS = {
    "X-Forwarded-For": TAILNET_CLIENT,
    "X-Keep-Proxy-Token": TOKEN,
}
SECURITY_SCHEMA = Path(__file__).resolve().parents[1] / "src/keep/security.sql"


def _load_security_schema(schema_path: Path = SECURITY_SCHEMA) -> str:
    expected = SECURITY_SCHEMA.resolve()
    resolved = schema_path.resolve()
    if schema_path.is_symlink() or resolved != expected:
        raise ValueError("unexpected security schema path")
    if not resolved.is_file():
        raise ValueError("security schema must be a regular file")
    try:
        sql = resolved.read_bytes().decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError("security schema must be ASCII") from exc
    if not sql.strip() or not sqlite3.complete_statement(sql):
        raise ValueError("security schema must contain complete SQL statements")
    return sql


@pytest.fixture(scope="module")
def _empty_security_db_template(tmp_path_factory):
    path = tmp_path_factory.mktemp("security_db") / "empty.sqlite3"
    schema_sql = _load_security_schema()
    with closing(sqlite3.connect(path)) as db:
        db.execute("PRAGMA synchronous = OFF")
        db.executescript(schema_sql)
    return path


@pytest.fixture(scope="module")
def _owner_security_db_template(tmp_path_factory, _empty_security_db_template):
    path = tmp_path_factory.mktemp("security_db") / "owner.sqlite3"
    shutil.copyfile(_empty_security_db_template, path)
    with closing(sqlite3.connect(path)) as db:
        db.execute("PRAGMA synchronous = OFF")
        db.executescript("""
            INSERT INTO people (id, name) VALUES (1, 'TEST-OPERATOR');
            INSERT INTO device_owners (person_id, source, source_ref, label) VALUES
                (1, 'Action1', 'TEST-REF-1', 'TEST-OWNER-LABEL');
        """)
    return path


@pytest.fixture(scope="module")
def _populated_security_db_template(tmp_path_factory, _empty_security_db_template):
    path = tmp_path_factory.mktemp("security_db") / "populated.sqlite3"
    shutil.copyfile(_empty_security_db_template, path)
    with closing(sqlite3.connect(path)) as db:
        db.execute("PRAGMA synchronous = OFF")
        db.executescript("""
            PRAGMA foreign_keys = ON;
            INSERT INTO people (id, name) VALUES (1, 'TEST-PERSON');
            INSERT INTO device_owners (person_id, source, source_ref, label)
                VALUES (1, 'Action1', '1', 'TEST-CRIT-HOST');
            INSERT INTO services (id, name) VALUES (1, 'TEST-SERVICE');
            INSERT INTO service_accounts (person_id, service_id) VALUES (1, 1);
            INSERT INTO crypto_accounts (person_id, service_id) VALUES (1, 1);
            INSERT INTO incidents (id, kind, service_id, person_id, title, severity, action,
                                   reported_on, state, state_checked_on) VALUES
                (1, 'vendor', 1, NULL, 'TEST-OPEN-INCIDENT', 'high', 'Update client',
                 '2026-02-01', 'open', '2026-02-01'),
                (2, 'breach', 1, 1, 'TEST-CLOSED-INCIDENT', 'low', 'Review sign-ins',
                 '2026-02-02', 'done', '2026-02-03');
        """)
    return path


@pytest.fixture
def empty_security_db(tmp_path, _empty_security_db_template):
    path = tmp_path / "empty.sqlite3"
    shutil.copyfile(_empty_security_db_template, path)
    return path


@pytest.fixture
def security_db_with_owner(tmp_path, _owner_security_db_template):
    path = tmp_path / "owner.sqlite3"
    shutil.copyfile(_owner_security_db_template, path)
    return path


@pytest.fixture
def populated_security_db(tmp_path, _populated_security_db_template):
    path = tmp_path / "populated.sqlite3"
    shutil.copyfile(_populated_security_db_template, path)
    return path


class FakeThread:
    def __init__(self, alive: bool):
        self._alive = alive

    def is_alive(self) -> bool:
        return self._alive


class FakeRunner:
    def __init__(self, records, failures=None, *, alive: bool = True):
        self.records = records
        self.failures = list(failures or [])
        self.thread = FakeThread(alive)

    def snapshot(self):
        return self.records, self.failures


def obs(name="<b>host</b>", **over):
    fields = dict(
        source="Action1",
        ref="1",
        observed_at=NOW,
        kind=Kind.COMPUTER,
        name=name,
        online=True,
        updates_critical=0,
        updates_other=0,
        vulns_critical=5,
        vulns_other=0,
        reboot_required=False,
        link="https://action1.example.com",
    )
    fields.update(over)
    return Observation(**fields)


def client(
    records,
    token=TOKEN,
    *,
    security_db=None,
    failures=None,
    alive: bool = True,
    whois=None,
    lifecycle=None,
):
    who = Who("operator@example.com", "TEST-NODE-1")
    gate = Gate(
        token,
        ["127.0.0.1/32"],
        {"operator@example.com"},
        set(),
        whois if whois is not None else lambda _: who,
        TEST_TAILNET,
    )
    app = create_app(
        gate,
        FakeRunner(records, failures=failures, alive=alive),
        security_db=security_db,
        lifecycle=lifecycle,
    )
    return TestClient(app, client=("127.0.0.1", 5000))


def ok_record(*observations, name="Action1"):
    return SourceRecord(name, SourceState.OK, last_success=NOW, observations=list(observations))


def test_a_signed_in_operator_sees_escaped_findings():
    response = client([ok_record(obs())]).get("/", headers=HEADERS)
    assert response.status_code == 200
    assert "5 critical vulnerabilities" in response.text
    assert "&lt;b&gt;host&lt;/b&gt;" in response.text and "<b>host</b>" not in response.text
    assert response.headers["cache-control"] == "no-store"


def test_a_refused_visitor_gets_no_device_data():
    response = client([ok_record(obs("TEST-DEVICE"))]).get("/", headers={})
    assert response.status_code == 403
    assert "TEST-DEVICE" not in response.text and "vulnerabilities" not in response.text


def test_a_missing_token_names_it_and_still_shows_source_health():
    response = client([ok_record(obs("TEST-DEVICE"))], token="").get("/", headers=HEADERS)
    assert response.status_code == 403
    assert "KEEP_PROXY_TOKEN" in response.text and "1 records" in response.text
    assert "TEST-DEVICE" not in response.text


def test_an_unread_source_is_labeled_and_the_list_claims_nothing():
    record = SourceRecord("UniFi", SourceState.NOT_CONFIGURED, reason="missing KEEP_UNIFI_API_KEY")
    text = client([record]).get("/", headers=HEADERS).text
    assert "not configured" in text and "KEEP_UNIFI_API_KEY" in text
    assert "No source has been read yet" in text
    assert "Healthy" not in text


def test_health_endpoints_need_no_sign_in():
    web = client([])
    assert web.get("/livez").text == "ok" and web.get("/readyz").status_code == 200


def test_there_are_no_write_routes_or_docs():
    web = client([])
    assert web.post("/", headers=HEADERS).status_code == 405
    assert web.get("/docs").status_code == 404 and web.get("/openapi.json").status_code == 404


def test_gzip_compresses_large_responses_and_keeps_security_headers():
    items = [obs(f"TEST-HOST-{index}", ref=str(index)) for index in range(10)]
    web = client([ok_record(*items)])
    headers = {**HEADERS, "Accept-Encoding": "gzip"}
    for path in ("/", "/api/v1/devices"):
        response = web.get(path, headers=headers)
        assert response.status_code == 200
        assert response.headers.get("content-encoding") == "gzip"
        assert "Accept-Encoding" in response.headers.get("vary", "")
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["x-frame-options"] == "DENY"
        assert response.headers["x-content-type-options"] == "nosniff"
    assert len(web.get("/api/v1/devices", headers=headers).json()["devices"]) == 10


TRIAGE_SOURCE_A = "TEST-SOURCE-A <b>"
TRIAGE_SOURCE_A_ESCAPED = "TEST-SOURCE-A &lt;b&gt;"
TRIAGE_SOURCE_B = "TEST-SOURCE-B <i>"
TRIAGE_SOURCE_B_ESCAPED = "TEST-SOURCE-B &lt;i&gt;"


def _triage_attention_items(source: str) -> list[Observation]:
    # 5 attention devices: 2 critical, 1 high, 1 medium, 1 low.
    return [
        obs("TEST-CRIT-1", ref="1", source=source, vulns_critical=2, updates_critical=1),
        obs("TEST-CRIT-2", ref="2", source=source, vulns_critical=1),
        obs("TEST-HIGH-1", ref="3", source=source, vulns_critical=0, updates_critical=3),
        obs("TEST-MED-1", ref="4", source=source, vulns_critical=0, updates_other=2),
        obs("TEST-LOW-1", ref="5", source=source, vulns_critical=0, reboot_required=True),
    ]


def _triage_non_attention_items(source: str) -> list[Observation]:
    # 1 unknown (online=None) and 2 healthy devices.
    return [
        obs("TEST-UNKNOWN-1", ref="6", source=source, vulns_critical=0, online=None),
        obs("TEST-HEALTHY-1", ref="7", source=source, vulns_critical=0),
        obs("TEST-HEALTHY-2", ref="8", source=source, vulns_critical=0),
    ]


def _triage_sample_response():
    primary_items = _triage_attention_items(TRIAGE_SOURCE_A) + _triage_non_attention_items(
        TRIAGE_SOURCE_A
    )
    client_item = Observation(
        source=TRIAGE_SOURCE_B, ref="9", observed_at=NOW, kind=Kind.CLIENT, name="TEST-CLIENT"
    )
    source_a = SourceRecord(
        TRIAGE_SOURCE_A, SourceState.OK, last_success=NOW, observations=primary_items
    )
    source_b = SourceRecord(
        TRIAGE_SOURCE_B, SourceState.OK, last_success=NOW, observations=[client_item]
    )
    failures = [SourceFailure(TRIAGE_SOURCE_B, NOW, "timed out")]
    return client([source_a, source_b], failures=failures).get("/", headers=HEADERS)


def test_triage_summary_strip_shows_bucket_counts_and_links():
    response = _triage_sample_response()
    assert response.status_code == 200
    text = response.text

    # Summary strip sits between sources and the attention section.
    assert text.index('class="src"') < text.index('class="triage"') < text.index('id="attention"')

    # Expected bucket counts from _triage_sample_response:
    # 5 attention (2 crit + 1 high + 1 med + 1 low), 1 unknown, 2 healthy, 1 client, 1 failure.
    expected_chips = (
        '<a class="chip" href="#attention">Needs attention <b>5</b></a>',
        '<a class="chip" href="#unknown">Unknown <b>1</b></a>',
        '<a class="chip" href="#healthy">Healthy <b>2</b></a>',
        '<a class="chip" href="#clients">Clients <b>1</b></a>',
        '<a class="chip bad" href="#failures">Failures <b>1</b></a>',
    )
    for chip in expected_chips:
        assert chip in text


def test_triage_summary_strip_anchors_and_escapes_sources():
    response = _triage_sample_response()
    assert response.status_code == 200
    text = response.text

    for anchor_id in ("attention", "unknown", "healthy", "clients", "failures"):
        assert f'id="{anchor_id}"' in text

    # Source labels containing HTML markup must be escaped in rendered output.
    assert TRIAGE_SOURCE_A_ESCAPED in text
    assert TRIAGE_SOURCE_A not in text
    assert TRIAGE_SOURCE_B_ESCAPED in text
    assert TRIAGE_SOURCE_B not in text


def test_triage_summary_strip_shows_severity_breakdown_and_keeps_csp():
    response = _triage_sample_response()
    assert response.status_code == 200
    text = response.text

    assert response.headers["content-security-policy"] == (
        "default-src 'none'; style-src 'unsafe-inline'"
    )
    assert "<script" not in text.lower()

    # Expected worst-severity counts from _triage_attention_items: 2 crit, 1 high, 1 med, 1 low.
    expected_severities = (
        '<span class="sev critical">critical: <b>2</b></span>',
        '<span class="sev high">high: <b>1</b></span>',
        '<span class="sev medium">medium: <b>1</b></span>',
        '<span class="sev low">low: <b>1</b></span>',
    )
    for badge in expected_severities:
        assert badge in text


def test_triage_summary_strip_omits_failures_and_severity_row_when_clear():
    healthy = obs("TEST-HEALTHY-1", ref="1", source=TRIAGE_SOURCE_A, vulns_critical=0)
    source_a = SourceRecord(
        TRIAGE_SOURCE_A, SourceState.OK, last_success=NOW, observations=[healthy]
    )
    text = client([source_a]).get("/", headers=HEADERS).text

    assert '<a class="chip" href="#attention">Needs attention <b>0</b></a>' in text
    assert '<span class="chip mute">Unknown <b>0</b></span>' in text
    assert '<a class="chip" href="#healthy">Healthy <b>1</b></a>' in text
    assert '<span class="chip mute">Clients <b>0</b></span>' in text
    assert 'href="#failures"' not in text
    assert 'id="failures"' not in text
    assert "Attention by severity:" not in text
    assert TRIAGE_SOURCE_A_ESCAPED in text and TRIAGE_SOURCE_A not in text


def test_triage_summary_strip_fails_closed_when_no_source_has_succeeded():
    record = SourceRecord(TRIAGE_SOURCE_A, SourceState.FAILED, reason="timed out")
    failures = [SourceFailure(TRIAGE_SOURCE_A, NOW, "timed out")]
    text = client([record], failures=failures).get("/", headers=HEADERS).text

    assert "No source has been read yet. Triage counts are unavailable" in text
    assert "Healthy" not in text
    assert "Needs attention <b>0</b>" not in text
    assert "Attention by severity:" not in text
    assert '<a class="chip bad" href="#failures">Failures <b>1</b></a>' in text
    assert 'id="failures"' in text
    assert TRIAGE_SOURCE_A_ESCAPED in text and TRIAGE_SOURCE_A not in text


def _sample_records():
    action1 = ok_record(
        obs(
            "TEST-CRIT-HOST",
            ref="1",
            detail="Workstation OS 14",
            vulns_critical=3,
            updates_critical=0,
        ),
        obs(
            "TEST-HIGH-HOST",
            ref="2",
            detail="Server OS 22",
            vulns_critical=0,
            updates_critical=2,
        ),
        obs(
            "TEST-LOW-HOST",
            ref="3",
            detail="Laptop OS 15",
            vulns_critical=0,
            updates_critical=0,
            reboot_required=True,
        ),
        obs(
            "TEST-UNKNOWN-HOST",
            ref="4",
            detail="Desktop OS 13",
            vulns_critical=None,
            updates_critical=0,
        ),
        obs(
            "TEST-HEALTHY-HOST",
            ref="5",
            detail="Media OS 12",
            vulns_critical=0,
            updates_critical=0,
        ),
        name="Action1",
    )
    unifi = ok_record(
        Observation(
            source="UniFi",
            ref="u1",
            observed_at=NOW,
            kind=Kind.NETWORK_DEVICE,
            name="TEST-SWITCH",
            detail="Switch 8-Port",
            online=True,
            firmware_pending=True,
            firmware_target="9.9.9",
        ),
        Observation(
            source="UniFi",
            ref="u2",
            observed_at=NOW,
            kind=Kind.CLIENT,
            name="TEST-PHONE",
            detail="Mobile client",
            online=True,
        ),
        name="UniFi",
    )
    return [action1, unifi]


def test_filter_bar_renders_without_active_summary_when_unfiltered():
    response = client(_sample_records()).get("/", headers=HEADERS)
    assert response.status_code == 200
    assert '<form method="get" action="/" class="filter">' in response.text
    assert '<option value="Action1">Action1</option>' in response.text
    assert '<option value="UniFi">UniFi</option>' in response.text
    assert "Clear filters" not in response.text
    assert "TEST-CRIT-HOST" in response.text
    assert "TEST-SWITCH" in response.text
    assert "TEST-HEALTHY-HOST" in response.text
    assert "TEST-PHONE" in response.text


@pytest.mark.parametrize(
    ("query", "expected", "excluded", "summary"),
    [
        ("crit-host", ("TEST-CRIT-HOST",), "TEST-HIGH-HOST", "Showing 1 of 7 devices"),
        ("mobile client", ("TEST-PHONE",), "TEST-CRIT-HOST", "Showing 1 of 7 devices"),
        ("FIRMWARE UPDATE", ("TEST-SWITCH",), "TEST-CRIT-HOST", "Showing 1 of 7 devices"),
        ("unifi", ("TEST-SWITCH", "TEST-PHONE"), "TEST-CRIT-HOST", "Showing 2 of 7 devices"),
    ],
)
def test_query_filter_matches_fields_case_insensitively(query, expected, excluded, summary):
    response = client(_sample_records()).get("/", params={"q": query}, headers=HEADERS)
    assert response.status_code == 200
    for name in expected:
        assert name in response.text
    assert excluded not in response.text
    assert summary in response.text
    assert '<a href="/">Clear filters</a>' in response.text


@pytest.mark.parametrize(
    ("level", "expected", "excluded"),
    [
        ("critical", "TEST-CRIT-HOST", "TEST-HIGH-HOST"),
        ("high", "TEST-HIGH-HOST", "TEST-CRIT-HOST"),
        ("medium", "TEST-SWITCH", "TEST-LOW-HOST"),
        ("low", "TEST-LOW-HOST", "TEST-SWITCH"),
    ],
)
def test_severity_filter_covers_all_levels(level, expected, excluded):
    response = client(_sample_records()).get("/", params={"severity": level}, headers=HEADERS)
    assert response.status_code == 200
    assert expected in response.text
    assert excluded not in response.text
    assert f'<option value="{level}" selected>' in response.text
    assert "Showing 1 of 7 devices" in response.text


def test_severity_filter_ignores_invalid_values():
    response = client(_sample_records()).get("/", params={"severity": "bogus"}, headers=HEADERS)
    assert response.status_code == 200
    assert "Clear filters" not in response.text
    assert "TEST-CRIT-HOST" in response.text and "TEST-SWITCH" in response.text


def test_source_filter_filters_across_buckets_and_preserves_worst_first_order():
    web = client(_sample_records())
    response = web.get("/", params={"source": "Action1"}, headers=HEADERS)
    assert response.status_code == 200
    text = response.text
    assert '<option value="Action1" selected>Action1</option>' in text
    assert "Showing 5 of 7 devices" in text
    assert "TEST-SWITCH" not in text and "TEST-PHONE" not in text
    assert "TEST-UNKNOWN-HOST" in text and "TEST-HEALTHY-HOST" in text
    assert text.index("TEST-CRIT-HOST") < text.index("TEST-HIGH-HOST") < text.index("TEST-LOW-HOST")


def test_combined_filters_narrow_results_and_echo_values():
    web = client(_sample_records())
    response = web.get(
        "/",
        params={"q": "host", "severity": "high", "source": "Action1"},
        headers=HEADERS,
    )
    assert response.status_code == 200
    text = response.text
    assert "TEST-HIGH-HOST" in text
    assert "TEST-CRIT-HOST" not in text
    assert "TEST-LOW-HOST" not in text
    assert "Showing 1 of 7 devices" in text
    assert 'value="host"' in text
    assert '<option value="high" selected>' in text
    assert '<option value="Action1" selected>' in text


def test_empty_matches_fail_closed_with_sources_and_recent_failures_visible():
    records = _sample_records()
    records.append(SourceRecord("FailedSource", SourceState.FAILED, reason="timed out"))
    failures = [SourceFailure("FailedSource", NOW, "timed out")]
    web = client(records, failures=failures)

    response = web.get("/", params={"q": "no-such-device-xyz"}, headers=HEADERS)
    assert response.status_code == 200
    text = response.text
    assert "Showing 0 of 7 devices" in text
    assert "No devices match the current filters." in text
    assert '<a href="/">Clear filters</a>' in text
    assert "Action1" in text and "UniFi" in text
    assert "FailedSource" in text and "timed out" in text
    assert "Recent source failures: 1" in text


def test_query_parameters_are_html_escaped():
    payload = '"><script>alert(1)</script>'
    web = client(_sample_records())
    response = web.get(
        "/",
        params={"q": payload, "severity": payload, "source": payload},
        headers=HEADERS,
    )
    assert response.status_code == 200
    text = response.text
    assert "<script>" not in text
    assert payload not in text
    assert "&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;" in text


def test_filter_bar_escapes_source_names():
    raw_source = 'Src"><script>alert(1)</script>'
    escaped = "Src&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;"
    record = ok_record(obs("TEST-HOST", source=raw_source), name=raw_source)
    response = client([record]).get("/", params={"source": raw_source}, headers=HEADERS)
    assert response.status_code == 200
    assert "<script>" not in response.text
    assert f'<option value="{escaped}" selected>{escaped}</option>' in response.text
    assert "&amp;quot;" not in response.text


def test_filtering_preserves_csp_zero_js_and_read_only_surface():
    web = client(_sample_records())
    response = web.get("/", params={"q": "crit", "severity": "critical"}, headers=HEADERS)
    assert response.status_code == 200
    assert (
        response.headers["content-security-policy"]
        == "default-src 'none'; style-src 'unsafe-inline'"
    )
    assert response.headers["cache-control"] == "no-store"
    assert "<script" not in response.text.lower()
    assert "onchange=" not in response.text.lower()
    assert "onclick=" not in response.text.lower()
    assert web.post("/?q=crit", headers=HEADERS).status_code == 405


def test_inventory_page_exposes_landmarks_skip_link_and_primary_nav():
    html = client([ok_record(obs("TEST-DEVICE"))]).get("/", headers=HEADERS).text
    assert '<body><a class="skip-link" href="#main-content">Skip to main content</a>' in html
    assert '<main id="main-content">' in html
    assert (
        '<header><nav aria-label="Primary">'
        '<a href="/" aria-current="page">Devices</a>'
        '<a href="/security">Security</a>'
        "</nav></header>"
    ) in html
    assert '<section class="src" aria-label="Sources">' in html


def test_security_page_exposes_landmarks_skip_link_and_active_nav():
    html = client([]).get("/security", headers=HEADERS).text
    assert '<body><a class="skip-link" href="#main-content">Skip to main content</a>' in html
    assert '<main id="main-content">' in html
    assert (
        '<header><nav aria-label="Primary">'
        '<a href="/">Devices</a>'
        '<a href="/security" aria-current="page">Security</a>'
        "</nav></header>"
    ) in html


def test_locked_page_keeps_skip_link_and_sources_label_without_primary_nav():
    response = client([ok_record(obs("TEST-DEVICE"))]).get("/", headers={})
    assert response.status_code == 403
    html = response.text
    assert '<body><a class="skip-link" href="#main-content">Skip to main content</a>' in html
    assert '<main id="main-content">' in html
    assert '<section class="src" aria-label="Sources">' in html
    assert '<nav aria-label="Primary">' not in html
    assert "<header>" not in html


def test_pages_render_descriptive_titles(tmp_path, empty_security_db):
    inventory_response = client([ok_record(obs("TEST-HOST"))]).get("/", headers=HEADERS)
    assert inventory_response.status_code == 200
    assert "<title>Devices - Keep</title>" in inventory_response.text

    security_configured = client([], security_db=empty_security_db).get(
        "/security", headers=HEADERS
    )
    assert security_configured.status_code == 200
    assert "<title>Security - Keep</title>" in security_configured.text

    security_unconfigured = client([], security_db=None).get("/security", headers=HEADERS)
    assert security_unconfigured.status_code == 200
    assert "<title>Security - Keep</title>" in security_unconfigured.text

    security_unavailable = client([], security_db=tmp_path / "missing.sqlite3").get(
        "/security", headers=HEADERS
    )
    assert security_unavailable.status_code == 503
    assert "<title>Security unavailable - Keep</title>" in security_unavailable.text

    locked_missing_config = client([], token="").get("/", headers=HEADERS)
    assert locked_missing_config.status_code == 403
    assert "<title>Sign-in not configured - Keep</title>" in locked_missing_config.text

    locked_refused = client([]).get("/", headers={})
    assert locked_refused.status_code == 403
    assert "<title>Access denied - Keep</title>" in locked_refused.text


def test_shell_escapes_title_html():
    default_html = _shell("<p>ok</p>")
    assert "<title>Keep</title>" in default_html

    escaped_html = _shell("<p>ok</p>", title="A <script>&\"'B")
    assert "<title>A &lt;script&gt;&amp;&quot;&#x27;B</title>" in escaped_html
    assert "<script>" not in escaped_html


def test_readyz_reflects_collector_thread_state():
    alive_response = client([], alive=True).get("/readyz")
    assert alive_response.status_code == 200
    assert alive_response.text == "ok"

    stopped_response = client([], alive=False).get("/readyz")
    assert stopped_response.status_code == 503
    assert stopped_response.text == "collector stopped"


def test_readyz_returns_503_when_runner_thread_is_none_or_missing():
    class NoneThreadRunner:
        thread = None

    class NoThreadRunner:
        pass

    for runner in (NoneThreadRunner(), NoThreadRunner()):
        response = _client_with_runner(runner).get("/readyz")
        assert response.status_code == 503
        assert response.text == "collector stopped"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (None, []),
        ("", []),
        (" , \t \n , ", []),
        ("192.0.2.1/32,198.51.100.2/32", ["192.0.2.1/32", "198.51.100.2/32"]),
        (
            "192.0.2.1/32   198.51.100.2/32\t203.0.113.3/32",
            ["192.0.2.1/32", "198.51.100.2/32", "203.0.113.3/32"],
        ),
        (
            " , operator@example.com,  reviewer@example.net\nadmin@example.test , ",
            ["operator@example.com", "reviewer@example.net", "admin@example.test"],
        ),
    ],
)
def test_words_parses_comma_and_whitespace_separated_values(monkeypatch, raw, expected):
    key = "KEEP_TEST_WORDS"
    if raw is None:
        monkeypatch.delenv(key, raising=False)
    else:
        monkeypatch.setenv(key, raw)
    assert _words(key) == expected


def _clear_keep_env(monkeypatch):
    for key in list(os.environ):
        if key.startswith("KEEP_"):
            monkeypatch.delenv(key, raising=False)


def _capture_from_env(monkeypatch):
    captured = {}
    started = []
    real_create_app = web_module.create_app

    def fake_start(self):
        started.append(self)

    def spy_create_app(gate, runner, *, security_db=None):
        captured["gate"] = gate
        captured["runner"] = runner
        captured["security_db"] = security_db
        return real_create_app(gate, runner, security_db=security_db)

    monkeypatch.setattr(Runner, "start", fake_start)
    monkeypatch.setattr(web_module, "create_app", spy_create_app)
    app = from_env()
    return app, captured, started


def test_from_env_uses_defaults_when_optional_vars_are_unset(monkeypatch):
    _clear_keep_env(monkeypatch)
    app, captured, started = _capture_from_env(monkeypatch)

    assert isinstance(app, FastAPI)
    assert len(started) == 1
    assert started[0] is captured["runner"]

    gate = captured["gate"]
    assert gate.token == b""
    assert gate.trusted == []
    assert gate.allowed_logins == set()
    assert gate.allowed_nodes == set()

    runner = captured["runner"]
    assert runner.interval == DEFAULT_INTERVAL_SECONDS
    unifi = next(c for c in runner.collectors if isinstance(c, UnifiCollector))
    assert unifi.site == "default"
    assert captured["security_db"] is None


def test_from_env_parses_lists_interval_site_and_security_db(monkeypatch, tmp_path):
    _clear_keep_env(monkeypatch)
    db_file = tmp_path / "security.db"
    monkeypatch.setenv("KEEP_PROXY_TOKEN", TOKEN)
    monkeypatch.setenv(
        "KEEP_TRUSTED_PROXY_CIDRS",
        "192.0.2.0/24, 198.51.100.10/32\t203.0.113.0/24",
    )
    monkeypatch.setenv(
        "KEEP_ALLOWED_LOGINS",
        "Operator@Example.com,  reviewer@example.net\n",
    )
    monkeypatch.setenv("KEEP_ALLOWED_NODES", "TEST-NODE-1, TEST-NODE-2   TEST-NODE-3")
    monkeypatch.setenv("KEEP_UNIFI_SITE", "TEST-SITE")
    monkeypatch.setenv("KEEP_COLLECT_INTERVAL_SECONDS", "120")
    monkeypatch.setenv("KEEP_SECURITY_DB", str(db_file))

    app, captured, started = _capture_from_env(monkeypatch)

    assert isinstance(app, FastAPI)
    assert len(started) == 1
    assert started[0] is captured["runner"]

    gate = captured["gate"]
    assert gate.token == TOKEN.encode()
    assert gate.trusted == [
        ip_network("192.0.2.0/24"),
        ip_network("198.51.100.10/32"),
        ip_network("203.0.113.0/24"),
    ]
    assert gate.allowed_logins == {"operator@example.com", "reviewer@example.net"}
    assert gate.allowed_nodes == {"TEST-NODE-1", "TEST-NODE-2", "TEST-NODE-3"}

    runner = captured["runner"]
    assert runner.interval == 120.0
    unifi = next(c for c in runner.collectors if isinstance(c, UnifiCollector))
    assert unifi.site == "TEST-SITE"
    assert captured["security_db"] == Path(db_file)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (None, 30.0),
        ("", 30.0),
        ("   ", 30.0),
        ("12.5", 12.5),
        ("0", 0.0),
    ],
)
def test_from_env_wires_whois_cache_ttl_seconds(monkeypatch, raw, expected):
    _clear_keep_env(monkeypatch)
    if raw is not None:
        monkeypatch.setenv("KEEP_WHOIS_CACHE_TTL_SECONDS", raw)

    seen = {}
    real_localapi_whois = web_module.localapi_whois

    def spy_localapi_whois(socket_path, *, ttl_seconds=30.0, **kwargs):
        seen["socket_path"] = socket_path
        seen["ttl_seconds"] = ttl_seconds
        return real_localapi_whois(socket_path, ttl_seconds=ttl_seconds, **kwargs)

    monkeypatch.setattr(web_module, "localapi_whois", spy_localapi_whois)
    _capture_from_env(monkeypatch)

    assert seen["socket_path"] == "/var/run/tailscale/tailscaled.sock"
    assert seen["ttl_seconds"] == expected


@pytest.mark.parametrize("raw", ["-1", "-0.1", "not-a-number", "nan", "inf", "-inf"])
def test_from_env_rejects_invalid_whois_cache_ttl_seconds(monkeypatch, raw):
    _clear_keep_env(monkeypatch)
    monkeypatch.setenv("KEEP_WHOIS_CACHE_TTL_SECONDS", raw)
    with pytest.raises(ValueError, match="KEEP_WHOIS_CACHE_TTL_SECONDS"):
        _capture_from_env(monkeypatch)


@pytest.mark.parametrize(
    ("scope", "message"),
    [
        ({"type": "lifespan"}, {"type": "lifespan.startup.complete"}),
        (
            {"type": "websocket", "path": "/ws"},
            {"type": "websocket.accept", "headers": [(b"x-test", b"1")]},
        ),
    ],
)
def test_security_headers_middleware_passes_non_http_scopes_through(scope, message):
    seen = {}
    sent = []

    async def receive():
        return {"type": "test.receive"}

    async def send(msg):
        sent.append(msg)

    async def inner_app(inner_scope, inner_receive, inner_send):
        seen["scope"] = inner_scope
        seen["receive"] = inner_receive
        seen["send"] = inner_send
        await inner_send(message)

    middleware = _SecurityHeadersMiddleware(inner_app)
    asyncio.run(middleware(scope, receive, send))

    assert seen["scope"] is scope
    assert seen["receive"] is receive
    assert seen["send"] is send
    assert sent == [message]


@pytest.mark.parametrize(
    ("first", "second"),
    [
        (TAILNET_CLIENT, "203.0.113.9"),
        ("203.0.113.9", TAILNET_CLIENT),
        (TAILNET_CLIENT, "198.51.100.6"),
    ],
)
def test_duplicate_forwarded_for_headers_are_refused(first, second):
    calls = []

    def whois(ip):
        calls.append(ip)
        return Who("operator@example.com", "TEST-NODE-1")

    web = client([ok_record(obs("TEST-DEVICE"))], whois=whois)
    headers = [
        ("X-Forwarded-For", first),
        ("X-Forwarded-For", second),
        ("X-Keep-Proxy-Token", TOKEN),
    ]
    api_response = web.get("/api/v1/devices", headers=headers)
    assert api_response.status_code == 403
    assert api_response.json()["reason"] == "no_client"

    page_response = web.get("/", headers=headers)
    assert page_response.status_code == 403
    assert "TEST-DEVICE" not in page_response.text
    assert calls == []


@pytest.mark.parametrize(
    ("first", "second"),
    [
        (TOKEN, "WRONG-PROXY-TOKEN"),
        ("WRONG-PROXY-TOKEN", TOKEN),
        (TOKEN, TOKEN),
    ],
)
def test_duplicate_proxy_token_headers_are_refused(first, second):
    calls = []

    def whois(ip):
        calls.append(ip)
        return Who("operator@example.com", "TEST-NODE-1")

    web = client([ok_record(obs("TEST-DEVICE"))], whois=whois)
    headers = [
        ("X-Forwarded-For", TAILNET_CLIENT),
        ("X-Keep-Proxy-Token", first),
        ("X-Keep-Proxy-Token", second),
    ]
    api_response = web.get("/api/v1/devices", headers=headers)
    assert api_response.status_code == 403
    assert api_response.json()["reason"] == "bad_proxy_token"

    page_response = web.get("/", headers=headers)
    assert page_response.status_code == 403
    assert "TEST-DEVICE" not in page_response.text
    assert calls == []


def test_html_css_includes_focus_visible_and_minimum_target_sizes():
    html = client([ok_record(obs())]).get("/", headers=HEADERS).text
    style = html.split("<style>", 1)[1].split("</style>", 1)[0]
    assert "a:focus-visible,summary:focus-visible,.filter button:focus-visible{" in style
    assert "outline:2px solid currentColor" in style
    assert "summary{cursor:pointer;font-weight:600;min-height:24px;padding:4px 0}" in style
    assert (
        "header nav a,p>a{display:inline-flex;align-items:center;min-height:24px;min-width:24px;"
        in style
    )


def test_finding_and_filter_summary_links_enforce_minimum_target_size():
    web = client([ok_record(obs())])
    for path in ("/", "/security"):
        html = web.get(path, headers=HEADERS).text
        style = html.split("<style>", 1)[1].split("</style>", 1)[0]
        assert (
            ".dev li a,.filter-summary a{display:inline-block;"
            "min-height:24px;min-width:24px;padding:2px 0;overflow-wrap:anywhere}"
        ) in style
        assert ".filter button{cursor:pointer;font-weight:600;min-height:24px}" in style


def test_finding_rows_preserve_list_spacing_and_pill_flex_alignment():
    html = client([ok_record(obs())]).get("/", headers=HEADERS).text
    style = html.split("<style>", 1)[1].split("</style>", 1)[0]
    assert "li{padding:2px 0}" in style
    assert "li:has(> .pill){display:flex;align-items:baseline;gap:4px}" in style
    assert (
        ".pill{font-size:0.75rem;font-weight:600;min-width:4.5em;display:inline-block;flex-shrink:0}"
        in style
    )


@pytest.mark.parametrize("path", ["/", "/security"])
def test_html_css_uses_rem_typography_on_rendered_pages(path):
    html = client([ok_record(obs())]).get(path, headers=HEADERS).text
    style = html.split("<style>", 1)[1].split("</style>", 1)[0]
    assert "body{margin:0;background:var(--bg);color:var(--ink);font:0.9375rem/1.45" in style
    assert "h1{font-size:1.375rem;margin:0}h2{font-size:0.9375rem;margin:28px 0 8px}" in style
    assert ".sub,.note{color:var(--mute);font-size:0.8125rem}" in style
    assert ".filter input,.filter select,.filter button{font:inherit;font-size:0.875rem;" in style
    assert ".pill{font-size:0.75rem;font-weight:600;min-width:4.5em;" in style


def test_css_has_no_fixed_px_font_size_declarations():
    assert re.search(r"font(?:-size)?:\s*\d+(?:\.\d+)?px\b", CSS) is None
    assert ".meta{color:var(--mute);font-size:0.8125rem}" in CSS
    assert (
        ".sev-row{gap:12px;margin-top:8px;padding-top:8px;"
        "border-top:1px solid var(--line);font-size:0.8125rem}"
    ) in CSS
    assert (
        ".chip{border:1px solid var(--line);border-radius:6px;padding:4px 9px;font-size:0.8125rem;"
    ) in CSS
    assert "margin-top:8px;font-size:0.8125rem;color:var(--mute)}" in CSS


@pytest.mark.parametrize("path", ["/", "/security"])
def test_html_css_includes_forced_colors_active_rules(path):
    html = client([ok_record(obs())]).get(path, headers=HEADERS).text
    style = html.split("<style>", 1)[1].split("</style>", 1)[0]
    assert "@media(forced-colors:active){" in style
    assert (
        ".src > div,.src > article,.dev,details,.triage,.filter,.locked,.chip,"
        ".filter input,.filter select,.filter button{border:1px solid CanvasText}"
    ) in style
    assert (
        "a:focus-visible,summary:focus-visible,.filter button:focus-visible"
        "{outline:2px solid Highlight;outline-offset:2px}"
    ) in style
    assert ".skip-link:focus{background:Canvas;color:CanvasText;border-color:Highlight}" in style
    assert "a.chip:hover{border-color:Highlight}" in style


class _SequenceCollector:
    name = "Action1"

    def __init__(self, batches):
        self._batches = list(batches)

    def missing(self):
        return []

    def collect(self):
        return self._batches.pop(0)


def _client_with_runner(runner, *, security_db: Path | None = None) -> TestClient:
    who = Who("operator@example.com", "TEST-NODE-1")
    gate = Gate(
        TOKEN,
        ["127.0.0.1/32"],
        {"operator@example.com"},
        set(),
        lambda _: who,
        TEST_TAILNET,
    )
    app = create_app(gate, runner, security_db=security_db)
    return TestClient(app, client=("127.0.0.1", 5000))


def _install_build_spies(monkeypatch) -> dict[str, int]:
    counts = {"web_builds": 0, "security_builds": 0, "index_calls": 0}
    real_web_build = web_module.build
    real_security_build = security_module.build
    real_index_devices = security_module.index_devices

    def spy_web_build(records, now, lifecycle=None, catalog=None):
        counts["web_builds"] += 1
        return real_web_build(records, now, lifecycle=lifecycle, catalog=catalog)

    def spy_security_build(records, now):
        counts["security_builds"] += 1
        return real_security_build(records, now)

    def spy_index_devices(view):
        counts["index_calls"] += 1
        return real_index_devices(view)

    monkeypatch.setattr(web_module, "build", spy_web_build)
    monkeypatch.setattr(security_module, "build", spy_security_build)
    monkeypatch.setattr(security_module, "index_devices", spy_index_devices)
    return counts


def _assert_generation_endpoints(
    web: TestClient, expected_name: str, expected_critical: int
) -> None:
    for _ in range(2):
        assert expected_name in web.get("/", headers=HEADERS).text
        assert (
            web.get("/api/v1/devices", headers=HEADERS).json()["devices"][0]["name"]
            == expected_name
        )
        assert expected_name in web.get("/security", headers=HEADERS).text
        sec_payload = web.get("/api/v1/security", headers=HEADERS).json()
        device = sec_payload["people"][0]["devices"][0]
        assert (device["name"], device["readings"][0]["updates_critical"]) == (
            expected_name,
            expected_critical,
        )


def test_real_runner_caches_inventory_view_and_device_index_per_generation(
    monkeypatch, security_db_with_owner
):
    collector = _SequenceCollector(
        [
            [obs("TEST-GEN-1", ref="TEST-REF-1", updates_critical=2)],
            [obs("TEST-GEN-2", ref="TEST-REF-1", updates_critical=7)],
        ]
    )
    runner = Runner([collector], 60)
    runner.collect_once()
    counts = _install_build_spies(monkeypatch)
    web = _client_with_runner(runner, security_db=security_db_with_owner)

    _assert_generation_endpoints(web, "TEST-GEN-1", 2)
    assert counts == {"web_builds": 1, "security_builds": 0, "index_calls": 1}

    runner.collect_once()
    _assert_generation_endpoints(web, "TEST-GEN-2", 7)
    assert counts == {"web_builds": 2, "security_builds": 0, "index_calls": 2}


def test_offline_last_seen_rollover_rebuilds_view_but_keeps_security_device_index(
    monkeypatch, security_db_with_owner
):
    db_path = security_db_with_owner
    last_seen = datetime(2026, 1, 2, 12, 0, tzinfo=UTC)
    collector = _SequenceCollector(
        [
            [
                obs(
                    "TEST-OFFLINE",
                    ref="TEST-REF-1",
                    online=False,
                    last_seen=last_seen,
                    vulns_critical=0,
                    updates_critical=0,
                )
            ]
        ]
    )
    runner = Runner([collector], 60)
    runner.collect_once()

    class FakeDatetime(datetime):
        current = last_seen + timedelta(hours=12)

        @classmethod
        def now(cls, tz=None):
            return cls.current

    monkeypatch.setattr(web_module, "datetime", FakeDatetime)
    counts = _install_build_spies(monkeypatch)
    web = _client_with_runner(runner, security_db=db_path)

    assert (
        'Offline, last seen <time datetime="2026-01-02T12:00:00Z">12 hours ago</time>'
        in web.get("/", headers=HEADERS).text
    )
    assert web.get("/api/v1/security", headers=HEADERS).status_code == 200
    assert counts == {"web_builds": 1, "security_builds": 0, "index_calls": 1}

    FakeDatetime.current = last_seen + timedelta(hours=13) - timedelta(seconds=1)
    assert (
        'Offline, last seen <time datetime="2026-01-02T12:00:00Z">12 hours ago</time>'
        in web.get("/", headers=HEADERS).text
    )
    assert counts["web_builds"] == 1

    FakeDatetime.current = last_seen + timedelta(hours=13)
    assert (
        'Offline, last seen <time datetime="2026-01-02T12:00:00Z">13 hours ago</time>'
        in web.get("/", headers=HEADERS).text
    )
    api_devices_hour13 = web.get("/api/v1/devices", headers=HEADERS).json()
    sec_payload = web.get("/api/v1/security", headers=HEADERS).json()
    assert (
        api_devices_hour13["devices"][0]["findings"][0]["summary"],
        sec_payload["people"][0]["devices"][0]["name"],
        counts,
    ) == (
        "Offline, last seen 13 hours ago",
        "TEST-OFFLINE",
        {"web_builds": 2, "security_builds": 0, "index_calls": 1},
    )


def test_fake_runner_without_snapshot_with_generation_falls_back_to_direct_build(monkeypatch):
    builds = 0
    real_build = web_module.build

    def spy_build(records, now, lifecycle=None, catalog=None):
        nonlocal builds
        builds += 1
        return real_build(records, now, lifecycle=lifecycle, catalog=catalog)

    monkeypatch.setattr(web_module, "build", spy_build)
    web = client([ok_record(obs("TEST-FALLBACK"))])

    assert "TEST-FALLBACK" in web.get("/", headers=HEADERS).text
    assert web.get("/api/v1/devices", headers=HEADERS).json()["devices"][0]["name"] == (
        "TEST-FALLBACK"
    )
    assert builds == 2


def _run_concurrent_cache_calls(call, first_entered: threading.Event, release: threading.Event):
    results: list[object] = [None, None]
    second_ready = threading.Event()

    def worker(slot: int, signal_ready: bool) -> None:
        if signal_ready:
            second_ready.set()
        results[slot] = call()

    t1 = threading.Thread(target=worker, args=(0, False))
    t2 = threading.Thread(target=worker, args=(1, True))
    t1.start()
    assert first_entered.wait(timeout=2)
    t2.start()
    assert second_ready.wait(timeout=2)
    threading.Event().wait(0.05)
    release.set()
    t1.join(timeout=2)
    t2.join(timeout=2)
    assert not t1.is_alive() and not t2.is_alive()
    return results


def test_inventory_cache_get_view_serializes_concurrent_builds(monkeypatch):
    cache = web_module._InventoryCache()
    records = [ok_record(obs("TEST-CONCURRENT-VIEW"))]
    first_entered = threading.Event()
    release = threading.Event()
    real_build = web_module.build
    builds = 0

    def slow_build(recs, now, lifecycle=None, catalog=None):
        nonlocal builds
        builds += 1
        first_entered.set()
        assert release.wait(timeout=2)
        return real_build(recs, now, lifecycle=lifecycle, catalog=catalog)

    monkeypatch.setattr(web_module, "build", slow_build)
    results = _run_concurrent_cache_calls(
        lambda: cache.get_view(records, 1, NOW), first_entered, release
    )

    assert builds == 1
    assert results[0] is results[1]


def test_inventory_cache_get_device_index_serializes_concurrent_builds(monkeypatch):
    cache = web_module._InventoryCache()
    records = [ok_record(obs("TEST-CONCURRENT-INDEX"))]
    first_entered = threading.Event()
    release = threading.Event()
    real_build = web_module.build
    real_index = security_module.index_devices
    builds = 0
    indexes = 0

    def slow_build(recs, now, lifecycle=None, catalog=None):
        nonlocal builds
        builds += 1
        first_entered.set()
        assert release.wait(timeout=2)
        return real_build(recs, now, lifecycle=lifecycle, catalog=catalog)

    def spy_index(view):
        nonlocal indexes
        indexes += 1
        return real_index(view)

    monkeypatch.setattr(web_module, "build", slow_build)
    monkeypatch.setattr(security_module, "index_devices", spy_index)
    results = _run_concurrent_cache_calls(
        lambda: cache.get_device_index(records, 1, NOW), first_entered, release
    )

    assert builds == 1
    assert indexes == 1
    assert results[0] is results[1]


def test_inventory_cache_ignores_stale_generation_writes():
    cache = web_module._InventoryCache()
    records_gen2 = [ok_record(obs("TEST-GEN-2", ref="TEST-REF-2"))]
    records_gen1 = [ok_record(obs("TEST-GEN-1", ref="TEST-REF-1"))]

    view2 = cache.get_view(records_gen2, 2, NOW)
    index2 = cache.get_device_index(records_gen2, 2, NOW)

    stale_view = cache.get_view(records_gen1, 1, NOW)
    stale_index = cache.get_device_index(records_gen1, 1, NOW)

    assert stale_view is not view2
    assert stale_index is not index2
    assert cache.get_view(records_gen2, 2, NOW) is view2
    assert cache.get_device_index(records_gen2, 2, NOW) is index2


def test_inventory_cache_get_device_index_builds_when_same_generation_lacks_view_and_index(
    monkeypatch,
):
    cache = web_module._InventoryCache()
    cache._generation = 1
    assert cache._view is None
    assert cache._device_index is None

    counts = _install_build_spies(monkeypatch)
    records = [ok_record(obs("TEST-FALLTHROUGH", ref="TEST-REF-1"))]

    index = cache.get_device_index(records, 1, NOW)

    assert counts == {"web_builds": 1, "security_builds": 0, "index_calls": 1}
    assert ("action1", "test-ref-1") in index
    rank, device = index[("action1", "test-ref-1")]
    assert rank == 0
    assert device.name == "TEST-FALLTHROUGH"


class _HeadingParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.headings: list[tuple[int, str]] = []
        self._level: int | None = None
        self._buf: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if len(tag) == 2 and tag[0] == "h" and tag[1] in "123456":
            self._level = int(tag[1])
            self._buf = []

    def handle_data(self, data: str) -> None:
        if self._level is not None:
            self._buf.append(data)

    def handle_endtag(self, tag: str) -> None:
        if self._level is not None and tag == f"h{self._level}":
            self.headings.append((self._level, "".join(self._buf).strip()))
            self._level = None
            self._buf = []


def _headings(html: str) -> list[tuple[int, str]]:
    parser = _HeadingParser()
    parser.feed(html)
    return parser.headings


def _assert_no_skipped_heading_levels(html: str) -> list[tuple[int, str]]:
    headings = _headings(html)
    assert headings and headings[0][0] == 1
    for (prev, _), (curr, _) in zip(headings, headings[1:], strict=False):
        assert curr <= prev + 1, f"Skipped heading level: h{prev} -> h{curr} in {headings}"
    return headings


def test_inventory_page_uses_semantic_heading_hierarchy():
    records = _sample_records()

    inventory_html = client(records).get("/", headers=HEADERS).text
    inventory_headings = _assert_no_skipped_heading_levels(inventory_html)
    assert '<span class="name">' not in inventory_html
    assert '<h3 class="name">TEST-CRIT-HOST</h3>' in inventory_html
    assert '<h3 class="name">TEST-HEALTHY-HOST</h3>' in inventory_html
    assert (3, "TEST-CRIT-HOST") in inventory_headings
    assert (3, "TEST-PHONE") in inventory_headings

    style = inventory_html.split("<style>", 1)[1].split("</style>", 1)[0]
    assert ".name{margin:0;font-size:inherit;font-weight:600;overflow-wrap:anywhere}" in style


def test_security_people_section_uses_semantic_heading_hierarchy(populated_security_db):
    records = _sample_records()

    security_html = (
        client(records, security_db=populated_security_db).get("/security", headers=HEADERS).text
    )
    security_headings = _assert_no_skipped_heading_levels(security_html)
    assert '<span class="name">' not in security_html
    assert (2, "TEST-PERSON") in security_headings
    assert (4, "TEST-CRIT-HOST") in security_headings
    assert (4, "TEST-SERVICE") in security_headings
    assert '<h4 class="name">TEST-CRIT-HOST</h4>' in security_html
    assert '<h4 class="name">TEST-SERVICE</h4>' in security_html


def test_security_incidents_section_uses_semantic_heading_hierarchy(populated_security_db):
    records = _sample_records()

    security_html = (
        client(records, security_db=populated_security_db).get("/security", headers=HEADERS).text
    )
    security_headings = _assert_no_skipped_heading_levels(security_html)
    assert (2, "Incident feed") in security_headings
    assert (3, "TEST-OPEN-INCIDENT") in security_headings
    assert (3, "TEST-CLOSED-INCIDENT") in security_headings
    assert '<h3 class="name">TEST-OPEN-INCIDENT</h3>' in security_html
    assert '<h3 class="name">TEST-CLOSED-INCIDENT</h3>' in security_html


def test_fallback_pages_use_semantic_heading_hierarchy(tmp_path):
    records = _sample_records()

    unconfigured_html = client([], security_db=None).get("/security", headers=HEADERS).text
    assert _assert_no_skipped_heading_levels(unconfigured_html) == [(1, "Security")]

    unavailable_html = (
        client([], security_db=tmp_path / "missing.sqlite3").get("/security", headers=HEADERS).text
    )
    assert _assert_no_skipped_heading_levels(unavailable_html) == [(1, "Security")]

    locked_html = client(records).get("/", headers={}).text
    assert _assert_no_skipped_heading_levels(locked_html) == [
        (1, "Keep"),
        (2, "Sources"),
        (3, "Action1"),
        (3, "UniFi"),
    ]


def test_refusal_and_unavailable_pages_use_alert_role_exclusively(tmp_path, populated_security_db):
    records = _sample_records()

    refused = client(records).get("/", headers={})
    assert refused.status_code == 403
    assert '<div class="locked" role="alert">' in refused.text

    unconfigured_auth = client(records, token="").get("/", headers=HEADERS)
    assert unconfigured_auth.status_code == 403
    assert '<div class="locked" role="alert">' in unconfigured_auth.text

    unavailable = client([], security_db=tmp_path / "missing.sqlite3").get(
        "/security", headers=HEADERS
    )
    assert unavailable.status_code == 503
    assert '<p class="locked" role="alert">Security database unavailable.</p>' in unavailable.text

    normal_inventory = client(records).get("/", headers=HEADERS).text
    normal_security = (
        client(records, security_db=populated_security_db).get("/security", headers=HEADERS).text
    )
    assert 'role="alert"' not in normal_inventory
    assert 'role="alert"' not in normal_security


def test_inventory_status_and_empty_states_use_status_role():
    records = _sample_records()

    filtered = client(records).get("/", params={"q": "no-such-device"}, headers=HEADERS).text
    assert '<span role="status">Showing 0 of 7 devices (q: "no-such-device")</span>' in filtered
    assert '<p class="sub" role="status">No devices match the current filters.</p>' in filtered

    healthy_only = client(records).get("/", params={"q": "TEST-HEALTHY-HOST"}, headers=HEADERS).text
    assert (
        '<p class="sub" role="status">No devices needing attention match the current filters.</p>'
        in healthy_only
    )

    unread = client([SourceRecord("Action1", SourceState.PENDING)]).get("/", headers=HEADERS).text
    assert (
        '<p class="sub" role="status">'
        "No source has been read yet, so this list says nothing.</p>" in unread
    )

    nothing_flagged = (
        client([ok_record(obs("TEST-CLEAN", vulns_critical=0))]).get("/", headers=HEADERS).text
    )
    assert (
        '<p class="sub" role="status">Nothing flagged by the sources read so far.</p>'
        in nothing_flagged
    )


def test_security_status_and_empty_states_use_status_role(empty_security_db, populated_security_db):
    unconfigured_sec = client([], security_db=None).get("/security", headers=HEADERS).text
    assert (
        '<p class="sub" role="status">Security database is not configured.</p>' in unconfigured_sec
    )

    empty_sec = client([], security_db=empty_security_db).get("/security", headers=HEADERS).text
    assert '<p class="sub" role="status">No people recorded.</p>' in empty_sec
    assert '<p class="sub" role="status">No matched incidents recorded.</p>' in empty_sec

    closed_db = populated_security_db
    with closing(sqlite3.connect(closed_db)) as db:
        db.execute("PRAGMA synchronous = OFF")
        with db:
            db.execute(
                "UPDATE incidents SET state = 'done', state_checked_on = '2026-02-04' WHERE id = 1"
            )
    no_open_sec = client([], security_db=closed_db).get("/security", headers=HEADERS).text
    assert '<p class="sub" role="status">No open incidents.</p>' in no_open_sec


def test_source_card_css_uses_direct_child_selector_on_inventory_and_locked_pages():
    rec = ok_record(obs("TEST-DEVICE", source="TEST-SOURCE-A"), name="TEST-SOURCE-A")
    responses = [
        client([rec]).get("/", headers=HEADERS),
        client([rec]).get("/", headers={}),
        client([rec], token="").get("/", headers=HEADERS),
    ]
    for response in responses:
        style = response.text.split("<style>", 1)[1].split("</style>", 1)[0]
        assert ".src > div,.src > article,.dev{" in style
        assert ".src div,.dev{" not in style
        assert ".src article,.dev{" not in style


def test_inventory_page_renders_sub_day_offline_age_and_joined_details():
    shared = mac(0x21)
    recent_offline = datetime.now(UTC) - timedelta(hours=3)
    rec_a = ok_record(
        obs(
            "TEST-WORKSTATION",
            source="TEST-SOURCE-A",
            macs=(shared,),
            detail="Workstation OS 14",
            online=False,
            last_seen=recent_offline,
            vulns_critical=0,
        ),
        name="TEST-SOURCE-A",
    )
    rec_b = ok_record(
        Observation(
            source="TEST-SOURCE-B",
            ref="net-1",
            observed_at=NOW,
            kind=Kind.CLIENT,
            name="TEST-WORKSTATION-NET",
            macs=(shared,),
            detail="wired <b>192.0.2.10</b>",
            online=True,
        ),
        name="TEST-SOURCE-B",
    )
    response = client([rec_a, rec_b]).get("/", headers=HEADERS)
    assert response.status_code == 200
    expected_dt = (
        recent_offline.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")
    )
    assert f'Offline, last seen <time datetime="{expected_dt}">3 hours ago</time>' in response.text
    assert "Workstation OS 14, wired &lt;b&gt;192.0.2.10&lt;/b&gt;" in response.text
    assert "wired <b>192.0.2.10</b>" not in response.text


def test_inventory_page_wraps_source_failure_and_offline_ages_in_time_elements():
    now = datetime(2026, 1, 2, 2, 0, tzinfo=UTC)
    offline_at = datetime(2026, 1, 2, 0, 0, tzinfo=UTC)
    record = SourceRecord(
        "Action1",
        SourceState.OK,
        last_success=datetime(2026, 1, 2, 1, 55, tzinfo=UTC),
        observations=[
            obs("TEST-OFFLINE", ref="off-1", online=False, last_seen=offline_at, vulns_critical=0)
        ],
    )
    failures = [SourceFailure("Action1", datetime(2026, 1, 2, 1, 30, tzinfo=UTC), "timed out")]

    html = inventory_page(build([record], now), [record], failures, "operator@example.com", now)

    assert 'read <time datetime="2026-01-02T01:55:00Z">5 minutes ago</time>' in html
    assert (
        '<li><time datetime="2026-01-02T01:30:00Z">30 minutes ago</time>: Action1, timed out</li>'
        in html
    )
    assert 'Offline, last seen <time datetime="2026-01-02T00:00:00Z">2 hours ago</time>' in html


def test_security_page_wraps_dates_and_timestamps_in_semantic_time_elements(
    populated_security_db, monkeypatch
):
    with closing(sqlite3.connect(populated_security_db)) as db:
        db.execute("PRAGMA synchronous = OFF")
        db.executescript("""
            UPDATE people SET breach_count = 1, latest_breach_name = 'TEST-BREACH',
                latest_breach_on = '2026-01-15', passwords_involved = 1,
                breach_checked_on = '2026-01-20' WHERE id = 1;
            INSERT INTO controls (person_id, control, status, checked_on)
                VALUES (1, 'equifax_freeze', 'in place', '2026-01-21');
        """)

    class FixedDatetime(datetime):
        @classmethod
        def now(cls, tz=None):
            return NOW + timedelta(minutes=5)

    monkeypatch.setattr(web_module, "datetime", FixedDatetime)
    html = (
        client(_sample_records(), security_db=populated_security_db)
        .get("/security", headers=HEADERS)
        .text
    )

    assert '<time datetime="2026-01-02T00:00:00Z">5 minutes ago</time>' in html
    assert '<time datetime="2026-01-15">2026-01-15</time>' in html
    assert '<time datetime="2026-01-20">2026-01-20</time>' in html
    assert '<time datetime="2026-01-21">2026-01-21</time>' in html
    assert '<time datetime="2026-02-01">2026-02-01</time>' in html
    assert '<time datetime="2026-02-02">2026-02-02</time>' in html
    assert '<time datetime="2026-02-03">2026-02-03</time>' in html


def test_time_helpers_fall_back_safely_for_missing_or_non_iso_values(caplog):
    assert _time_age(None, NOW) == "never"
    assert _time_moment(None, "unknown") == "unknown"
    assert _time_date(None) == "Unknown"

    with caplog.at_level(logging.WARNING, logger="keep.page"):
        invalid_calendar = _time_date("2026-02-30")
    assert invalid_calendar == "2026-02-30"
    assert "<time datetime=" not in invalid_calendar
    assert any("2026-02-30" in record.getMessage() for record in caplog.records)

    assert _time_date("not-a-date") == "not-a-date"
    assert "<time" not in _time_date("not-a-date")
    assert _time_date("<b>2026-01-02</b>") == "&lt;b&gt;2026-01-02&lt;/b&gt;"
    assert _time_date("2026-01-02") == '<time datetime="2026-01-02">2026-01-02</time>'


def test_decorative_metadata_separators_are_aria_hidden_on_inventory_and_security(
    populated_security_db,
):
    inventory_html = client(_sample_records()).get("/", headers=HEADERS).text
    security_html = (
        client(_sample_records(), security_db=populated_security_db)
        .get("/security", headers=HEADERS)
        .text
    )

    assert (
        'computer <span aria-hidden="true">|</span> Workstation OS 14 '
        '<span aria-hidden="true">|</span> Action1' in inventory_html
    )
    assert (
        'Vendor incident <span aria-hidden="true">|</span> TEST-SERVICE '
        '<span aria-hidden="true">|</span> Reported '
        '<time datetime="2026-02-01">2026-02-01</time>' in security_html
    )
    assert " | " not in inventory_html
    assert " | " not in security_html


def test_finding_links_include_device_context_in_aria_label():
    host_a = obs(
        "TEST-HOST-A",
        ref="a",
        vulns_critical=0,
        reboot_required=True,
        link="https://console.example.com/devices/a",
    )
    host_b = obs(
        "TEST-HOST-B",
        ref="b",
        vulns_critical=0,
        reboot_required=True,
        link="https://console.example.com/devices/b",
    )
    html = client([ok_record(host_a, host_b)]).get("/", headers=HEADERS).text

    assert (
        '<a href="https://console.example.com/devices/a" rel="noreferrer" '
        'aria-label="Reboot required for TEST-HOST-A">Reboot required</a>'
    ) in html
    assert (
        '<a href="https://console.example.com/devices/b" rel="noreferrer" '
        'aria-label="Reboot required for TEST-HOST-B">Reboot required</a>'
    ) in html


def test_finding_link_aria_label_escapes_html_special_characters():
    device = Observation(
        source="UniFi",
        ref="fw-1",
        observed_at=NOW,
        kind=Kind.NETWORK_DEVICE,
        name="TEST \"A\" & <B> 'C'",
        online=True,
        firmware_pending=True,
        firmware_target="1.2 \"beta\" & <v2> 'rc'",
        link="https://console.example.com/devices/fw-1",
    )
    html = client([ok_record(device, name="UniFi")]).get("/", headers=HEADERS).text

    assert (
        '<a href="https://console.example.com/devices/fw-1" rel="noreferrer" '
        'aria-label="Firmware update available: '
        "1.2 &quot;beta&quot; &amp; &lt;v2&gt; &#x27;rc&#x27; "
        'for TEST &quot;A&quot; &amp; &lt;B&gt; &#x27;C&#x27;">'
        "Firmware update available: 1.2 &quot;beta&quot; &amp; &lt;v2&gt; &#x27;rc&#x27;</a>"
    ) in html
    assert "<v2>" not in html
    assert "<B>" not in html


def test_finding_link_omits_aria_label_for_blank_name_and_skips_non_https():
    blank_name = obs(
        "",
        ref="blank",
        vulns_critical=0,
        reboot_required=True,
        link="https://console.example.com/devices/blank",
    )
    whitespace_name = obs(
        "   ",
        ref="spaces",
        vulns_critical=0,
        reboot_required=True,
        link="https://console.example.com/devices/spaces",
    )
    http_link = obs(
        "TEST-HTTP-HOST",
        ref="http",
        vulns_critical=0,
        reboot_required=True,
        link="http://console.example.com/devices/http",
    )
    js_link = obs(
        "TEST-JS-HOST",
        ref="js",
        vulns_critical=0,
        reboot_required=True,
        link="javascript:alert(1)",
    )
    html = (
        client([ok_record(blank_name, whitespace_name, http_link, js_link)])
        .get("/", headers=HEADERS)
        .text
    )

    assert (
        '<a href="https://console.example.com/devices/blank" rel="noreferrer">Reboot required</a>'
    ) in html
    assert (
        '<a href="https://console.example.com/devices/spaces" rel="noreferrer">Reboot required</a>'
    ) in html
    assert 'aria-label="Reboot required for "' not in html
    assert "http://console.example.com/devices/http" not in html
    assert "javascript:alert(1)" not in html


def test_offline_finding_link_keeps_time_markup_and_uses_plain_text_aria_label():
    now = datetime(2026, 1, 2, 2, 0, tzinfo=UTC)
    offline_at = datetime(2026, 1, 2, 0, 0, tzinfo=UTC)
    record = SourceRecord(
        "Action1",
        SourceState.OK,
        last_success=now,
        observations=[
            obs(
                "TEST-OFFLINE",
                ref="off-1",
                online=False,
                last_seen=offline_at,
                vulns_critical=0,
                link="https://console.example.com/devices/off-1",
            )
        ],
    )
    html = inventory_page(build([record], now), [record], [], "operator@example.com", now)

    assert (
        '<a href="https://console.example.com/devices/off-1" rel="noreferrer" '
        'aria-label="Offline, last seen 2 hours ago for TEST-OFFLINE">'
        'Offline, last seen <time datetime="2026-01-02T00:00:00Z">2 hours ago</time></a>'
    ) in html


def test_inventory_and_locked_routes_add_list_role_and_sources_heading():
    failures = [SourceFailure("TEST-SOURCE-A", NOW, "timed out")]
    web = client(_sample_records(), failures=failures)

    inventory_html = web.get("/", headers=HEADERS).text
    assert "<ul>" not in inventory_html
    assert '<ul role="list">' in inventory_html
    assert inventory_html.count("<h2>Sources</h2>") == 1
    assert '<span class="pill critical">critical</span> <a href=' in inventory_html

    locked_html = web.get("/", headers={}).text
    assert "<ul>" not in locked_html
    assert locked_html.count("<h2>Sources</h2>") == 1


def test_security_route_adds_list_role_and_incident_pill_spacing(populated_security_db):
    security_html = (
        client(_sample_records(), security_db=populated_security_db)
        .get("/security", headers=HEADERS)
        .text
    )

    assert "<ul>" not in security_html
    assert '<ul role="list">' in security_html
    assert (
        '<span class="pill high">high</span> <h3 class="name">TEST-OPEN-INCIDENT</h3>'
        in security_html
    )
    assert (
        '<span class="pill low">low</span> <h3 class="name">TEST-CLOSED-INCIDENT</h3>'
        in security_html
    )


def test_load_security_schema_rejects_unexpected_paths(tmp_path):
    other = tmp_path / "other.sql"
    other.write_text("CREATE TABLE t (id INTEGER);\n", encoding="ascii")
    symlink = tmp_path / "link.sql"
    symlink.symlink_to(SECURITY_SCHEMA)

    with pytest.raises(ValueError):
        _load_security_schema(other)
    with pytest.raises(ValueError):
        _load_security_schema(symlink)


@pytest.mark.parametrize(
    "bad_bytes",
    [
        b"",
        b"   \n",
        b"CREATE TABLE broken (",
        b"CREATE TABLE bad (\xff);\n",
    ],
)
def test_load_security_schema_rejects_bad_content(tmp_path, monkeypatch, bad_bytes):
    bad_schema = tmp_path / "security.sql"
    bad_schema.write_bytes(bad_bytes)
    monkeypatch.setitem(globals(), "SECURITY_SCHEMA", bad_schema)

    with pytest.raises(ValueError):
        _load_security_schema(bad_schema)


def test_load_security_schema_rejects_non_file(tmp_path, monkeypatch):
    missing = tmp_path / "missing.sql"
    monkeypatch.setitem(globals(), "SECURITY_SCHEMA", missing)
    with pytest.raises(ValueError):
        _load_security_schema(missing)

    monkeypatch.setitem(globals(), "SECURITY_SCHEMA", tmp_path)
    with pytest.raises(ValueError):
        _load_security_schema(tmp_path)


def test_from_env_selects_durable_inventory(monkeypatch):
    _clear_keep_env(monkeypatch)
    monkeypatch.setenv("KEEP_INVENTORY_DSN", "dbname=inventory_test")
    _, captured, _ = _capture_from_env(monkeypatch)
    assert captured["runner"].store is not None


def test_read_outage_marks_previous_reading_stale_and_recovery_clears_gap(monkeypatch, caplog):
    import psycopg

    from keep.storage import ReadingStore

    store = ReadingStore("dbname=inventory_test")
    read = store.read

    def good_snapshot(names):
        return {name: ok_record(obs("TEST-GOOD"), name=name) for name in names}, []

    monkeypatch.setattr(store, "read", good_snapshot)
    runner = Runner([_pages()], 60, store=store)
    web = _client_with_runner(runner)
    before = web.get("/api/v1/devices", headers=HEADERS).json()

    def unavailable():
        raise psycopg.OperationalError("TEST-PRIVATE")

    with monkeypatch.context() as patch:
        patch.setattr(store, "read", read)
        patch.setattr(store, "_connect", unavailable)
        [record], _ = runner.snapshot()
        assert record.state is SourceState.FAILED
        assert record.reason == "storage unavailable"
        assert "stale" in web.get("/", headers=HEADERS).text
        assert "TEST-PRIVATE" not in caplog.text
    assert before["devices"][0]["name"] == "TEST-GOOD"
    assert web.get("/api/v1/devices", headers=HEADERS).json() == before


@pytest.fixture(scope="module")
def inventory_database(tmp_path_factory):
    """Use only a private, disposable cluster with a local socket."""
    import shlex
    import subprocess

    import psycopg

    if not shutil.which("pg_config") or os.name != "posix" or os.getuid() == 0:
        pytest.skip("requires local database tools and a non-root user")
    bindir = Path(subprocess.check_output(["pg_config", "--bindir"], text=True, timeout=5).strip())
    if not (bindir / "initdb").exists():
        pytest.skip("requires local database server binaries")
    directory = tmp_path_factory.mktemp("inventory")
    data = directory / "data"
    subprocess.run(
        [bindir / "initdb", "-D", data, "-A", "trust", "--no-locale", "-E", "UTF8"],
        check=True,
        timeout=30,
    )
    ctl = [bindir / "pg_ctl", "-D", data]
    subprocess.run(
        [*ctl, "-l", directory / "log", "-o", f"-h '' -k {shlex.quote(str(directory))}", "start"],
        check=True,
        timeout=30,
    )
    try:
        dsn = psycopg.conninfo.make_conninfo(host=str(directory), dbname="postgres")
        with psycopg.connect(dsn) as db:
            db.execute(Path("src/keep/inventory.sql").read_text())
        yield dsn
    finally:
        subprocess.run([*ctl, "stop", "-m", "immediate"], check=True, timeout=30)


@pytest.fixture
def store(inventory_database):
    import psycopg

    from keep.storage import ReadingStore

    with psycopg.connect(inventory_database) as db:
        db.execute("TRUNCATE source_attempt, inventory_publisher")
    return ReadingStore(inventory_database)


def _pages(*, partial=False):
    from test_action1_collector import BASE, FakeApi, collector, endpoint

    first = endpoint(id="TEST-REF-1", name="TEST-FIRST", missing_updates=None)
    second = endpoint(id="TEST-REF-2", name="TEST-SECOND", MAC=mac(2), serial="TEST-SERIAL-0002")
    # The incomplete retry changes page one, then ends a record short.
    if partial:
        first["name"] = "TEST-PARTIAL"
    return collector(
        FakeApi(pages=[([first], f"{BASE}/next"), ([] if partial else [second], None)], total=2)
    )


def test_restart_restores_complete_pages_times_findings_and_owner(store, security_db_with_owner):
    writer = Runner([_pages()], 60, store=store)
    writer.collect_once()
    [saved], _ = writer.snapshot()
    reader = Runner([_pages()], 60, store=store)
    web = _client_with_runner(reader, security_db=security_db_with_owner)
    page = web.get("/", headers=HEADERS).text
    [source] = web.get("/api/v1/sources", headers=HEADERS).json()["sources"]
    # Both pages belong to one successful attempt. Only TEST-REF-1 has an owner.
    assert source["records"] == 2
    assert source["last_success"] == source["last_attempt"] == saved.last_success.isoformat()
    assert saved.last_success.strftime("%Y-%m-%dT%H:%M:%SZ") in page
    devices = web.get("/api/v1/devices", headers=HEADERS).json()["devices"]
    assert {d["name"] for d in devices} == {"TEST-FIRST", "TEST-SECOND"}
    assert "1 critical updates missing" in page
    assert any(f["summary"] == "1 critical updates missing" for d in devices for f in d["findings"])
    assert "TEST-FIRST" in web.get("/security", headers=HEADERS).text
    [owned] = web.get("/api/v1/security", headers=HEADERS).json()["people"][0]["devices"]
    assert owned["name"] == "TEST-FIRST"


def _assert_failed_attempt(client):
    [source] = client.get("/api/v1/sources", headers=HEADERS).json()["sources"]
    assert source["state"] == "failed" and source["reason"] == "partial response"
    assert source["last_attempt"] > source["last_success"]
    page = client.get("/", headers=HEADERS).text
    assert "partial response" in page and "TEST-PARTIAL" not in page
    assert datetime.fromisoformat(source["last_attempt"]).strftime("%Y-%m-%dT%H:%M:%SZ") in page


def _assert_stale_devices(client, before):
    devices = client.get("/api/v1/devices", headers=HEADERS).json()["devices"]
    assert [d["readings"] for d in devices] == [d["readings"] for d in before["devices"]]
    assert all(any("stale" in gap for gap in d["unknown"]) for d in devices)
    first = next(d for d in devices if d["name"] == "TEST-FIRST")
    assert first["readings"][0]["updates_critical"] is None


def test_short_second_page_preserves_unknown_and_marks_previous_batch_stale(store):
    reader = Runner([_pages()], 60, store=store)
    web = _client_with_runner(reader)
    reader.collect_once()
    before = web.get("/api/v1/devices", headers=HEADERS).json()
    Runner([_pages(partial=True)], 60, store=store).collect_once()
    # An already running reader must invalidate its cached view too.
    _assert_failed_attempt(web)
    _assert_stale_devices(web, before)
    restarted = _client_with_runner(Runner([_pages()], 60, store=store))
    _assert_failed_attempt(restarted)
    _assert_stale_devices(restarted, before)


def test_replay_and_late_batch_cannot_replace_newer_success(store, inventory_database):
    import psycopg

    # The newer poll completes first and is delivered twice.
    newer = SourceRecord(
        "Action1",
        SourceState.OK,
        last_attempt=NOW,
        last_success=NOW,
        observations=[obs("TEST-NEW")],
    )
    store.publish(newer)
    store.publish(newer)
    old = NOW - timedelta(minutes=1)
    store.publish(
        SourceRecord(
            "Action1",
            SourceState.OK,
            last_attempt=old,
            last_success=old,
            observations=[obs("TEST-OLD")],
        )
    )
    [record], _ = Runner([_pages()], 60, store=store).snapshot()
    assert record == newer
    with psycopg.connect(inventory_database) as db:
        assert db.execute("SELECT count(*) FROM source_attempt").fetchone() == (1,)


def test_write_failure_rolls_back_entire_batch(store, inventory_database, caplog):
    import psycopg

    runner = Runner([_pages()], 60, store=store)
    runner.collect_once()
    [previous], _ = runner.snapshot()
    # Reject the transaction at commit, after the insert has executed.
    with psycopg.connect(inventory_database) as db:
        db.execute("""CREATE FUNCTION reject_batch() RETURNS trigger LANGUAGE plpgsql AS $$
                      BEGIN RAISE EXCEPTION 'TEST-PRIVATE'; END $$""")
        db.execute("""CREATE CONSTRAINT TRIGGER reject_batch AFTER INSERT ON source_attempt
                      DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION reject_batch()""")
    try:
        runner.collectors = [_SequenceCollector([[obs("TEST-NEW")]])]
        runner.collect_once()
        [current], _ = runner.snapshot()
        assert current.state is SourceState.FAILED and current.reason == "storage unavailable"
        assert current.observations == previous.observations
        assert "TEST-PRIVATE" not in caplog.text
        [restored], _ = Runner([_pages()], 60, store=store).snapshot()
        assert restored == previous
    finally:
        with psycopg.connect(inventory_database) as db:
            db.execute("DROP FUNCTION reject_batch() CASCADE")


def test_first_failure_then_empty_success_keeps_failure_history(store):
    runner = Runner([_pages(partial=True)], 60, store=store)
    runner.collect_once()
    web = _client_with_runner(runner)
    [source] = web.get("/api/v1/sources", headers=HEADERS).json()["sources"]
    # A failed first poll has no count. A complete empty poll has exactly zero.
    assert source["records"] is None and source["last_success"] is None
    runner.collectors = [_SequenceCollector([[]])]
    runner.collect_once()
    [source] = web.get("/api/v1/sources", headers=HEADERS).json()["sources"]
    assert source["state"] == "ok" and source["records"] == 0
    [record], [failure] = Runner([_pages()], 60, store=store).snapshot()
    assert record.reason is None and record.observations == []
    assert failure.reason == "partial response" and failure.at < record.last_success


def _poll(store, at, count=1, **fields):
    # Synthetic start times also fix the evidence clock, independent of request time.
    item = obs("TEST-PENDING", observed_at=at, updates_critical=count, **fields)
    store.publish(
        SourceRecord(
            item.source, SourceState.OK, last_attempt=at, last_success=at, observations=[item]
        )
    )


def _update_finding(web):
    [device] = web.get("/api/v1/devices", headers=HEADERS).json()["devices"]
    return next(f for f in device["findings"] if f["kind"] == "updates")


@pytest.mark.parametrize(("hours", "days"), [(23, 0), (24, 1)])
def test_confirmed_days_on_page_and_api(store, hours, days):
    # Whole elapsed 24-hour periods, even across a calendar boundary.
    _poll(store, NOW)
    _poll(store, NOW + timedelta(hours=hours))
    web = _client_with_runner(Runner([_pages()], 60, store=store))
    assert _update_finding(web)["days_behind"] == days
    label = "0 days behind" if days == 0 else "1 day behind"
    assert label in web.get("/", headers=HEADERS).text


def test_outage_freezes_age_and_clean_read_resets_it(store):
    _poll(store, NOW)
    _poll(store, NOW + timedelta(days=2))
    web = _client_with_runner(Runner([_pages()], 60, store=store))
    store.publish(SourceRecord("Action1", SourceState.FAILED, "timeout", NOW + timedelta(days=5)))
    # Only the first two days have been confirmed. A failure is not a fix.
    finding = _update_finding(web)
    assert finding["days_behind"] == 2 and finding["stale"] is True
    assert "2 days behind (stale)" in web.get("/", headers=HEADERS).text
    _poll(store, NOW + timedelta(days=6))
    assert _update_finding(web)["days_behind"] == 2
    _poll(store, NOW + timedelta(days=7), 0)
    [device] = web.get("/api/v1/devices", headers=HEADERS).json()["devices"]
    assert all(f["kind"] != "updates" for f in device["findings"])
    _poll(store, NOW + timedelta(days=8))
    assert _update_finding(web)["days_behind"] == 0
    assert "0 days behind" in web.get("/", headers=HEADERS).text


def test_update_categories_do_not_share_age_and_unknown_is_not_a_fix():
    runner = Runner([_pages()], 60)
    web = _client_with_runner(runner)

    def collect(day, count, target, other):
        at = NOW + timedelta(days=day)
        item = obs(
            "TEST-CLOCK",
            observed_at=at,
            updates_critical=count,
            updates_other=other,
            firmware_pending=True,
            firmware_target=target,
        )
        runner._publish(
            SourceRecord(
                item.source, SourceState.OK, last_attempt=at, last_success=at, observations=[item]
            )
        )

    # A gap pauses critical updates. Other updates begin later, and a new
    # firmware target starts a new episode even though the flag stays true.
    collect(0, 1, "TEST-A", 0)
    collect(2, 1, "TEST-A", 0)
    collect(3, None, "TEST-A", 1)
    collect(4, 1, "TEST-B", 1)
    [device] = web.get("/api/v1/devices", headers=HEADERS).json()["devices"]
    ages = {
        f["kind"] + f["severity"]: f["days_behind"]
        for f in device["findings"]
        if f["kind"] in {"updates", "firmware"}
    }
    assert ages == {"updateshigh": 2, "updatesmedium": 1, "firmwaremedium": 0}


def test_cleanup_keeps_daily_and_last_good_and_open_age(store, inventory_database):
    import psycopg

    def attempts():
        with psycopg.connect(inventory_database) as db:
            return db.execute(
                "SELECT started_at, reason FROM source_attempt ORDER BY started_at"
            ).fetchall()

    # Anchor at midnight. Keep the last complete poll of each of 90 UTC dates,
    # and all detail strictly newer than the 30-day cutoff.
    day = timedelta(days=1)
    hour = timedelta(hours=1)
    for age in (120, 91, 90, 89, 30, 29):
        _poll(store, NOW - age * day)
        _poll(store, NOW - age * day + hour)
    recent = NOW - 29 * day + 2 * hour
    store.publish(SourceRecord("Action1", SourceState.FAILED, "timeout", recent))
    store.prune(NOW)
    expected = [
        (NOW - 89 * day + hour, None),
        (NOW - 30 * day + hour, None),
        (NOW - 29 * day, None),
        (NOW - 29 * day + hour, None),
        (recent, "timeout"),
    ]
    assert attempts() == expected
    store.prune(NOW)
    assert attempts() == expected
    web = _client_with_runner(Runner([_pages()], 60, store=store))
    # First confirmation was 120 days ago and the newest was 29 days ago plus an hour.
    assert _update_finding(web)["days_behind"] == 91
    store.prune(NOW + 100 * day)
    [record], _ = Runner([_pages()], 60, store=store).snapshot()
    assert record.last_success == NOW - 29 * day + hour and record.state is SourceState.FAILED
    assert _update_finding(web)["days_behind"] == 91


def test_daily_cleanup_retries_after_storage_error(store, monkeypatch, caplog):
    import psycopg

    from test_runner import StepStopEvent

    attempts = []

    def prune(at):
        attempts.append(at)
        if len(attempts) == 1:
            raise psycopg.OperationalError("TEST-DETAIL")

    runner = Runner([], 60, store=store)
    monkeypatch.setattr(store, "prune", prune)
    runner.stop = StepStopEvent(3)
    runner._loop()
    # A failed pass must be retried. A successful day needs no third cleanup.
    assert len(attempts) == 2 and "TEST-DETAIL" not in caplog.text
    assert "inventory_cleanup_failed" in caplog.text


def _shared_reader(store):
    # The durable reader has only source names and never builds a collector.
    return Runner([], 60, store=store, read_sources=["Action1"])


def _scheduled_batch(lease, name):
    return [
        SourceRecord(
            "Action1",
            SourceState.OK,
            last_attempt=lease.started_at,
            last_success=lease.started_at,
            observations=[obs(name)],
        )
    ]


def test_same_interval_has_one_winner_and_an_expired_writer_cannot_retry(store):
    from concurrent.futures import ThreadPoolExecutor

    barrier = threading.Barrier(2, timeout=5)

    def contend():
        barrier.wait()
        return store.claim(600)

    # Contenders race on a private database. Only one can begin external reads.
    with ThreadPoolExecutor(max_workers=2) as pool:
        claims = list(pool.map(lambda _: contend(), range(2)))
    [first] = [claim for claim in claims if claim is not None]
    with store._connect() as db:
        db.execute("UPDATE inventory_publisher SET expires_at = clock_timestamp()")
    assert not store.commit_batch(first, _scheduled_batch(first, "TEST-EXPIRED"))
    newer = store.claim(600)
    assert newer is not None

    assert store.commit_batch(newer, _scheduled_batch(newer, "TEST-WINNER"))
    assert store.claim(600) is None
    for _ in range(2):
        assert not store.commit_batch(first, _scheduled_batch(first, "TEST-OLD"))
    [record], _ = _shared_reader(store).snapshot()
    assert [item.name for item in record.observations] == ["TEST-WINNER"]


def test_late_second_source_rolls_back_the_whole_scheduled_batch(store):
    lease = store.claim(60)
    # A conflicting completed read on the second source invalidates the entire pass.
    later = lease.started_at + timedelta(seconds=1)
    store.publish(
        SourceRecord("TEST-SECOND", SourceState.OK, last_attempt=later, last_success=later)
    )
    first = SourceRecord(
        "Action1",
        SourceState.OK,
        last_attempt=lease.started_at,
        last_success=lease.started_at,
        observations=[obs("TEST-PARTIAL")],
    )
    second = SourceRecord(
        "TEST-SECOND", SourceState.OK, last_attempt=lease.started_at, last_success=lease.started_at
    )
    assert not store.commit_batch(lease, [first, second])
    records, _ = store.read(["Action1", "TEST-SECOND"])
    assert records["Action1"].last_success is None
    assert records["TEST-SECOND"].last_success == later


def test_interrupted_publisher_preserves_complete_inventory_until_retry(store):
    from concurrent.futures import ThreadPoolExecutor

    entered = threading.Event()
    release = threading.Event()

    class PausedCollector(_SequenceCollector):
        name = "TEST-SECOND"

        def collect(self):
            entered.set()
            assert release.wait(timeout=10)
            return []

    # Simulate a skipped interval. An unfinished replacement cannot expose page one.
    old = datetime.now(UTC) - timedelta(minutes=3)
    store.publish(
        SourceRecord(
            "Action1",
            SourceState.OK,
            last_attempt=old,
            last_success=old,
            observations=[obs("TEST-LAST")],
        )
    )
    web = _client_with_runner(_shared_reader(store))
    writer = Runner(
        [_SequenceCollector([[obs("TEST-LATE")]]), PausedCollector([])], 60, store=store
    )
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(writer.publish_once)
        try:
            assert entered.wait(timeout=5)
            _assert_overdue(web)
            with store._connect() as db:
                db.execute("UPDATE inventory_publisher SET expires_at = clock_timestamp()")
            retry = Runner(
                [_SequenceCollector([[obs("TEST-RETRY")]]), _SecondSource([[]])], 60, store=store
            )
            assert retry.publish_once()
        finally:
            release.set()
        assert not future.result(timeout=10)
    _assert_current_retry(web)


def _assert_current_retry(web):
    [source] = web.get("/api/v1/sources", headers=HEADERS).json()["sources"]
    assert source["state"] == "ok" and source["reason"] is None
    page = web.get("/", headers=HEADERS).text
    assert "TEST-RETRY" in page and "TEST-LATE" not in page and "overdue" not in page


class _SecondSource(_SequenceCollector):
    name = "TEST-SECOND"


def _assert_overdue(web):
    [source] = web.get("/api/v1/sources", headers=HEADERS).json()["sources"]
    assert source["state"] == "failed" and source["reason"] == "collection overdue"
    page = web.get("/", headers=HEADERS).text
    assert "TEST-LAST" in page and "collection overdue" in page and "TEST-LATE" not in page
    [device] = web.get("/api/v1/devices", headers=HEADERS).json()["devices"]
    assert any("stale" in gap for gap in device["unknown"])


def test_database_reader_reads_the_appliance_source(inventory_database, monkeypatch):
    # The durable reader pulls every source the writer can publish, including
    # the appliance report; missing it would hide the whole appliance reading.
    _clear_keep_env(monkeypatch)
    monkeypatch.setenv("KEEP_INVENTORY_DSN", inventory_database)
    _, captured, started = _capture_from_env(monkeypatch)
    assert started == []
    assert ApplianceReportCollector.name in captured["runner"].records


def test_shared_restart_uses_no_poller_and_keeps_gate_when_database_fails(
    inventory_database, store, monkeypatch, caplog
):

    _clear_keep_env(monkeypatch)
    monkeypatch.setenv("KEEP_INVENTORY_DSN", inventory_database)
    writer = Runner([_SequenceCollector([[obs("TEST-SHARED")]])], 60, store=store)
    assert writer.publish_once()
    _, captured, started = _capture_from_env(monkeypatch)
    reader = captured["runner"]
    assert started == [] and reader.collectors == [] and reader.cache_path is None
    web = _client_with_runner(reader)
    assert web.get("/readyz").status_code == 200
    assert "TEST-SHARED" in web.get("/", headers=HEADERS).text
    assert "TEST-SHARED" in web.get("/api/v1/devices", headers=HEADERS).text
    _assert_reader_gate(web)

    _check_offline_gate(web, reader, monkeypatch, caplog)


def _check_offline_gate(web, reader, monkeypatch, caplog):
    import psycopg

    def unavailable():
        raise psycopg.OperationalError("TEST-PRIVATE")

    monkeypatch.setattr(reader.store, "_connect", unavailable)
    _assert_reader_gate(web)
    assert web.get("/readyz").status_code == 503
    assert "storage unavailable" in web.get("/", headers=HEADERS).text
    assert "TEST-PRIVATE" not in caplog.text


def _assert_reader_gate(web):
    # The read gate rejects missing identity before returning any device.
    for route in ("/", "/security", "/api/v1/devices", "/api/v1/sources", "/api/v1/security"):
        response = web.get(route)
        assert response.status_code == 403
        assert "TEST-SHARED" not in response.text and "TEST-PRIVATE" not in response.text


def test_scheduled_command_requires_storage_and_skips_a_claimed_interval(
    store, inventory_database, monkeypatch, caplog
):
    import psycopg

    from keep import collect

    _clear_keep_env(monkeypatch)
    source = _SequenceCollector([[obs("TEST-ONE")]])
    monkeypatch.setattr(collect, "collectors_from_env", lambda: [source])
    assert collect.main() == 1
    monkeypatch.setenv("KEEP_INVENTORY_DSN", inventory_database)
    # A duplicate invocation must exit before fetching another batch.
    assert collect.main() == 0
    assert collect.main() == 0
    [saved], _ = _shared_reader(store).snapshot()
    assert saved.state is SourceState.OK and saved.observations == [obs("TEST-ONE")]

    def unavailable(self):
        raise psycopg.OperationalError("TEST-DETAIL")

    monkeypatch.setattr(type(store), "_connect", unavailable)
    assert collect.main() == 1
    assert "TEST-DETAIL" not in caplog.text


def test_expiry_while_writing_rejects_the_batch(store, monkeypatch):
    lease = store.claim(60)
    write = store._insert

    # Expire the writer after the first insert but before the final fence.
    def expire(db, record):
        inserted = write(db, record)
        db.execute("UPDATE inventory_publisher SET expires_at = clock_timestamp()")
        return inserted

    monkeypatch.setattr(store, "_insert", expire)
    assert not store.commit_batch(lease, _scheduled_batch(lease, "TEST-LATE"))
    [record], _ = _shared_reader(store).snapshot()
    assert record.state is SourceState.PENDING and record.observations == []


def test_invalid_batch_identity_is_rejected_before_writing(store):
    lease = store.claim(60)
    # A retry cannot change the time attached to the winning lease.
    with pytest.raises(ValueError, match="start time"):
        store.commit_batch(lease, [SourceRecord("Action1")])
    assert store.commit_batch(lease, _scheduled_batch(lease, "TEST-FIRST"))
    assert not store.commit_batch(lease, _scheduled_batch(lease, "TEST-REPLAY"))


@pytest.mark.parametrize(
    ("age", "expected"),
    [(960, SourceState.OK), (1800, SourceState.OK), (1801, SourceState.FAILED)],
)
def test_scheduled_reader_waits_two_full_intervals_before_overdue(
    store, monkeypatch, age, expected
):
    # A 900-second poll plus 60 seconds of delivery jitter stays current.
    # The agreed stale threshold is strictly over two complete intervals.
    import keep.runner as polling

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return NOW + timedelta(seconds=age)

    _poll(store, NOW)
    monkeypatch.setattr(polling, "datetime", Clock)
    reader = Runner([], 900, store=store, read_sources=[_pages().name])
    [record], _ = reader.snapshot()
    assert record.state is expected
    assert record.reason == ("collection overdue" if age > 1800 else None)


def test_scheduler_guidance_accounts_for_early_wakeups():
    # The database refuses an invocation even one second before its due time.
    guide = Path("README.md").read_text()
    assert "more often than the collection interval" in guide
    assert "every minute" in guide and "early" in guide


def test_scheduled_batch_continues_confirmed_update_episode(store):
    claim = store.claim(900)
    previous = claim.started_at - timedelta(days=2)
    _poll(store, previous)
    # The same pending category has two full days of positive evidence.
    reading = obs("TEST-PENDING", observed_at=claim.started_at, updates_critical=1)
    source = SourceRecord(
        reading.source,
        SourceState.OK,
        last_attempt=claim.started_at,
        last_success=claim.started_at,
        observations=[reading],
    )
    assert store.commit_batch(claim, [source])
    web = _client_with_runner(_shared_reader(store))
    assert _update_finding(web)["days_behind"] == 2
    assert "2 days behind" in web.get("/", headers=HEADERS).text


def test_scheduled_publication_runs_daily_retention_once(store, monkeypatch):
    # The shared web process no longer runs the background retention loop.
    cleaned = []
    prune = store.prune

    def track(at):
        cleaned.append(at)
        prune(at)

    monkeypatch.setattr(store, "prune", track)
    writer = Runner([_SequenceCollector([[], []])], 60, store=store)
    assert writer.publish_once()
    with store._connect() as db:
        db.execute("UPDATE inventory_publisher SET expires_at = clock_timestamp()")
    assert writer.publish_once()
    assert len(cleaned) == 1


def test_source_timeout_survives_database_reader_restart(store):
    # The two polls have different attempt times but only the first supplied evidence.
    from keep.model import ProtectionReport

    host = obs(
        "TEST-RESTART",
        vulns_critical=0,
        os_family="windows",
        protection=ProtectionReport(
            source_kind="managed",
            provider="TEST-GUARD",
            realtime_enabled=True,
            definitions_current=True,
            assessed_at=NOW,
        ),
    )
    store.publish(
        SourceRecord(
            host.source, SourceState.OK, last_attempt=NOW, last_success=NOW, observations=[host]
        )
    )
    store.publish(
        SourceRecord(host.source, SourceState.FAILED, "timed out", NOW + timedelta(minutes=1))
    )
    rows, _ = Runner([_pages()], 60, store=store).snapshot()
    [restored] = build(rows, NOW + timedelta(minutes=2)).unknown
    assert restored.protection.stale and restored.protection.provider == "TEST-GUARD"
    assert restored.protection.assessed_at == NOW and restored.protection.status == "stale"
