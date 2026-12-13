import sqlite3
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from fixtures import TAILNET_CLIENT, TEST_TAILNET
from keep.identity import Gate, Who
from keep.model import Kind, Observation, SourceFailure, SourceRecord, SourceState
from keep.page import _shell
from keep.web import create_app

TOKEN = "TEST-PROXY-TOKEN"
NOW = datetime(2026, 1, 2, tzinfo=UTC)
HEADERS = {
    "X-Forwarded-For": TAILNET_CLIENT,
    "X-Keep-Proxy-Token": TOKEN,
}


class FakeRunner:
    class thread:
        @staticmethod
        def is_alive():
            return True

    def __init__(self, records, failures=None):
        self.records = records
        self.failures = list(failures or [])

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


def client(records, token=TOKEN, *, security_db=None, failures=None, whois=None):
    who = Who("operator@example.com", "TEST-NODE-1")
    gate = Gate(
        token,
        ["127.0.0.1/32"],
        {"operator@example.com"},
        set(),
        whois if whois is not None else lambda _: who,
        TEST_TAILNET,
    )
    app = create_app(gate, FakeRunner(records, failures=failures), security_db=security_db)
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


def test_pages_render_descriptive_titles(tmp_path):
    schema = Path(__file__).resolve().parents[1] / "src/keep/security.sql"
    configured_db = tmp_path / "security.sqlite3"
    with closing(sqlite3.connect(configured_db)) as db:
        db.executescript(schema.read_text(encoding="ascii"))

    inventory_response = client([ok_record(obs("TEST-HOST"))]).get("/", headers=HEADERS)
    assert inventory_response.status_code == 200
    assert "<title>Devices - Keep</title>" in inventory_response.text

    security_configured = client([], security_db=configured_db).get("/security", headers=HEADERS)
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
