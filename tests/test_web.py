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
    app = create_app(gate, FakeRunner(records, failures), security_db=security_db)
    return TestClient(app, client=("127.0.0.1", 5000))


def ok_record(*observations):
    return SourceRecord(
        "Action1", SourceState.OK, last_success=NOW, observations=list(observations)
    )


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

    for anchor_id in ("attention", "unknown", "healthy", "clients", "failures"):
        assert f'id="{anchor_id}"' in text

    # Source labels containing HTML markup must be escaped in rendered output.
    assert TRIAGE_SOURCE_A_ESCAPED in text and TRIAGE_SOURCE_A not in text
    assert TRIAGE_SOURCE_B_ESCAPED in text and TRIAGE_SOURCE_B not in text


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
