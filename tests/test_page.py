import re
from datetime import UTC, datetime, timedelta

import pytest

from fixtures import mac
from keep.inventory import Device, Finding, Severity, View, build
from keep.model import Kind, Observation, SourceFailure, SourceRecord, SourceState
from keep.page import _age, _matches_query, inventory_page, locked_page

NOW = datetime(2026, 1, 10, 12, 0, 0, tzinfo=UTC)
IDENTITY = "operator@example.com"


def _obs(
    name: str,
    *,
    source: str = "Action1",
    kind: Kind = Kind.COMPUTER,
    detail: str | None = None,
    mac_octet: int = 1,
) -> Observation:
    return Observation(
        source=source,
        ref=f"ref-{name}",
        observed_at=NOW,
        kind=kind,
        name=name,
        detail=detail,
        macs=(mac(mac_octet),),
    )


def _device(
    name: str,
    *,
    kind: Kind = Kind.COMPUTER,
    source: str = "Action1",
    detail: str | None = None,
    findings: list[Finding] | None = None,
    gaps: list[str] | None = None,
    mac_octet: int = 1,
) -> Device:
    return Device(
        name=name,
        kinds={kind},
        observations=[_obs(name, source=source, kind=kind, detail=detail, mac_octet=mac_octet)],
        findings=list(findings or []),
        gaps=list(gaps or []),
    )


def _empty_view() -> View:
    return View(attention=[], unknown=[], healthy=[], clients=[])


@pytest.mark.parametrize(
    ("moment", "expected"),
    [
        (None, "never"),
        (NOW + timedelta(seconds=30), "just now"),
        (NOW, "just now"),
        (NOW - timedelta(seconds=89), "just now"),
        (NOW - timedelta(seconds=90), "1 minute ago"),
        (NOW - timedelta(seconds=5399), "89 minutes ago"),
        (NOW - timedelta(seconds=5400), "1 hour ago"),
        (NOW - timedelta(seconds=129599), "35 hours ago"),
        (NOW - timedelta(seconds=129600), "1 day ago"),
        (NOW - timedelta(days=3, hours=4), "3 days ago"),
    ],
)
def test_age_formats_all_buckets_and_boundaries(moment: datetime | None, expected: str):
    assert _age(moment, NOW) == expected


def test_inventory_page_shows_nothing_flagged_when_any_source_succeeded_and_attention_empty():
    records = [
        SourceRecord("UniFi", SourceState.FAILED, reason="timed out", last_success=None),
        SourceRecord("Action1", SourceState.OK, last_success=NOW - timedelta(minutes=5)),
    ]

    html = inventory_page(_empty_view(), records, [], IDENTITY, NOW)

    assert "Nothing flagged by the sources read so far." in html
    assert "No source has been read yet, so this list says nothing." not in html


def test_inventory_page_omits_empty_folded_sections():
    records = [SourceRecord("Action1", SourceState.OK, last_success=NOW)]

    html = inventory_page(_empty_view(), records, [], IDENTITY, NOW)

    assert "Unknown, not enough data to call" not in html
    assert "<summary>Healthy:" not in html
    assert "Other network clients, seen on the network only" not in html
    assert "<details" not in html


def test_inventory_page_renders_non_empty_folded_sections_with_counts_and_devices():
    unknown_a = _device(
        "unknown-a.test",
        gaps=["Action1 did not report reboot state"],
        mac_octet=1,
    )
    unknown_b = _device(
        "unknown-b.test",
        gaps=["UniFi did not report firmware state"],
        kind=Kind.NETWORK_DEVICE,
        source="UniFi",
        mac_octet=2,
    )
    healthy = _device("healthy-1.test", detail="192.0.2.10", mac_octet=3)
    client = _device(
        "client-1.test",
        kind=Kind.CLIENT,
        source="UniFi",
        detail="192.0.2.20",
        mac_octet=4,
    )
    view = View(
        attention=[],
        unknown=[unknown_a, unknown_b],
        healthy=[healthy],
        clients=[client],
    )
    records = [SourceRecord("Action1", SourceState.OK, last_success=NOW)]

    html = inventory_page(view, records, [], IDENTITY, NOW)

    assert '<details id="unknown"><summary>Unknown, not enough data to call: 2</summary>' in html
    assert "unknown-a.test" in html
    assert "Unknown: Action1 did not report reboot state" in html
    assert "unknown-b.test" in html
    assert "Unknown: UniFi did not report firmware state" in html

    assert '<details id="healthy"><summary>Healthy: 1</summary>' in html
    assert "healthy-1.test" in html
    assert "192.0.2.10" in html

    assert (
        '<details id="clients"><summary>'
        "Other network clients, seen on the network only: 1</summary>"
    ) in html
    assert "client-1.test" in html
    assert "192.0.2.20" in html


def test_inventory_page_omits_only_empty_folded_sections_when_partially_populated():
    view = View(
        attention=[],
        unknown=[],
        healthy=[_device("healthy-only.test", mac_octet=5)],
        clients=[],
    )
    records = [SourceRecord("Action1", SourceState.OK, last_success=NOW)]

    html = inventory_page(view, records, [], IDENTITY, NOW)

    assert '<details id="healthy"><summary>Healthy: 1</summary>' in html
    assert "healthy-only.test" in html
    assert "Unknown, not enough data to call" not in html
    assert "Other network clients, seen on the network only" not in html


def test_inventory_page_failures_reverse_chronological_capped_at_20_and_escaped():
    failures = [
        SourceFailure(
            source=f"Source-{index:02d}",
            at=NOW - timedelta(minutes=30 - index),
            reason=f"failure-{index:02d}",
        )
        for index in range(24)
    ]
    failures.append(
        SourceFailure(
            source="Action1<script>",
            at=NOW - timedelta(seconds=10),
            reason='<img src=x onerror=alert(1)> & "bad"',
        )
    )
    records = [SourceRecord("Action1", SourceState.OK, last_success=NOW)]

    html = inventory_page(_empty_view(), records, failures, IDENTITY, NOW)

    assert '<details id="failures"><summary>Recent source failures: 25</summary>' in html
    match = re.search(
        r'<details id="failures"><summary>Recent source failures: 25</summary>'
        r'<ul role="list">(.*?)</ul></details>',
        html,
    )
    assert match is not None
    rows = re.findall(r"<li>(.*?)</li>", match.group(1))
    assert len(rows) == 20

    # Most recent entry appears first and is HTML-escaped.
    assert rows[0] == (
        '<time datetime="2026-01-10T11:59:50Z">just now</time>: '
        "Action1&lt;script&gt;, &lt;img src=x onerror=alert(1)&gt; &amp; &quot;bad&quot;"
    )
    assert "<script>" not in html
    assert "<img src=x" not in html

    # Remaining 19 rows are indices 23 down to 5 in reverse chronological order.
    expected_rest = [f"Source-{index:02d}, failure-{index:02d}" for index in range(23, 4, -1)]
    for row, suffix in zip(rows[1:], expected_rest, strict=True):
        assert row.endswith(suffix)

    # Oldest 5 entries (indices 0..4) are dropped from the displayed list.
    for dropped in range(5):
        assert f"failure-{dropped:02d}" not in html


def test_inventory_page_links_only_https_findings():
    device = _device(
        "workstation-1.test",
        findings=[
            Finding(
                Severity.CRITICAL,
                "vulnerability",
                "2 critical vulnerabilities",
                link="https://console.example.com/device?id=1&tab=vulns",
            ),
            Finding(
                Severity.HIGH,
                "updates",
                "3 critical updates missing",
                link="http://console.example.com/device/1",
            ),
            Finding(
                Severity.MEDIUM,
                "firmware",
                "Firmware update available",
                link="javascript:alert(1)",
            ),
            Finding(
                Severity.LOW,
                "reboot",
                "Reboot required",
                link=None,
            ),
        ],
    )
    view = View(attention=[device], unknown=[], healthy=[], clients=[])
    records = [SourceRecord("Action1", SourceState.OK, last_success=NOW)]

    html = inventory_page(view, records, [], IDENTITY, NOW)

    assert (
        '<a href="https://console.example.com/device?id=1&amp;tab=vulns" rel="noreferrer" '
        'aria-label="2 critical vulnerabilities for workstation-1.test">'
        "2 critical vulnerabilities</a>"
    ) in html
    assert ('<li><span class="pill high">high</span> 3 critical updates missing</li>') in html
    assert "http://console.example.com" not in html
    assert ('<li><span class="pill medium">medium</span> Firmware update available</li>') in html
    assert "javascript:alert(1)" not in html
    assert '<li><span class="pill low">low</span> Reboot required</li>' in html


@pytest.mark.parametrize(
    ("detail", "query", "expected"),
    [
        (None, "workstation", True),
        (None, "WORKSTATION-2", True),
        (None, "action1", True),
        (None, "REBOOT REQUIRED", True),
        (None, "192.0.2.42", False),
        ("   ", "action1", True),
        ("   ", "nonexistent", False),
        ("192.0.2.42, Rack A", "192.0.2.42", True),
        ("192.0.2.42, Rack A", "rack a", True),
        ("192.0.2.42, Rack A", "RACK", True),
        ("192.0.2.42, Rack A", "192.0.2.99", False),
    ],
)
def test_matches_query_handles_empty_and_non_empty_device_detail(
    detail: str | None,
    query: str,
    expected: bool,
):
    device = _device(
        "workstation-2.test",
        source="Action1",
        detail=detail,
        findings=[Finding(Severity.LOW, "reboot", "Reboot required")],
        mac_octet=6,
    )
    if detail is None or not detail.strip():
        assert device.detail is None
    else:
        assert device.detail == detail

    assert _matches_query(device, query) is expected


def test_inventory_page_query_filters_devices_with_and_without_detail():
    no_detail = _device(
        "sensor-1.test",
        source="UniFi",
        detail=None,
        findings=[Finding(Severity.HIGH, "firmware", "Firmware update pending")],
        mac_octet=7,
    )
    with_detail = _device(
        "server-1.test",
        source="Action1",
        detail="192.0.2.50, Rack B",
        findings=[Finding(Severity.MEDIUM, "updates", "2 updates pending")],
        mac_octet=8,
    )
    view = View(attention=[no_detail, with_detail], unknown=[], healthy=[], clients=[])
    records = [
        SourceRecord("Action1", SourceState.OK, last_success=NOW),
        SourceRecord("UniFi", SourceState.OK, last_success=NOW),
    ]

    # Match device with detail=None by name, source, and finding summary.
    for query in ("SENSOR-1", "unifi", "FIRMWARE UPDATE"):
        html = inventory_page(view, records, [], IDENTITY, NOW, query=query)
        assert "sensor-1.test" in html
        assert "server-1.test" not in html
        assert "Showing 1 of 2 devices" in html

    # Match device with non-empty detail via case-insensitive substring on detail.
    for query in ("192.0.2.50", "rack b", "RACK"):
        html = inventory_page(view, records, [], IDENTITY, NOW, query=query)
        assert "server-1.test" in html
        assert "sensor-1.test" not in html
        assert "Showing 1 of 2 devices" in html

    # Non-matching query excludes both devices (including detail=None).
    html = inventory_page(view, records, [], IDENTITY, NOW, query="no-such-device")
    assert "sensor-1.test" not in html
    assert "server-1.test" not in html
    assert "Showing 0 of 2 devices" in html
    assert "No devices match the current filters." in html


def test_source_cards_render_article_headings_under_sources_h2_on_inventory_page():
    records = [
        SourceRecord("TEST-SOURCE-A <b>", SourceState.OK, last_success=NOW),
        SourceRecord("TEST-SOURCE-B", SourceState.FAILED, reason="timed out"),
    ]

    html = inventory_page(_empty_view(), records, [], IDENTITY, NOW)

    assert html.count("<h2>Sources</h2>") == 1
    assert '<h2>Sources</h2><section class="src" aria-label="Sources">' in html
    assert (
        '<article><div class="top"><h3 class="name">TEST-SOURCE-A &lt;b&gt;</h3> '
        '<span class="state ok">ok</span></div>'
    ) in html
    assert (
        '<article><div class="top"><h3 class="name">TEST-SOURCE-B</h3> '
        '<span class="state bad">failed</span></div>'
    ) in html
    assert "<div><b>TEST-SOURCE-A" not in html


def test_source_cards_render_article_headings_without_duplicate_h2_on_locked_page():
    records = [SourceRecord("TEST-SOURCE-A <b>", SourceState.OK, last_success=NOW)]

    html = locked_page("not_allowed", [], records, NOW)

    assert html.count("<h2>Sources</h2>") == 1
    assert '<h2>Sources</h2><section class="src" aria-label="Sources">' in html
    assert (
        '<article><div class="top"><h3 class="name">TEST-SOURCE-A &lt;b&gt;</h3> '
        '<span class="state ok">ok</span></div>'
    ) in html
    assert "<div><b>TEST-SOURCE-A" not in html
    assert "<ul>" not in html


def test_device_findings_and_failures_render_list_role_and_pill_space():
    device = _device(
        "workstation-3.test",
        source="TEST-SOURCE-A",
        findings=[
            Finding(
                Severity.CRITICAL,
                "vulnerability",
                "4 critical vulnerabilities",
                link="https://console.example.com/device/3",
            ),
            Finding(Severity.LOW, "reboot", "Reboot required"),
        ],
    )
    view = View(attention=[device], unknown=[], healthy=[], clients=[])
    records = [SourceRecord("TEST-SOURCE-A", SourceState.OK, last_success=NOW)]
    failures = [SourceFailure("TEST-SOURCE-A", NOW, "timed out")]

    html = inventory_page(view, records, failures, IDENTITY, NOW)

    assert "<ul>" not in html
    assert html.count('<ul role="list">') == 2
    assert (
        '<li><span class="pill critical">critical</span> '
        '<a href="https://console.example.com/device/3"'
    ) in html
    assert '<li><span class="pill low">low</span> Reboot required</li>' in html


def _workload_view() -> View:
    return View(
        attention=[
            Device(
                name="web-busy",
                kinds={Kind.WORKLOAD},
                observations=[
                    Observation(
                        source="Kubernetes",
                        ref="TEST-POD-UID-0003:app",
                        observed_at=NOW,
                        kind=Kind.WORKLOAD,
                        name="web-busy",
                        detail="container app in namespace team-a",
                        online=False,
                        last_seen=NOW - timedelta(minutes=5),
                    )
                ],
                findings=[
                    Finding(
                        Severity.HIGH,
                        "offline",
                        "Unready, last seen 5 minutes ago",
                        last_seen=NOW - timedelta(minutes=5),
                    )
                ],
                gaps=["Kubernetes did not report critical vulnerabilities"],
                id="dev-0001",
            )
        ],
        unknown=[],
        healthy=[],
        clients=[],
    )


def test_workload_card_shows_digest_parent_and_unready():
    record = SourceRecord(
        "Kubernetes",
        SourceState.OK,
        last_success=NOW,
        observations=[
            Observation(
                source="Kubernetes",
                ref="TEST-POD-UID-0001:app",
                observed_at=NOW,
                kind=Kind.WORKLOAD,
                name="web-1",
                detail="container app in namespace team-a",
                online=True,
                image_digest="sha256:" + "a1b2c3d4" * 8,
                parent_ref="TEST-RS-UID-0001",
                parent_name="web",
            )
        ],
    )
    view = build([record], NOW)
    html = inventory_page(view, [record], [], IDENTITY, NOW)
    assert "sha256:" + "a1b2c3d4" * 8 in html
    assert "Parent:" in html and "TEST-RS-UID-0001" in html and "web" in html


def test_unready_finding_renders_a_time_element():
    html = inventory_page(_workload_view(), [], [], IDENTITY, NOW)
    assert "Unready, last seen" in html
    assert '<time datetime="' in html


def test_the_page_note_lists_only_what_is_still_missing():
    record = SourceRecord("Action1", SourceState.OK, last_success=NOW, observations=[])
    html = inventory_page(_empty_view(), [record], [], IDENTITY, NOW)
    assert "Not collected yet: SSH hosts, image SBOM matching." in html
    assert "Proxmox" not in html
