"""Tests for #107: installed connector builds judged against the reviewed notice store.

The connector product's release policy is the operator's reviewed store:
`products` and `product_notices` in the security database (see #106). A
device's connector build report is judged only by its installed build, never
by the controller release or the latest downloadable build, and nothing
stale, duplicated, unparseable, or unenrolled may satisfy a floor.
"""

from __future__ import annotations

import sqlite3
from contextlib import closing
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from keep import security
from keep import web as web_module
from keep.collectors.connector import ConnectorInventoryCollector
from keep.connectors import ConnectorNotice, ConnectorPolicy, ConnectorPolicyCatalog
from keep.inventory import build
from keep.model import ConnectorBuildReport, Kind, Observation, SourceError
from keep.runner import Runner
from keep.versions import EQUAL, NEWER, OLDER, compare
from test_web import HEADERS, NOW, client, ok_record

SCHEMA = Path(__file__).resolve().parents[1] / "src/keep/security.sql"
INVENTORY_URL = "https://management.example.com/api/v1/connectors"
REVIEWED_FLOOR_LINK = "https://policy.example.com/connectors/floor-2-4"
REVIEWED_NOTICE_LINK = "https://advisories.example.com/notices/PUB-2026-004"


def _report(**over: object) -> ConnectorBuildReport:
    fields = dict(
        product="managed-connector",
        enrollment_ref="TEST-ENR-1",
        installed_build="2.4.2",
        controller_release="8.0.0",
        latest_downloadable_build="3.1.0",
        reported_at=NOW - timedelta(minutes=10),
    )
    fields.update(over)
    return ConnectorBuildReport(**fields)  # type: ignore[arg-type]


def _connector_obs(name: str, report: ConnectorBuildReport, **over: object) -> Observation:
    fields = dict(
        source="ConnectorInventory",
        ref=name,
        observed_at=NOW,
        kind=Kind.NETWORK_DEVICE,
        name=name,
        online=True,
        firmware_pending=False,
        connector=report,
    )
    fields.update(over)
    return Observation(**fields)  # type: ignore[arg-type]


def _unit_catalog() -> ConnectorPolicyCatalog:
    return ConnectorPolicyCatalog(
        [
            ConnectorPolicy(
                product="managed-connector",
                scheme="dotted",
                notices=(
                    ConnectorNotice(
                        publisher="Connector Publisher",
                        reference="PUB-2026-004",
                        min_safe_version="2.4.2",
                        severity="high",
                        action="Upgrade connector to 2.4.2 or later",
                        link=REVIEWED_NOTICE_LINK,
                    ),
                    ConnectorNotice(
                        publisher="Connector Publisher",
                        reference="FLOOR-2026-001",
                        min_safe_version="2.4.0",
                        severity="medium",
                        action="Upgrade connector to 2.4.0 or later",
                        link=REVIEWED_FLOOR_LINK,
                    ),
                ),
            )
        ]
    )


def _policy_db(tmp_path: Path) -> Path:
    """A security database whose notice store reviews the connector product."""
    path = tmp_path / "security.sqlite3"
    with closing(sqlite3.connect(path)) as db:
        db.executescript(SCHEMA.read_text(encoding="ascii"))
        db.executescript("""
            INSERT INTO products (id, name, version_scheme)
                VALUES (1, 'managed-connector', 'dotted');
            INSERT INTO product_notices
                (product_id, publisher, reference, min_safe_version, severity, action, link,
                 revised_on)
            VALUES
                (1, 'Connector Publisher', 'PUB-2026-004', '2.4.2', 'high',
                 'Upgrade connector to 2.4.2 or later',
                 'https://advisories.example.com/notices/PUB-2026-004',
                 '2026-05-01'),
                (1, 'Connector Publisher', 'FLOOR-2026-001', '2.4.0', 'medium',
                 'Upgrade connector to 2.4.0 or later',
                 'https://policy.example.com/connectors/floor-2-4',
                 '2026-04-01');
        """)
        db.commit()
    return path


def _freeze_now(monkeypatch: pytest.MonkeyPatch, moment: datetime) -> None:
    class FixedDatetime(datetime):
        @classmethod
        def now(cls, tz=None):  # noqa: ANN001
            return moment

    monkeypatch.setattr(web_module, "datetime", FixedDatetime)


# --- AC 1: the installed build decides, on the page and in the API ----------


def _fresh_devices(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    _freeze_now(monkeypatch, NOW)
    outdated = _connector_obs(
        "conn-old.example",
        _report(installed_build="2.3.5", controller_release="9.9.9", enrollment_ref="ENR-OLD"),
    )
    compatible = _connector_obs(
        "conn-new.example",
        _report(installed_build="2.4.2", controller_release="1.0.0", enrollment_ref="ENR-NEW"),
    )
    web = client(
        [ok_record(outdated, compatible, name="ConnectorInventory")],
        security_db=_policy_db(tmp_path),
    )
    devices = {d["name"]: d for d in web.get("/api/v1/devices", headers=HEADERS).json()["devices"]}
    return web, devices


def test_api_judges_fresh_report_only_by_installed_build(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    _, devices = _fresh_devices(tmp_path, monkeypatch)

    old = devices["conn-old.example"]
    assert old["status"] == "attention"
    assert old["connector"]["status"] == "outdated"
    assert old["connector"]["installed_build"] == "2.3.5"
    assert old["connector"]["controller_release"] == "9.9.9"
    assert old["connector"]["minimum_safe_build"] == "2.4.2"
    assert old["connector"]["report_source"] == "ConnectorInventory"
    assert len(old["findings"]) == 2

    new = devices["conn-new.example"]
    assert new["status"] == "healthy"
    assert new["findings"] == []
    assert new["connector"]["status"] == "compatible"
    assert new["connector"]["installed_build"] == "2.4.2"
    assert new["connector"]["controller_release"] == "1.0.0"


def test_page_shows_the_installed_build_the_controller_release_and_the_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    web, _ = _fresh_devices(tmp_path, monkeypatch)
    html = web.get("/", headers=HEADERS).text

    assert "2.3.5" in html and "9.9.9" in html
    assert "2.4.2" in html and "1.0.0" in html
    assert "ConnectorInventory" in html


def test_connector_joins_controller_and_inventory_by_enrollment_ref():
    controller = _connector_obs(
        "gateway-9.1.0",
        _report(
            installed_build=None,
            reported_at=None,
            controller_release="9.1.0",
            enrollment_ref="TEST-ENR-JOIN-1",
        ),
        source="Controller",
    )
    inventory = _connector_obs(
        "enrolled-connector",
        _report(installed_build="2.4.2", controller_release=None, enrollment_ref="test-enr-join-1"),
    )
    view = build(
        [ok_record(controller, name="Controller"), ok_record(inventory, name="ConnectorInventory")],
        NOW,
        catalog=_unit_catalog(),
    )
    assert len(view.healthy) == 1
    device = view.healthy[0]
    assert device.sources == ["ConnectorInventory", "Controller"]
    assert device.connector is not None
    assert device.connector.status == "compatible"
    assert device.connector.installed_build == "2.4.2"
    assert device.connector.controller_release == "9.1.0"
    assert device.connector.report_source == "ConnectorInventory"


# --- AC 2: nothing dubious satisfies the floor ------------------------------


@pytest.mark.parametrize(
    ("label", "report", "expected_status", "reason_fragment"),
    [
        (
            "absent-enrollment",
            _report(enrollment_ref=None, installed_build="2.5.0"),
            "unknown",
            "enrollment",
        ),
        (
            "stale-report",
            _report(installed_build="2.5.0", reported_at=NOW - timedelta(hours=24, seconds=1)),
            "stale",
            "24 hours",
        ),
        (
            "unparseable-build",
            _report(installed_build="latest-stable"),
            "unknown",
            "unparseable",
        ),
        # A source with its clock set back reports a build time in the future.
        (
            "future-report",
            _report(installed_build="2.5.0", reported_at=NOW + timedelta(hours=2)),
            "unknown",
            "future",
        ),
        # A build label the dotted scheme cannot parse cannot satisfy a floor.
        (
            "unparseable-revision-build",
            _report(installed_build="2.4-12"),
            "unknown",
            "unparseable",
        ),
    ],
)
def test_dubious_reports_cannot_satisfy_the_floor(
    label: str, report: ConnectorBuildReport, expected_status: str, reason_fragment: str
):
    obs = _connector_obs(label, report)
    view = build([ok_record(obs, name="ConnectorInventory")], NOW, catalog=_unit_catalog())
    assert not view.healthy
    assert [d.name for d in view.unknown] == [label]
    device = view.unknown[0]
    assert device.connector is not None
    assert device.connector.status == expected_status
    assert reason_fragment in (device.connector.reason or "").lower()
    assert device.gaps


def test_duplicate_rows_are_refused_by_collector_and_inventory():
    def payload(items: list[dict[str, object]]) -> dict[str, object]:
        return {"total_items": len(items), "items": items}

    def item(row: str, enrollment: str) -> dict[str, object]:
        return {
            "id": row,
            "name": "conn-dup.example",
            "product": "managed-connector",
            "enrollment_ref": enrollment,
            "installed_build": "2.5.0",
            "reported_at": (NOW - timedelta(minutes=5)).isoformat(),
        }

    same_enrollment = payload([item("row-1", "TEST-ENR-DUP"), item("row-2", "test-enr-dup")])
    collector = ConnectorInventoryCollector(
        INVENTORY_URL, "TEST-TOKEN", fetch=lambda *_, **__: same_enrollment
    )
    with pytest.raises(SourceError, match="duplicate"):
        collector.collect()

    same_id = payload([item("row-1", "TEST-ENR-A"), item("row-1", "TEST-ENR-B")])
    collector = ConnectorInventoryCollector(
        INVENTORY_URL, "TEST-TOKEN", fetch=lambda *_, **__: same_id
    )
    with pytest.raises(SourceError, match="duplicate"):
        collector.collect()

    joined = _connector_obs(
        "row-1", _report(enrollment_ref="TEST-ENR-DUP", installed_build="2.5.0")
    )
    joined_too = _connector_obs(
        "row-2",
        _report(enrollment_ref="test-enr-dup", installed_build="2.4.9"),
        observed_at=NOW + timedelta(minutes=1),
    )
    view = build(
        [ok_record(joined, joined_too, name="ConnectorInventory")],
        NOW,
        catalog=_unit_catalog(),
    )
    assert not view.healthy
    assert len(view.unknown) == 1
    assessment = view.unknown[0].connector
    assert assessment is not None and assessment.status == "unknown"
    assert "duplicate" in (assessment.reason or "")


def _edge_page(conn_id: str, name: str, enrollment: str) -> dict[str, object]:
    return {
        "id": conn_id,
        "name": name,
        "product": "managed-connector",
        "enrollment_ref": enrollment,
        "installed_build": "2.4.2",
        "controller_release": "8.0.0",
        "reported_at": (NOW - timedelta(minutes=10)).isoformat(),
    }


def _first_poll_pages(page2: str) -> dict[str, dict[str, object]]:
    return {
        INVENTORY_URL: {
            "total_items": 2,
            "next_page": page2,
            "items": [_edge_page("conn-1", "conn-edge-1.example", "TEST-ENR-101")],
        },
        page2: {
            "total_items": 2,
            "items": [_edge_page("conn-2", "conn-edge-2.example", "TEST-ENR-102")],
        },
    }


class _TwoPollFeed:
    """Both pages on the first poll; page 2 times out on every later poll."""

    def __init__(self) -> None:
        self.page2 = f"{INVENTORY_URL}?page=2"
        self.pages = _first_poll_pages(self.page2)
        self.calls = 0

    def fetch(self, url: str, headers=None, trust_pem=None, limits=None):
        self.calls += 1
        if self.calls <= 2:
            return self.pages[url]
        if url == INVENTORY_URL:
            return self.pages[INVENTORY_URL]
        raise SourceError("timed out")


def test_failed_second_page_preserves_previous_reading_as_stale():
    feed = _TwoPollFeed()
    collector = ConnectorInventoryCollector(INVENTORY_URL, "TEST-TOKEN", fetch=feed.fetch)
    runner = Runner([collector], 60.0)

    runner.collect_once()
    records, failures = runner.snapshot()
    assert failures == []
    view_ok = build(records, NOW, catalog=_unit_catalog())
    assert sorted(d.name for d in view_ok.healthy) == [
        "conn-edge-1.example",
        "conn-edge-2.example",
    ]

    runner.collect_once()
    records, failures = runner.snapshot()
    assert failures[-1].reason == "timed out"
    view_stale = build(records, NOW, catalog=_unit_catalog())
    assert not view_stale.healthy
    assert sorted(d.name for d in view_stale.unknown) == [
        "conn-edge-1.example",
        "conn-edge-2.example",
    ]
    for device in view_stale.unknown:
        assert device.connector is not None
        assert device.connector.status == "stale"
        assert device.connector.installed_build == "2.4.2"
        assert any("timed out" in gap for gap in device.gaps)


def test_missing_or_unupgraded_policy_store_keeps_connector_unknown(tmp_path: Path):
    # A security file made before the notices work, and no file at all: the
    # connector reads as unknown with its reason, never compatible.
    old_path = tmp_path / "old-security.sqlite3"
    with closing(sqlite3.connect(old_path)) as db:
        db.execute("CREATE TABLE people (id INTEGER PRIMARY KEY, name TEXT NOT NULL)")
        db.commit()
    for path in (old_path, None):
        obs = _connector_obs("conn-unknown.example", _report())
        records = [ok_record(obs, name="ConnectorInventory")]
        view = build(records, NOW, catalog=security.connector_policies(path))
        assert not view.healthy
        device = view.unknown[0]
        assert device.connector is not None
        assert device.connector.status == "unknown"
        assert "release policy" in (device.connector.reason or "")


# --- AC 3: shown states and reviewed links ----------------------------------


def _advisory_devices(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    _freeze_now(monkeypatch, NOW)
    hit = _connector_obs(
        "conn-advisory.example",
        _report(installed_build="2.4.1", enrollment_ref="ENR-ADV"),
        link="https://unreviewed-raw.example.net/click-here",
    )
    meets = _connector_obs(
        "conn-meets.example", _report(installed_build="2.4.2", enrollment_ref="ENR-OK")
    )
    web = client(
        [ok_record(hit, meets, name="ConnectorInventory")], security_db=_policy_db(tmp_path)
    )
    devices = {d["name"]: d for d in web.get("/api/v1/devices", headers=HEADERS).json()["devices"]}
    return web, devices


def test_unnumbered_reference_matches_with_severity_action_and_reviewed_link(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    _, devices = _advisory_devices(tmp_path, monkeypatch)

    advisories = devices["conn-advisory.example"]["connector"]["advisories"]
    assert [a["reference"] for a in advisories] == ["PUB-2026-004"]
    assert advisories[0]["publisher"] == "Connector Publisher"
    assert advisories[0]["min_safe_version"] == "2.4.2"
    assert advisories[0]["severity"] == "high"
    assert advisories[0]["action"] == "Upgrade connector to 2.4.2 or later"
    assert advisories[0]["link"] == REVIEWED_NOTICE_LINK


def test_an_outdated_build_flags_the_device_and_raises_one_finding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    _, devices = _advisory_devices(tmp_path, monkeypatch)

    assert devices["conn-meets.example"]["status"] == "healthy"
    hit_device = devices["conn-advisory.example"]
    assert hit_device["status"] == "attention"
    assert hit_device["connector"]["status"] == "outdated"

    assert len(hit_device["findings"]) == 1
    finding = hit_device["findings"][0]
    assert finding["severity"] == "high"
    assert finding["kind"] == "connector"
    assert "PUB-2026-004" in finding["summary"]
    assert finding["link"] == REVIEWED_NOTICE_LINK


def test_remediation_opens_only_the_reviewed_source_link(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    web, _ = _advisory_devices(tmp_path, monkeypatch)
    html = web.get("/", headers=HEADERS).text

    assert f'href="{REVIEWED_NOTICE_LINK}"' in html
    assert "unreviewed-raw.example.net" not in html


def test_a_floor_the_scheme_cannot_parse_reads_unknown():
    catalog = ConnectorPolicyCatalog(
        [
            ConnectorPolicy(
                product="managed-connector",
                scheme="dotted",
                notices=(
                    ConnectorNotice(
                        publisher="Connector Publisher",
                        reference="BAD-FLOOR",
                        min_safe_version="not-a-release",
                        severity="high",
                        action="Upgrade connector",
                        link=None,
                    ),
                ),
            )
        ]
    )
    obs = _connector_obs("conn-badfloor.example", _report(installed_build="2.5.0"))
    view = build([ok_record(obs, name="ConnectorInventory")], NOW, catalog=catalog)
    assert not view.healthy
    assessment = view.unknown[0].connector
    assert assessment is not None and assessment.status == "unknown"
    assert "does not compare" in (assessment.reason or "")


def test_notice_links_that_are_not_https_are_omitted():
    catalog = ConnectorPolicyCatalog(
        [
            ConnectorPolicy(
                product="managed-connector",
                scheme="dotted",
                notices=(
                    ConnectorNotice(
                        publisher="Connector Publisher",
                        reference="PUB-2026-005",
                        min_safe_version="2.4.2",
                        severity="high",
                        action="Upgrade connector",
                        link="javascript:alert(1)",
                    ),
                    ConnectorNotice(
                        publisher="Connector Publisher",
                        reference="PUB-2026-006",
                        min_safe_version="2.4.0",
                        severity="medium",
                        action="Upgrade connector",
                        link="http://insecure.example.com/upgrade",
                    ),
                ),
            )
        ]
    )
    obs = _connector_obs(
        "conn-unsafe.example",
        _report(installed_build="2.3.0"),
        link="https://unreviewed-raw.example.net/bad",
    )
    view = build([ok_record(obs, name="ConnectorInventory")], NOW, catalog=catalog)
    assert len(view.attention) == 1
    assert {f.kind for f in view.attention[0].findings} == {"connector"}
    assert all(f.link is None for f in view.attention[0].findings)


# --- shared grammar and persistence -----------------------------------------


def test_connector_builds_compare_under_the_dotted_scheme():
    assert compare("dotted", "2.4", "2.4.0") == EQUAL
    assert compare("dotted", "2.10.0", "2.9.0") == NEWER
    assert compare("dotted", "2.3.9", "2.4.0") == OLDER
    assert compare("dotted", "2.4-12", "2.4.0") is None
    assert compare("dotted", "latest-stable", "2.4.0") is None


def test_runner_cache_round_trips_and_tolerates_caches_without_reports(
    tmp_path: Path,
):
    report = _report()
    obs = _connector_obs("conn-cache.example", report)

    class OneShot:
        name = "ConnectorInventory"

        def missing(self) -> list[str]:
            return []

        def collect(self) -> list[Observation]:
            return [obs]

    cache_file = tmp_path / "cache.json"
    first = Runner([OneShot()], 60.0, cache_path=cache_file)
    first.collect_once()
    second = Runner([OneShot()], 60.0, cache_path=cache_file)
    records, _ = second.snapshot()
    assert records[0].observations[0].connector == report

    # A cache written before connector reports existed loads without them.
    raw = cache_file.read_text(encoding="utf-8")
    raw = raw.replace('"connector"', '"connector_absent_marker"')
    cache_file.write_text(raw, encoding="utf-8")
    third = Runner([OneShot()], 60.0, cache_path=cache_file)
    records, _ = third.snapshot()
    assert records[0].observations[0].connector is None


def test_connector_policies_read_the_reviewed_notice_store(tmp_path: Path):
    path = tmp_path / "security.sqlite3"
    with closing(sqlite3.connect(path)) as db:
        db.executescript(SCHEMA.read_text(encoding="ascii"))
        db.executescript("""
            INSERT INTO products (id, name, version_scheme)
                VALUES (1, 'managed-connector', 'dotted'), (2, 'other-product', 'dotted');
            INSERT INTO product_notices
                (product_id, publisher, reference, min_safe_version, severity, action, link,
                 revised_on)
            VALUES (1, 'Connector Publisher', 'PUB-2026-004', '2.4.2', 'high',
                    'Upgrade connector to 2.4.2 or later',
                    'https://advisories.example.com/notices/PUB-2026-004', '2026-05-01');
        """)
        db.commit()
    catalog = security.connector_policies(path)
    policy = catalog.lookup("Managed-Connector")
    assert policy is not None
    assert policy.scheme == "dotted"
    assert len(policy.notices) == 1
    notice = policy.notices[0]
    assert notice.publisher == "Connector Publisher"
    assert notice.reference == "PUB-2026-004"
    assert notice.min_safe_version == "2.4.2"
    assert notice.severity == "high"
    assert notice.action == "Upgrade connector to 2.4.2 or later"
    assert notice.link == REVIEWED_NOTICE_LINK
    assert catalog.lookup("other-product") is None
    assert catalog.lookup(None) is None
    assert security.connector_policies(None).lookup("managed-connector") is None


def test_a_store_that_was_never_written_yields_no_policies(tmp_path: Path):
    catalog = security.connector_policies(tmp_path / "absent.sqlite3")

    assert catalog.lookup("managed-connector") is None


def _notice(reference: str, floor: str) -> ConnectorNotice:
    return ConnectorNotice(
        publisher="Connector Publisher",
        reference=reference,
        min_safe_version=floor,
        severity="high",
        action="Upgrade connector",
        link=None,
    )


def _notices(*notices: ConnectorNotice) -> ConnectorPolicyCatalog:
    return ConnectorPolicyCatalog(
        [ConnectorPolicy(product="managed-connector", scheme="dotted", notices=notices)]
    )


@pytest.mark.parametrize("bad_first", [True, False])
def test_a_notice_that_cannot_be_compared_never_hides_a_match(bad_first: bool):
    pair = [_notice("BAD-FLOOR", "not-a-release"), _notice("GOOD", "2.6.0")]
    catalog = _notices(*(pair if bad_first else reversed(pair)))
    obs = _connector_obs("conn-two.example", _report(installed_build="2.5.0"))
    view = build([ok_record(obs, name="ConnectorInventory")], NOW, catalog=catalog)
    (device,) = view.attention
    assert device.connector.status == "outdated"
    assert [a.reference for a in device.connector.advisories] == ["GOOD"]
    assert [f.severity.name for f in device.findings] == ["HIGH"]


def test_a_notice_that_cannot_be_compared_never_clears_a_build():
    catalog = _notices(_notice("GOOD", "2.4.0"), _notice("BAD-FLOOR", "not-a-release"))
    obs = _connector_obs("conn-two.example", _report(installed_build="2.5.0"))
    view = build([ok_record(obs, name="ConnectorInventory")], NOW, catalog=catalog)
    assert not view.healthy
    assert view.unknown[0].connector.status == "unknown"


def test_a_new_notice_changes_the_next_answer_of_the_same_reading():
    obs = _connector_obs("conn-kept.example", _report(installed_build="2.5.0"))
    rows = [ok_record(obs, name="ConnectorInventory")]
    cache = web_module._InventoryCache()
    before = cache.get_view(rows, 7, NOW, _notices(_notice("OLD", "2.4.0")))
    assert before.healthy[0].connector.status == "compatible"
    index = cache.get_device_index(rows, 7, NOW, _notices(_notice("OLD", "2.4.0")))
    # The same notices read again are no change.
    assert cache.get_view(rows, 7, NOW, _notices(_notice("OLD", "2.4.0"))) is before

    renewed = _notices(_notice("OLD", "2.4.0"), _notice("NEW", "2.6.0"))
    after = cache.get_view(rows, 7, NOW, renewed)
    assert after.attention[0].connector.status == "outdated"
    assert cache.get_device_index(rows, 7, NOW, renewed) is not index
