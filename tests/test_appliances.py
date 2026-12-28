"""Tests for #110: router firmware and storage health from read-only reports."""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from fixtures import mac
from keep import web as web_module
from keep.appliances import appliance_valid_until
from keep.collectors.appliance import ApplianceReportCollector
from keep.inventory import Severity, build
from keep.model import (
    ApplianceReport,
    Kind,
    Observation,
    SourceError,
    StoragePoolReading,
)
from keep.runner import Runner, _serialize_snapshot
from test_web import HEADERS, client, ok_record

NOW = datetime(2026, 6, 15, 12, 0, 0, tzinfo=UTC)
REPORT_URL = "https://appliances.example.com/api/v1/status"


def _freeze_now(monkeypatch: pytest.MonkeyPatch, moment: datetime) -> None:
    class FixedDatetime(datetime):
        @classmethod
        def now(cls, tz=None):
            return moment

    monkeypatch.setattr(web_module, "datetime", FixedDatetime)


# --- Box 1: Router firmware target + degraded storage reading raise dated findings ---


def _appliance_observation(
    name: str,
    serial: str,
    mac_value: int,
    link: str,
    appliance: ApplianceReport,
    ref: str,
) -> Observation:
    return Observation(
        source="ApplianceReport",
        ref=ref,
        observed_at=NOW,
        kind=Kind.NETWORK_DEVICE,
        name=name,
        serial=serial,
        macs=(mac(mac_value),),
        online=True,
        link=link,
        appliance=appliance,
    )


def _router_observation(reported: datetime) -> Observation:
    return _appliance_observation(
        name="edge-router.example",
        serial="TEST-ROUTER-0001",
        mac_value=0x51,
        link="https://router.example.com/firmware",
        ref="router-1",
        appliance=ApplianceReport(
            role="router",
            reported_at=reported,
            expires_at=NOW + timedelta(hours=12),
            firmware_current="24.10.0",
            firmware_target="24.10.2",
        ),
    )


def _storage_observation(reported: datetime) -> Observation:
    return _appliance_observation(
        name="nas-array.example",
        serial="TEST-STORAGE-0001",
        mac_value=0x52,
        link="https://storage.example.com/pools",
        ref="storage-1",
        appliance=ApplianceReport(
            role="storage",
            reported_at=reported,
            expires_at=NOW + timedelta(hours=12),
            pools=(
                StoragePoolReading(name="tank", state="degraded", detail="1 drive rebuilding"),
                StoragePoolReading(name="fast", state="healthy"),
            ),
        ),
    )


def _api_devices(web) -> dict:
    payload = web.get("/api/v1/devices", headers=HEADERS).json()
    return {d["name"]: d for d in payload["devices"]}


def test_router_firmware_target_raises_a_dated_finding_on_page_and_api(
    monkeypatch: pytest.MonkeyPatch,
):
    # Source: #110 box 1 ("A router firmware target and a degraded storage reading each raise a
    # finding with dated evidence in the page and read API.")
    _freeze_now(monkeypatch, NOW)
    reported = NOW - timedelta(hours=2)

    web = client([ok_record(_router_observation(reported), name="ApplianceReport")])
    router = _api_devices(web)["edge-router.example"]
    html = web.get("/", headers=HEADERS).text

    assert router["status"] == "attention"
    assert router["appliance"]["role"] == "router"
    assert router["appliance"]["firmware_current"] == "24.10.0"
    assert router["appliance"]["firmware_target"] == "24.10.2"
    assert router["appliance"]["reported_at"] == reported.isoformat()
    assert len(router["findings"]) == 1
    assert router["findings"][0]["kind"] == "firmware"
    assert router["findings"][0]["severity"] == "medium"
    assert "24.10.2" in router["findings"][0]["summary"]
    assert "2026-06-15" in router["findings"][0]["summary"]
    assert "edge-router.example" in html
    assert "24.10.2" in html


def test_degraded_storage_raises_a_dated_finding_on_page_and_api(
    monkeypatch: pytest.MonkeyPatch,
):
    # Source: #110 box 1 (degraded storage half).
    _freeze_now(monkeypatch, NOW)
    reported = NOW - timedelta(hours=2)

    web = client([ok_record(_storage_observation(reported), name="ApplianceReport")])
    storage = _api_devices(web)["nas-array.example"]
    html = web.get("/", headers=HEADERS).text

    assert storage["status"] == "attention"
    assert storage["appliance"]["role"] == "storage"
    assert storage["appliance"]["reported_at"] == reported.isoformat()
    assert len(storage["findings"]) == 1
    assert storage["findings"][0]["kind"] == "storage"
    assert storage["findings"][0]["severity"] == "high"
    assert "tank" in storage["findings"][0]["summary"]
    assert "degraded" in storage["findings"][0]["summary"]
    assert "2026-06-15" in storage["findings"][0]["summary"]
    assert "Storage pool tank is degraded" in html
    assert f'datetime="{reported.isoformat().replace("+00:00", "Z")}"' in html


# --- Box 2: Repeated sighting joins once; conflicting readings stay visible and separate ---


def test_repeated_sighting_joins_once_and_conflicting_readings_stay_visible_and_separate(
    monkeypatch: pytest.MonkeyPatch,
):
    # Source: #110 box 2 ("A repeated sighting with strong matching evidence joins the inventory
    # once. Conflicting readings stay visible and separate.")
    _freeze_now(monkeypatch, NOW)
    reported = NOW - timedelta(minutes=30)

    # Repeated sighting: router in ApplianceReport + UniFi client lease with matching serial/MAC.
    router_report = Observation(
        source="ApplianceReport",
        ref="r-1",
        observed_at=NOW,
        kind=Kind.NETWORK_DEVICE,
        name="core-router.example",
        serial="TEST-ROUTER-JOIN-1",
        macs=(mac(0x61),),
        online=True,
        appliance=ApplianceReport(
            role="router",
            reported_at=reported,
            firmware_current="24.10.2",
            firmware_target="24.10.2",
        ),
    )
    router_repeat = Observation(
        source="UniFi",
        ref=mac(0x61),
        observed_at=NOW,
        kind=Kind.CLIENT,
        name="router-lease-alias",
        serial="TEST-ROUTER-JOIN-1",
        macs=(mac(0x61),),
        online=True,
    )

    # Conflicting identity sighting: same MAC, DIFFERENT strong serials -> stay separate & visible.
    conflict_a = Observation(
        source="ApplianceReport",
        ref="s-a",
        observed_at=NOW,
        kind=Kind.NETWORK_DEVICE,
        name="storage-a.example",
        serial="TEST-STORAGE-SER-A",
        macs=(mac(0x62),),
        online=True,
        appliance=ApplianceReport(
            role="storage",
            reported_at=reported,
            pools=(StoragePoolReading(name="pool0", state="healthy"),),
        ),
    )
    conflict_b = Observation(
        source="ApplianceBackup",
        ref="s-b",
        observed_at=NOW,
        kind=Kind.NETWORK_DEVICE,
        name="storage-b.example",
        serial="TEST-STORAGE-SER-B",
        macs=(mac(0x62),),
        online=True,
        appliance=ApplianceReport(
            role="storage",
            reported_at=reported,
            pools=(StoragePoolReading(name="pool0", state="degraded"),),
        ),
    )

    web = client(
        [
            ok_record(router_report, conflict_a, name="ApplianceReport"),
            ok_record(router_repeat, name="UniFi"),
            ok_record(conflict_b, name="ApplianceBackup"),
        ]
    )
    payload = web.get("/api/v1/devices", headers=HEADERS).json()["devices"]
    by_name = {d["name"]: d for d in payload}
    html = web.get("/", headers=HEADERS).text

    # Repeated sighting joined once into one inventory device.
    assert len(payload) == 3
    assert "core-router.example" in by_name
    assert "router-lease-alias" not in by_name
    assert by_name["core-router.example"]["sources"] == ["ApplianceReport", "UniFi"]
    assert by_name["core-router.example"]["status"] == "healthy"

    # Conflicting serials stayed separate and visible with explicit join_conflicts.
    assert "storage-a.example" in by_name
    assert "storage-b.example" in by_name
    assert by_name["storage-a.example"]["join_conflicts"]
    assert by_name["storage-b.example"]["join_conflicts"]
    assert by_name["storage-b.example"]["status"] == "attention"
    assert "Join conflict" in html


def test_same_device_conflicting_pool_states_stay_visible_and_never_healthy():
    # Source: #110 box 2 ("Conflicting readings stay visible and separate.")
    reported = NOW - timedelta(minutes=10)
    healthy_obs = Observation(
        source="ReportA",
        ref="s-1",
        observed_at=NOW,
        kind=Kind.NETWORK_DEVICE,
        name="storage-shared.example",
        serial="TEST-STORAGE-SAME",
        online=True,
        appliance=ApplianceReport(
            role="storage",
            reported_at=reported,
            pools=(StoragePoolReading(name="tank", state="healthy"),),
        ),
    )
    degraded_obs = Observation(
        source="ReportB",
        ref="s-2",
        observed_at=NOW,
        kind=Kind.NETWORK_DEVICE,
        name="storage-shared.example",
        serial="TEST-STORAGE-SAME",
        online=True,
        appliance=ApplianceReport(
            role="storage",
            reported_at=reported,
            pools=(StoragePoolReading(name="tank", state="degraded"),),
        ),
    )
    view = build(
        [ok_record(healthy_obs, name="ReportA"), ok_record(degraded_obs, name="ReportB")], NOW
    )
    assert not view.healthy
    assert len(view.attention) == 1
    device = view.attention[0]
    assert len(device.observations) == 2
    assert any(f.kind == "storage" and f.severity is Severity.HIGH for f in device.findings)
    assert any("conflicting" in gap.lower() for gap in device.gaps)


# --- Box 3: Truncated report, expired reading, timed-out source, and recovery ---


def _status_payload(*items, complete=True):
    payload = {"complete": complete, "total_items": len(items), "items": list(items)}
    for item in items:
        item.setdefault("reported_at", (NOW - timedelta(minutes=5)).isoformat())
    return payload


def _router_item(**over):
    item = {
        "id": "r-1",
        "name": "edge-router.example",
        "role": "router",
        "serial": "TEST-ROUTER-REC",
        "firmware_current": "24.10.2",
        "firmware_target": "24.10.2",
    }
    item.update(over)
    return item


def _storage_item(**over):
    item = {
        "id": "s-1",
        "name": "nas-array.example",
        "role": "storage",
        "serial": "TEST-STORAGE-REC",
        "expires_at": (NOW + timedelta(hours=6)).isoformat(),
        "pools": [{"name": "tank", "state": "healthy"}],
    }
    item.update(over)
    return item


def _runner_over_responses(responses: list[object]) -> Runner:
    def fake_fetch(url, headers=None, trust_pem=None, limits=None):
        item = responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    collector = ApplianceReportCollector(REPORT_URL, "TEST-SECRET-TOKEN", fetch=fake_fetch)
    assert "TEST-SECRET-TOKEN" not in repr(collector)
    return Runner([collector], 60.0)


def test_a_truncated_report_fails_and_covers_nothing():
    # Source: #110 box 3 (truncated half).
    runner = _runner_over_responses([_status_payload(_router_item(), complete=False)])
    runner.collect_once()
    records, failures = runner.snapshot()
    assert records[0].state.value == "failed"
    assert "truncated" in (records[0].reason or "")
    assert len(failures) == 1
    assert not build(records, NOW).healthy


def test_a_timed_out_source_fails_and_the_failure_is_kept():
    # Source: #110 box 3 (timed-out half).
    runner = _runner_over_responses([SourceError("timed out"), _status_payload(_router_item())])
    runner.collect_once()
    records, failures = runner.snapshot()
    assert records[0].state.value == "failed"
    assert records[0].reason == "timed out"
    runner.collect_once()
    records, failures = runner.snapshot()
    assert records[0].state.value == "ok"
    assert [f.reason for f in failures] == ["timed out"]


def test_an_expired_reading_is_unknown_and_never_healthy():
    # Source: #110 box 3 (expired half).
    expired = _router_item(
        reported_at=(NOW - timedelta(hours=30)).isoformat(),
        expires_at=(NOW - timedelta(hours=6)).isoformat(),
    )
    runner = _runner_over_responses([_status_payload(expired)])
    runner.collect_once()
    records, _ = runner.snapshot()
    view = build(records, NOW)
    assert not view.healthy
    assert [d.name for d in view.unknown] == ["edge-router.example"]
    assert view.unknown[0].appliance is not None
    assert view.unknown[0].appliance.stale is True
    assert any("expired" in gap.lower() for gap in view.unknown[0].gaps)


def test_a_later_complete_report_recovers_without_erasing_the_failure_history():
    # Source: #110 box 3 (recovery half).
    runner = _runner_over_responses(
        [
            _status_payload(_router_item(), complete=False),
            SourceError("timed out"),
            _status_payload(_router_item(), _storage_item()),
        ]
    )
    runner.collect_once()
    runner.collect_once()
    runner.collect_once()
    records, failures = runner.snapshot()
    view = build(records, NOW)
    assert records[0].state.value == "ok"
    assert sorted(d.name for d in view.healthy) == [
        "edge-router.example",
        "nas-array.example",
    ]
    assert [f.reason for f in failures] == ["truncated report", "timed out"]


def test_collector_rejects_cross_origin_next_page_and_runner_cache_round_trip(tmp_path: Path):
    # Source: src/keep/AGENTS.md (collectors fail closed) + #99 persistence.
    seen: list[str] = []

    def bad_next(url, headers=None, trust_pem=None, limits=None):
        seen.append(url)
        return {
            "complete": True,
            "total_items": 2,
            "items": [
                {
                    "id": "r-1",
                    "name": "edge-router.example",
                    "role": "router",
                    "reported_at": NOW.isoformat(),
                    "firmware_current": "24.10.2",
                }
            ],
            "next_page": "https://evil.example.net/status?page=2",
        }

    with pytest.raises(SourceError, match="next_page"):
        ApplianceReportCollector(REPORT_URL, "TEST-TOKEN", fetch=bad_next).collect()
    assert seen == [REPORT_URL]

    cache_file = tmp_path / "cache.json"
    obs = Observation(
        source="ApplianceReport",
        ref="s-cache",
        observed_at=NOW,
        kind=Kind.NETWORK_DEVICE,
        name="nas-cache.example",
        serial="TEST-STORAGE-CACHE",
        online=True,
        appliance=ApplianceReport(
            role="storage",
            reported_at=NOW - timedelta(minutes=10),
            expires_at=NOW + timedelta(hours=6),
            pools=(StoragePoolReading(name="tank", state="degraded", detail="1 disk offline"),),
        ),
    )

    class OneShot:
        name = "ApplianceReport"

        def missing(self) -> list[str]:
            return []

        def collect(self) -> list[Observation]:
            return [obs]

    runner_a = Runner([OneShot()], 60.0, cache_path=cache_file)
    runner_a.collect_once()
    runner_b = Runner([OneShot()], 60.0, cache_path=cache_file)
    records, _ = runner_b.snapshot()
    assert records[0].observations[0].appliance == obs.appliance


def test_web_cache_invalidates_when_appliance_reading_expires(monkeypatch: pytest.MonkeyPatch):
    # Source: #110 box 3 (expired reading yields unknown coverage).
    expires = NOW + timedelta(minutes=1)
    obs = Observation(
        source="ApplianceReport",
        ref="r-exp",
        observed_at=NOW,
        kind=Kind.NETWORK_DEVICE,
        name="expiring-router.example",
        serial="TEST-ROUTER-EXP",
        online=True,
        appliance=ApplianceReport(
            role="router",
            reported_at=NOW - timedelta(minutes=5),
            expires_at=expires,
            firmware_current="24.10.2",
            firmware_target="24.10.2",
        ),
    )
    web = client([ok_record(obs, name="ApplianceReport")])

    _freeze_now(monkeypatch, NOW)
    first = web.get("/api/v1/devices", headers=HEADERS).json()["devices"][0]
    assert first["status"] == "healthy"

    _freeze_now(monkeypatch, expires + timedelta(seconds=1))
    second = web.get("/api/v1/devices", headers=HEADERS).json()["devices"][0]
    assert second["status"] == "unknown"
    assert second["appliance"]["stale"] is True


# --- Self-attack: a clock set back, and an old cache file without appliance keys ---


def test_a_report_dated_in_the_future_is_unknown_and_never_healthy():
    # A source whose clock ran ahead (or was set back) must not read as a
    # healthy sighting: a future-dated report is refused as unknown.
    obs = Observation(
        source="ApplianceReport",
        ref="r-future",
        observed_at=NOW,
        kind=Kind.NETWORK_DEVICE,
        name="misdated-router.example",
        serial="TEST-ROUTER-FUTURE",
        online=True,
        appliance=ApplianceReport(
            role="router",
            reported_at=NOW + timedelta(hours=3),
            firmware_current="24.10.2",
        ),
    )
    view = build([ok_record(obs, name="ApplianceReport")], NOW)
    assert not view.healthy
    assert len(view.unknown) == 1
    device = view.unknown[0]
    assert device.appliance is not None
    assert device.appliance.stale is False
    assert any("future" in gap.lower() for gap in device.gaps)


def test_an_old_cache_file_without_appliance_keys_still_loads(tmp_path: Path):
    # A cache written before this change has no "appliance" key on its
    # observations; loading it must not raise and must read as no report.
    obs_new = Observation(
        source="ApplianceReport",
        ref="r-new",
        observed_at=NOW,
        kind=Kind.NETWORK_DEVICE,
        name="legacy-router.example",
        serial="TEST-ROUTER-OLD",
        online=True,
        appliance=ApplianceReport(
            role="storage",
            reported_at=NOW - timedelta(minutes=5),
            pools=(StoragePoolReading(name="tank", state="healthy"),),
        ),
    )
    runner = Runner([_OneShot(obs_new)], 60.0)
    runner.collect_once()
    records, _ = runner.snapshot()
    payload = _serialize_snapshot({records[0].name: records[0]})
    assert "appliance" in payload["sources"]["ApplianceReport"]["observations"][0]
    del payload["sources"]["ApplianceReport"]["observations"][0]["appliance"]

    cache_file = tmp_path / "cache.json"
    cache_file.write_text(json.dumps(payload), encoding="utf-8")
    obs_old = replace(obs_new, appliance=None, ref="r-old")
    runner_b = Runner([_OneShot(obs_old)], 60.0, cache_path=cache_file)
    records_b, failures = runner_b.snapshot()
    # Restored snapshots stay fail-closed pending until a live poll.
    assert not failures
    assert records_b[0].observations[0].appliance is None
    runner_b.collect_once()
    records_c, _ = runner_b.snapshot()
    assert records_c[0].state.value == "ok"
    assert records_c[0].observations[0].appliance is None


def test_a_router_report_without_a_target_is_unknown_on_page_and_api(
    monkeypatch: pytest.MonkeyPatch,
):
    # A router that reports its installed build but no target has said
    # nothing about whether an update exists. Fail closed: unknown coverage
    # with a gap, never healthy, on the read API and the page alike.
    _freeze_now(monkeypatch, NOW)
    reported = NOW - timedelta(hours=2)
    obs = Observation(
        source="ApplianceReport",
        ref="r-notarget",
        observed_at=NOW,
        kind=Kind.NETWORK_DEVICE,
        name="quiet-router.example",
        serial="TEST-ROUTER-NOTARGET",
        online=True,
        appliance=ApplianceReport(
            role="router",
            reported_at=reported,
            expires_at=NOW + timedelta(hours=12),
            firmware_current="24.10.2",
            firmware_target=None,
        ),
    )
    web = client([ok_record(obs, name="ApplianceReport")])
    router = _api_devices(web)["quiet-router.example"]
    assert router["status"] == "unknown"
    assert router["appliance"]["status"] == "unknown"
    assert any("did not report router firmware target" in gap for gap in router["unknown"])
    assert router["findings"] == []

    html = web.get("/", headers=HEADERS).text
    assert "quiet-router.example" in html
    assert "did not report router firmware target" in html


def test_a_future_dated_report_becomes_visible_to_the_cache_at_its_reporting_time():
    # A report dated ahead of now reads unknown today, and the built view is
    # cached; the cache must know to rebuild at reported_at, when the report
    # starts to speak, the same way the connector deadline does.
    obs = Observation(
        source="ApplianceReport",
        ref="r-future",
        observed_at=NOW,
        kind=Kind.NETWORK_DEVICE,
        name="misdated-router.example",
        serial="TEST-ROUTER-FUTURE",
        online=True,
        appliance=ApplianceReport(
            role="router",
            reported_at=NOW + timedelta(hours=3),
            expires_at=NOW + timedelta(days=2),
            firmware_current="24.10.2",
            firmware_target="24.10.2",
        ),
    )
    records = [ok_record(obs, name="ApplianceReport")]
    assert appliance_valid_until(records, NOW) == NOW + timedelta(hours=3)


class _OneShot:
    name = "ApplianceReport"

    def __init__(self, obs: Observation):
        self._obs = obs

    def missing(self) -> list[str]:
        return []

    def collect(self) -> list[Observation]:
        return [self._obs]
