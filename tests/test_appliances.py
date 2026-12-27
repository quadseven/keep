"""Tests for #110: router firmware and storage health from read-only reports."""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from fixtures import mac
from keep import web as web_module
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


def test_router_firmware_target_and_degraded_storage_raise_dated_findings_on_page_and_api(
    monkeypatch: pytest.MonkeyPatch,
):
    # Source: #110 box 1 ("A router firmware target and a degraded storage reading each raise a
    # finding with dated evidence in the page and read API.")
    _freeze_now(monkeypatch, NOW)
    reported = NOW - timedelta(hours=2)

    router_obs = Observation(
        source="ApplianceReport",
        ref="router-1",
        observed_at=NOW,
        kind=Kind.NETWORK_DEVICE,
        name="edge-router.example",
        serial="TEST-ROUTER-0001",
        macs=(mac(0x51),),
        online=True,
        link="https://router.example.com/firmware",
        appliance=ApplianceReport(
            role="router",
            reported_at=reported,
            expires_at=NOW + timedelta(hours=12),
            firmware_current="24.10.0",
            firmware_target="24.10.2",
        ),
    )
    storage_obs = Observation(
        source="ApplianceReport",
        ref="storage-1",
        observed_at=NOW,
        kind=Kind.NETWORK_DEVICE,
        name="nas-array.example",
        serial="TEST-STORAGE-0001",
        macs=(mac(0x52),),
        online=True,
        link="https://storage.example.com/pools",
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

    web = client([ok_record(router_obs, storage_obs, name="ApplianceReport")])
    devices = {d["name"]: d for d in web.get("/api/v1/devices", headers=HEADERS).json()["devices"]}
    html = web.get("/", headers=HEADERS).text

    # Router firmware finding with dated evidence in API and page.
    router = devices["edge-router.example"]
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

    # Degraded storage finding with dated evidence in API and page.
    storage = devices["nas-array.example"]
    assert storage["status"] == "attention"
    assert storage["appliance"]["role"] == "storage"
    assert storage["appliance"]["reported_at"] == reported.isoformat()
    assert len(storage["findings"]) == 1
    assert storage["findings"][0]["kind"] == "storage"
    assert storage["findings"][0]["severity"] == "high"
    assert "tank" in storage["findings"][0]["summary"]
    assert "degraded" in storage["findings"][0]["summary"]
    assert "2026-06-15" in storage["findings"][0]["summary"]

    # HTML page agrees with API on both findings and dated evidence.
    assert "edge-router.example" in html
    assert "24.10.2" in html
    assert "nas-array.example" in html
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
            firmware_target=None,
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


def test_truncated_expired_and_timed_out_yield_unknown_and_recovery_preserves_failure_history():
    # Source: #110 box 3 ("A truncated status report, expired reading or timed-out source yields
    # unknown coverage. Confirm a later complete report recovers without erasing the failure.")
    truncated_payload = {
        "complete": False,
        "total_items": 2,
        "items": [
            {
                "id": "r-1",
                "name": "edge-router.example",
                "role": "router",
                "serial": "TEST-ROUTER-REC",
                "reported_at": (NOW - timedelta(minutes=5)).isoformat(),
                "firmware_current": "24.10.2",
            }
        ],
    }
    expired_payload = {
        "complete": True,
        "total_items": 1,
        "items": [
            {
                "id": "r-1",
                "name": "edge-router.example",
                "role": "router",
                "serial": "TEST-ROUTER-REC",
                "reported_at": (NOW - timedelta(hours=30)).isoformat(),
                "expires_at": (NOW - timedelta(hours=6)).isoformat(),
                "firmware_current": "24.10.2",
            }
        ],
    }
    complete_payload = {
        "complete": True,
        "total_items": 2,
        "items": [
            {
                "id": "r-1",
                "name": "edge-router.example",
                "role": "router",
                "serial": "TEST-ROUTER-REC",
                "reported_at": (NOW - timedelta(minutes=5)).isoformat(),
                "expires_at": (NOW + timedelta(hours=6)).isoformat(),
                "firmware_current": "24.10.2",
            },
            {
                "id": "s-1",
                "name": "nas-array.example",
                "role": "storage",
                "serial": "TEST-STORAGE-REC",
                "reported_at": (NOW - timedelta(minutes=5)).isoformat(),
                "expires_at": (NOW + timedelta(hours=6)).isoformat(),
                "pools": [{"name": "tank", "state": "healthy"}],
            },
        ],
    }
    responses: list[object] = [
        truncated_payload,
        SourceError("timed out"),
        expired_payload,
        complete_payload,
    ]

    def fake_fetch(url, headers=None, trust_pem=None, limits=None):
        item = responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    collector = ApplianceReportCollector(REPORT_URL, "TEST-SECRET-TOKEN", fetch=fake_fetch)
    assert "TEST-SECRET-TOKEN" not in repr(collector)
    runner = Runner([collector], 60.0)

    # 1. Truncated status report fails -> no healthy coverage, failure recorded.
    runner.collect_once()
    records, failures = runner.snapshot()
    assert records[0].state.value == "failed"
    assert "truncated" in (records[0].reason or "")
    assert len(failures) == 1
    assert not build(records, NOW).healthy

    # 2. Timed-out source fails -> still no healthy coverage, second failure appended.
    runner.collect_once()
    records, failures = runner.snapshot()
    assert records[0].state.value == "failed"
    assert records[0].reason == "timed out"
    assert len(failures) == 2

    # 3. Expired reading yields unknown coverage (never healthy).
    runner.collect_once()
    records, failures = runner.snapshot()
    view_expired = build(records, NOW)
    assert not view_expired.healthy
    assert [d.name for d in view_expired.unknown] == ["edge-router.example"]
    assert view_expired.unknown[0].appliance is not None
    assert view_expired.unknown[0].appliance.stale is True
    assert any("expired" in gap.lower() for gap in view_expired.unknown[0].gaps)

    # 4. Later complete report recovers to healthy WITHOUT erasing earlier failed attempts.
    runner.collect_once()
    records, failures = runner.snapshot()
    view_recovered = build(records, NOW)
    assert records[0].state.value == "ok"
    assert sorted(d.name for d in view_recovered.healthy) == [
        "edge-router.example",
        "nas-array.example",
    ]
    assert [f.reason for f in failures] == ["truncated report", "timed out"]


def test_collector_rejects_cross_origin_next_page_and_runner_cache_round_trip(tmp_path: Path):
    # Source: AGENTS.md (collectors fail closed) + #99 persistence.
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


class _OneShot:
    name = "ApplianceReport"

    def __init__(self, obs: Observation):
        self._obs = obs

    def missing(self) -> list[str]:
        return []

    def collect(self) -> list[Observation]:
        return [self._obs]
