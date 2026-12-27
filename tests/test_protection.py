"""Tests for #103: verified endpoint protection and OS support evidence."""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from dataclasses import replace
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest

from fixtures import mac
from keep import web as web_module
from keep.collectors.action1 import Action1Collector
from keep.collectors.protection import LocalProtectionCollector
from keep.inventory import Severity, build, device_status
from keep.model import (
    Kind,
    Observation,
    ProtectionReport,
    SourceError,
    SourceState,
    SupportReport,
)
from keep.protection import LifecycleEntry, OsLifecycleCatalog, protection_valid_until
from keep.runner import Runner
from test_web import HEADERS, client, ok_record

NOW = datetime(2026, 6, 15, 12, 0, 0, tzinfo=UTC)
SECURITY_SCHEMA = Path(__file__).resolve().parents[1] / "src/keep/security.sql"
LOCAL_URL = "https://protection.example.com/api/v1/reports"
ACTION1_BASE = "https://action1.example.com/api/3.0"


def _desktop(
    name: str,
    *,
    source: str = "Action1",
    ref: str | None = None,
    os_family: str = "windows",
    os_edition: str | None = None,
    os_release: str | None = None,
    serial: str | None = None,
    macs: tuple[str, ...] = (),
    protection: ProtectionReport | None = None,
    support: SupportReport | None = None,
    link: str | None = "https://console.example.com/device",
) -> Observation:
    return Observation(
        source=source,
        ref=ref or name,
        observed_at=NOW,
        kind=Kind.COMPUTER,
        name=name,
        serial=serial,
        macs=macs,
        online=True,
        updates_critical=0,
        updates_other=0,
        vulns_critical=0,
        vulns_other=0,
        reboot_required=False,
        os_family=os_family,
        os_edition=os_edition,
        os_release=os_release,
        protection=protection,
        support=support,
        link=link,
    )


def _security_db(tmp_path: Path, owners: list[tuple[str, str, str]]) -> Path:
    path = tmp_path / "security.sqlite3"
    with closing(sqlite3.connect(path)) as db:
        db.executescript(SECURITY_SCHEMA.read_text(encoding="ascii"))
        db.execute("INSERT INTO people (id, name) VALUES (1, 'TEST-OWNER')")
        db.executemany(
            "INSERT INTO device_owners (person_id, source, source_ref, label) VALUES (1, ?, ?, ?)",
            owners,
        )
        db.commit()
    return path


def _freeze_now(monkeypatch: pytest.MonkeyPatch, moment: datetime) -> None:
    class FixedDatetime(datetime):
        @classmethod
        def now(cls, tz=None):
            return moment

    monkeypatch.setattr(web_module, "datetime", FixedDatetime)


# --- Box 1: Desktop OS coverage (Windows, macOS, Linux) ---


@pytest.mark.parametrize(
    ("os_family", "report"),
    [
        # Ticket #103 box 1 + docs/v1.md: Windows uses managed endpoint report <= 24h old.
        (
            "windows",
            ProtectionReport(
                source_kind="managed",
                provider="Test Managed Guard",
                realtime_enabled=True,
                definitions_current=True,
                assessed_at=NOW - timedelta(hours=2),
            ),
        ),
        # Ticket #103 box 1 + docs/v1.md: macOS active via local read-only protection report.
        (
            "macos",
            ProtectionReport(
                source_kind="local",
                provider="Test Local Shield",
                realtime_enabled=True,
                definitions_current=True,
                assessed_at=NOW - timedelta(hours=4),
            ),
        ),
        # Ticket #103 box 1 + docs/v1.md: Linux active via real-time monitoring.
        (
            "linux",
            ProtectionReport(
                source_kind="local",
                provider="Test Linux Agent",
                realtime_enabled=True,
                definitions_current=True,
                assessed_at=NOW - timedelta(hours=1),
            ),
        ),
        # Ticket #103 box 1 + docs/v1.md: Linux active via scheduled scan <= 24h + current defs.
        (
            "linux",
            ProtectionReport(
                source_kind="local",
                provider="Test Linux Scanner",
                realtime_enabled=None,
                definitions_current=True,
                assessed_at=NOW - timedelta(hours=1),
                last_scan_at=NOW - timedelta(hours=6),
                scan_mode="scheduled",
            ),
        ),
    ],
)
def test_each_desktop_os_active_protection_is_protected(os_family: str, report: ProtectionReport):
    # Source: #103 box 1 & docs/v1.md protection rules (<= 24h, current, enabled, defs current).
    source_name = "Action1" if report.source_kind == "managed" else "LocalProtection"
    obs = _desktop(
        f"active-{os_family}", source=source_name, os_family=os_family, protection=report
    )
    view = build([ok_record(obs, name=source_name)], NOW)

    assert [d.name for d in view.healthy] == [f"active-{os_family}"]
    device = view.healthy[0]
    assert device.protection is not None
    assert device.protection.status == "protected"
    assert device.protection.provider == report.provider
    assert device.protection.assessed_at == report.assessed_at
    assert device.protection.stale is False
    assert device.findings == []
    assert device.gaps == []


@pytest.mark.parametrize("os_family", ["windows", "macos", "linux"])
def test_each_desktop_os_disabled_engine_produces_attention(os_family: str):
    # Source: #103 box 1 ("Verify a disabled engine produces attention").
    source_kind = "managed" if os_family == "windows" else "local"
    source_name = "Action1" if source_kind == "managed" else "LocalProtection"
    obs = _desktop(
        f"disabled-{os_family}",
        source=source_name,
        os_family=os_family,
        protection=ProtectionReport(
            source_kind=source_kind,
            provider="Test Endpoint Guard",
            realtime_enabled=False,
            definitions_current=True,
            assessed_at=NOW - timedelta(minutes=30),
        ),
    )
    view = build([ok_record(obs, name=source_name)], NOW)

    assert [d.name for d in view.attention] == [f"disabled-{os_family}"]
    device = view.attention[0]
    assert device.protection is not None
    assert device.protection.status == "disabled"
    assert any(f.kind == "protection" and f.severity is Severity.HIGH for f in device.findings)
    assert device_status(device) == "attention"


@pytest.mark.parametrize("os_family", ["windows", "macos", "linux"])
def test_each_desktop_os_missing_evidence_is_unknown_and_never_protected(os_family: str):
    # Source: #103 box 1 ("missing evidence never becomes protected").
    obs = _desktop(f"missing-{os_family}", os_family=os_family, protection=None)
    view = build([ok_record(obs)], NOW)

    assert not view.healthy
    assert [d.name for d in view.unknown] == [f"missing-{os_family}"]
    device = view.unknown[0]
    assert device.protection is not None
    assert device.protection.status == "unknown"
    assert device.protection.status != "protected"
    assert device.gaps


@pytest.mark.parametrize("os_family", ["windows", "macos", "linux"])
def test_installation_alone_without_active_proof_remains_unknown(os_family: str):
    # Source: docs/v1.md ("Installation alone proves nothing.") and #103 box 1.
    source_kind = "managed" if os_family == "windows" else "local"
    source_name = "Action1" if source_kind == "managed" else "LocalProtection"
    obs = _desktop(
        f"installed-only-{os_family}",
        source=source_name,
        os_family=os_family,
        protection=ProtectionReport(
            source_kind=source_kind,
            provider="Test Endpoint Guard",
            installed=True,
            realtime_enabled=None,
            definitions_current=None,
            assessed_at=NOW - timedelta(minutes=10),
        ),
    )
    view = build([ok_record(obs, name=source_name)], NOW)

    assert not view.healthy
    assert len(view.unknown) == 1
    assert view.unknown[0].protection is not None
    assert view.unknown[0].protection.status == "unknown"


@pytest.mark.parametrize("os_family", ["windows", "macos", "linux"])
def test_each_desktop_os_expired_report_is_stale_and_never_protected(os_family: str):
    # Source: #103 box 1 (stale examples) + docs/v1.md (report must be <= 24h old).
    source_kind = "managed" if os_family == "windows" else "local"
    source_name = "Action1" if source_kind == "managed" else "LocalProtection"
    expired = NOW - timedelta(hours=24, seconds=1)
    obs = _desktop(
        f"stale-{os_family}",
        source=source_name,
        os_family=os_family,
        protection=ProtectionReport(
            source_kind=source_kind,
            provider="Test Endpoint Guard",
            realtime_enabled=True,
            definitions_current=True,
            assessed_at=expired,
        ),
    )
    view = build([ok_record(obs, name=source_name)], NOW)

    assert not view.healthy
    assert [d.name for d in view.unknown] == [f"stale-{os_family}"]
    device = view.unknown[0]
    assert device.protection is not None
    assert device.protection.status == "stale"
    assert device.protection.stale is True
    assert device.protection.assessed_at == expired


def test_managed_endpoint_report_wins_over_local_and_local_fills_uncovered_systems():
    # Source: #103 What to build ("Use the managed endpoint report where it covers the system.
    # Use an explicit, read-only local protection report elsewhere.").
    managed_mac = _desktop(
        "macos-managed",
        source="Action1",
        ref="ep-1",
        serial="TEST-SERIAL-MAC-1",
        os_family="macos",
        protection=ProtectionReport(
            source_kind="managed",
            provider="Managed Guard",
            realtime_enabled=False,
            definitions_current=True,
            assessed_at=NOW - timedelta(minutes=20),
        ),
    )
    local_override = Observation(
        source="LocalProtection",
        ref="local-1",
        observed_at=NOW,
        kind=Kind.COMPUTER,
        name="macos-managed",
        serial="TEST-SERIAL-MAC-1",
        os_family="macos",
        protection=ProtectionReport(
            source_kind="local",
            provider="Local Shield",
            realtime_enabled=True,
            definitions_current=True,
            assessed_at=NOW - timedelta(minutes=10),
        ),
    )
    uncovered_linux = _desktop(
        "linux-uncovered",
        source="Action1",
        ref="ep-2",
        serial="TEST-SERIAL-LIN-1",
        os_family="linux",
        protection=None,
    )
    local_linux = Observation(
        source="LocalProtection",
        ref="local-2",
        observed_at=NOW,
        kind=Kind.COMPUTER,
        name="linux-uncovered",
        serial="TEST-SERIAL-LIN-1",
        os_family="linux",
        protection=ProtectionReport(
            source_kind="local",
            provider="Local Scanner",
            realtime_enabled=None,
            definitions_current=True,
            assessed_at=NOW - timedelta(minutes=15),
            last_scan_at=NOW - timedelta(hours=3),
            scan_mode="scheduled",
        ),
    )
    view = build(
        [
            ok_record(managed_mac, uncovered_linux, name="Action1"),
            ok_record(local_override, local_linux, name="LocalProtection"),
        ],
        NOW,
    )

    # Managed disabled report takes precedence over local report for macos-managed.
    assert [d.name for d in view.attention] == ["macos-managed"]
    assert view.attention[0].protection is not None
    assert view.attention[0].protection.source_kind == "managed"
    assert view.attention[0].protection.provider == "Managed Guard"
    assert view.attention[0].protection.status == "disabled"

    # Local report covers linux-uncovered where managed report had no protection evidence.
    assert [d.name for d in view.healthy] == ["linux-uncovered"]
    assert view.healthy[0].protection is not None
    assert view.healthy[0].protection.source_kind == "local"
    assert view.healthy[0].protection.status == "protected"


# --- Box 2: OS support finding, missing support dates, API + both pages agree ---


def _support_surfaces(tmp_path):
    # Source: #103 box 2 ("An unsupported system gets a separate finding even if protection
    # is active. Missing support dates remain unknown. The read API and both pages agree.")
    catalog = OsLifecycleCatalog(
        [
            LifecycleEntry(
                edition="Windows 10 Pro",
                release="22H2",
                end_of_support_on="2025-10-14",
                published_on="2025-01-15",
                source="Publisher Lifecycle",
                link="https://lifecycle.example.com/windows-10",
            ),
            LifecycleEntry(
                edition="Linux Desktop LTS",
                release="24.04",
                end_of_support_on="2029-05-31",
                published_on="2025-01-15",
                source="Publisher Lifecycle",
            ),
            LifecycleEntry(
                edition="macOS",
                release="16",
                end_of_support_on=None,
                published_on="2026-01-01",
                source="Publisher Lifecycle",
            ),
        ]
    )

    eol_protected = _desktop(
        "win-eol-protected",
        ref="ep-eol",
        serial="TEST-SERIAL-EOL-1",
        os_family="windows",
        os_edition="Windows 10 Pro",
        os_release="22H2",
        protection=ProtectionReport(
            source_kind="managed",
            provider="Test Managed Guard",
            realtime_enabled=True,
            definitions_current=True,
            assessed_at=NOW - timedelta(hours=1),
        ),
    )
    missing_date_host = _desktop(
        "mac-missing-eos",
        ref="ep-mac",
        serial="TEST-SERIAL-MAC-2",
        os_family="macos",
        os_edition="macOS",
        os_release="16",
        protection=ProtectionReport(
            source_kind="managed",
            provider="Test Managed Guard",
            realtime_enabled=True,
            definitions_current=True,
            assessed_at=NOW - timedelta(hours=1),
        ),
    )
    supported_host = _desktop(
        "linux-supported",
        source="LocalProtection",
        ref="ep-lin",
        serial="TEST-SERIAL-LIN-2",
        os_family="linux",
        os_edition="Linux Desktop LTS",
        os_release="24.04",
        protection=ProtectionReport(
            source_kind="local",
            provider="Test Linux Agent",
            realtime_enabled=True,
            definitions_current=True,
            assessed_at=NOW - timedelta(hours=1),
        ),
    )

    db_path = _security_db(
        tmp_path,
        [
            ("Action1", "ep-eol", "win-eol-protected"),
            ("Action1", "ep-mac", "mac-missing-eos"),
            ("LocalProtection", "ep-lin", "linux-supported"),
        ],
    )
    records = [
        ok_record(eol_protected, missing_date_host, name="Action1"),
        ok_record(supported_host, name="LocalProtection"),
    ]
    web = client(records, security_db=db_path, lifecycle=catalog)

    return web


def test_unsupported_os_raises_separate_finding_even_when_protected_and_surfaces_agree(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    _freeze_now(monkeypatch, NOW)
    web = _support_surfaces(tmp_path)
    inv_devices = {
        d["name"]: d for d in web.get("/api/v1/devices", headers=HEADERS).json()["devices"]
    }
    sec_devices = {
        d["name"]: d
        for d in web.get("/api/v1/security", headers=HEADERS).json()["people"][0]["devices"]
    }
    inv_html = web.get("/", headers=HEADERS).text
    sec_html = web.get("/security", headers=HEADERS).text
    # 1. Unsupported Windows computer is protected yet flagged in attention with os_support finding.
    for surface in (inv_devices["win-eol-protected"], sec_devices["win-eol-protected"]):
        _assert_unsupported_device(surface)
    assert sec_devices["win-eol-protected"]["av_status"] == "protected"
    assert sec_devices["win-eol-protected"]["os_support"] == "unsupported"

    # 2. Missing support date stays unknown on both APIs and never becomes supported/healthy.
    for surface in (inv_devices["mac-missing-eos"], sec_devices["mac-missing-eos"]):
        _assert_unknown_device(surface)
    assert sec_devices["mac-missing-eos"]["av_status"] == "protected"
    assert sec_devices["mac-missing-eos"]["os_support"] is None

    # 3. Supported Linux computer is healthy on both APIs.
    for surface in (inv_devices["linux-supported"], sec_devices["linux-supported"]):
        _assert_supported_device(surface)
    assert sec_devices["linux-supported"]["av_status"] == "protected"
    assert sec_devices["linux-supported"]["os_support"] == "supported"

    # 4. Both HTML pages agree on findings, dated protection, and dated support.
    for html in (inv_html, sec_html):
        assert "Operating system end of support (2025-10-14)" in html
        assert 'datetime="2025-10-14"' in html
        assert "Test Managed Guard" in html
        assert "protected" in html.lower()
        assert "OS support: Unknown" in html or "OS support: unknown" in html.lower()


def _assert_unsupported_device(surface):
    assert surface["status"] == "attention"
    assert surface["protection"]["status"] == "protected"
    assert surface["protection"]["assessed_at"] == (NOW - timedelta(hours=1)).isoformat()
    assert surface["support"]["status"] == "unsupported"
    assert surface["support"]["end_of_support_on"] == "2025-10-14"
    assert [f["kind"] for f in surface["findings"]] == ["os_support"]
    assert surface["findings"][0]["severity"] == "high"


def _assert_unknown_device(surface):
    assert surface["status"] == "unknown"
    assert surface["protection"]["status"] == "protected"
    assert surface["support"]["status"] == "unknown"
    assert surface["support"]["end_of_support_on"] is None
    assert surface["findings"] == []


def _assert_supported_device(surface):
    assert surface["status"] == "healthy"
    assert surface["protection"]["status"] == "protected"
    assert surface["support"]["status"] == "supported"
    assert surface["support"]["end_of_support_on"] == "2029-05-31"


# --- Box 3: Partial / timed-out report keeps prior evidence stale; workloads exempt ---


def test_partial_and_timed_out_local_protection_report_keeps_prior_evidence_stale():
    # Source: #103 box 3 ("A deliberately partial or timed-out report keeps prior evidence
    # marked stale.").
    good_payload = {
        "total_items": 1,
        "items": [
            {
                "id": "local-host-1",
                "name": "linux-box.example",
                "serial": "TEST-SERIAL-LOCAL-1",
                "macs": [mac(0x21)],
                "os_family": "linux",
                "os_edition": "Linux Desktop LTS",
                "os_release": "24.04",
                "protection": {
                    "provider": "Test Local Scanner",
                    "realtime_enabled": True,
                    "definitions_current": True,
                    "assessed_at": (NOW - timedelta(minutes=10)).isoformat(),
                },
            }
        ],
    }
    partial_payload = {
        "total_items": 2,
        "items": good_payload["items"],
    }
    responses: list[object] = [good_payload, partial_payload, SourceError("timed out")]

    def fake_fetch(url, headers=None, trust_pem=None, limits=None):
        item = responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    collector = LocalProtectionCollector(LOCAL_URL, "TEST-TOKEN", fetch=fake_fetch)
    runner = Runner([collector], 60.0)
    catalog = OsLifecycleCatalog(
        [
            LifecycleEntry(
                edition="Linux Desktop LTS",
                release="24.04",
                end_of_support_on="2029-05-31",
                published_on="2025-01-15",
                source="Publisher Lifecycle",
            )
        ]
    )

    # First poll succeeds -> protected and healthy.
    runner.collect_once()
    records, failures = runner.snapshot()
    view_ok = build(records, NOW, lifecycle=catalog)
    assert [d.name for d in view_ok.healthy] == ["linux-box.example"]
    assert view_ok.healthy[0].protection is not None
    assert view_ok.healthy[0].protection.status == "protected"
    assert view_ok.healthy[0].support is not None
    assert view_ok.healthy[0].support.status == "supported"
    assert failures == []

    _assert_partial_report(runner, catalog)
    _assert_timed_out_report(runner, catalog)


def _assert_partial_report(runner, catalog):
    # Second poll is deliberately partial -> prior evidence preserved, marked stale.
    runner.collect_once()
    records, failures = runner.snapshot()
    view_partial = build(records, NOW, lifecycle=catalog)
    assert not view_partial.healthy
    assert [d.name for d in view_partial.unknown] == ["linux-box.example"]
    stale_partial = view_partial.unknown[0]
    assert stale_partial.protection is not None
    assert stale_partial.protection.status == "stale"
    assert stale_partial.protection.stale is True
    assert stale_partial.protection.provider == "Test Local Scanner"
    assert stale_partial.protection.assessed_at == NOW - timedelta(minutes=10)
    assert stale_partial.support is not None
    assert stale_partial.support.status == "stale"
    assert any("partial response" in gap for gap in stale_partial.gaps)
    assert failures[-1].reason == "partial response"


def _assert_timed_out_report(runner, catalog):
    # Third poll times out -> prior evidence still preserved and marked stale.
    runner.collect_once()
    records, failures = runner.snapshot()
    view_timeout = build(records, NOW, lifecycle=catalog)
    assert not view_timeout.healthy
    stale_timeout = view_timeout.unknown[0]
    assert stale_timeout.protection is not None
    assert stale_timeout.protection.status == "stale"
    assert stale_timeout.protection.stale is True
    assert stale_timeout.protection.provider == "Test Local Scanner"
    assert any("timed out" in gap for gap in stale_timeout.gaps)
    assert [f.reason for f in failures] == ["partial response", "timed out"]


def test_workload_has_no_endpoint_antivirus_requirement(tmp_path: Path, monkeypatch):
    # Source: #103 box 3 ("A workload has no endpoint antivirus requirement.").
    _freeze_now(monkeypatch, NOW)
    workload = Observation(
        source="Kubernetes",
        ref="wl-1",
        observed_at=NOW,
        kind=Kind.WORKLOAD,
        name="web-worker-1",
        detail="app:v1",
        os_family="linux",
        vulns_critical=0,
        vulns_other=0,
        image_digest="sha256:" + "a" * 64,
        online=True,
    )
    db_path = _security_db(tmp_path, [("Kubernetes", "wl-1", "web-worker-1")])
    web = client([ok_record(workload, name="Kubernetes")], security_db=db_path)

    inv_dev = web.get("/api/v1/devices", headers=HEADERS).json()["devices"][0]
    sec_dev = web.get("/api/v1/security", headers=HEADERS).json()["people"][0]["devices"][0]

    assert inv_dev["status"] == "healthy"
    assert inv_dev["findings"] == []
    assert inv_dev["unknown"] == []
    assert inv_dev["protection"]["status"] == "not required"
    assert sec_dev["status"] == "healthy"
    assert sec_dev["av_status"] == "not required"
    assert sec_dev["protection"]["status"] == "not required"


def test_action1_collector_reads_managed_protection_and_fails_closed_on_bad_payload():
    # Source: #103 What to build (managed endpoint report) + src/keep/AGENTS.md (collectors fail closed).
    good_endpoint = {
        "id": "TEST-EP-1",
        "name": "win-host.example",
        "OS": "Windows 11 Pro",
        "os_edition": "Windows 11 Pro",
        "os_release": "24H2",
        "status": "Connected",
        "serial": "TEST-SERIAL-WIN-1",
        "MAC": mac(0x31).upper(),
        "reboot_required": "No",
        "missing_updates": {"critical": 0, "other": 0},
        "vulnerabilities": {"critical": 0, "other": 0},
        "antivirus": {
            "provider": "Test Managed Guard",
            "realtime_enabled": True,
            "definitions_current": True,
            "assessed_at": (NOW - timedelta(hours=2)).isoformat(),
        },
    }

    def fake_fetch(url, headers=None, body=None, **_):
        if url.endswith("/oauth2/token"):
            return {"access_token": "TEST-TOKEN"}
        if "/organizations" in url:
            return {"items": [{"id": "TEST-ORG-1"}], "total_items": 1}
        return {"items": [good_endpoint], "total_items": 1}

    [obs] = Action1Collector(ACTION1_BASE, "TEST-ID", "TEST-SECRET", fetch=fake_fetch).collect()
    _assert_managed_report(obs)

    bad_endpoint = dict(good_endpoint, antivirus="enabled")

    def fake_fetch_bad(url, headers=None, body=None, **_):
        if url.endswith("/oauth2/token"):
            return {"access_token": "TEST-TOKEN"}
        if "/organizations" in url:
            return {"items": [{"id": "TEST-ORG-1"}], "total_items": 1}
        return {"items": [bad_endpoint], "total_items": 1}

    with pytest.raises(SourceError, match="malformed payload: antivirus"):
        Action1Collector(ACTION1_BASE, "TEST-ID", "TEST-SECRET", fetch=fake_fetch_bad).collect()


def test_lifecycle_catalog_loads_from_json_and_rejects_malformed_file(tmp_path: Path):
    # Source: #103 Out of scope (config outside repo) + docs/v1.md (exact edition/release).
    good_file = tmp_path / "lifecycle.json"
    good_file.write_text(
        json.dumps(
            {
                "entries": [
                    {
                        "edition": "Windows 11 Pro",
                        "release": "23H2",
                        "end_of_support_on": "2026-11-10",
                        "published_on": "2025-10-01",
                        "source": "Publisher Lifecycle",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    catalog = OsLifecycleCatalog.from_json_file(good_file)
    found = catalog.lookup("windows 11 pro", "23h2")
    assert found is not None
    assert found.end_of_support_on == "2026-11-10"
    assert catalog.lookup("Windows 11 Pro", "22H2") is None

    bad_file = tmp_path / "bad.json"
    bad_file.write_text(
        json.dumps(
            {
                "entries": [
                    {
                        "edition": "Windows 11 Pro",
                        "release": "23H2",
                        "end_of_support_on": "2026-02-30",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="end_of_support_on"):
        OsLifecycleCatalog.from_json_file(bad_file)


def test_runner_cache_round_trip_preserves_protection_and_support_evidence(tmp_path: Path):
    # Source: #103 + #99 persistence across restarts.
    cache_file = tmp_path / "cache.json"
    obs = _desktop(
        "cached-host",
        os_family="macos",
        os_edition="macOS",
        os_release="15",
        protection=ProtectionReport(
            source_kind="managed",
            provider="Test Managed Guard",
            realtime_enabled=True,
            definitions_current=True,
            assessed_at=NOW - timedelta(hours=1),
        ),
        support=SupportReport(
            edition="macOS",
            release="15",
            end_of_support_on="2027-09-30",
            published_on="2026-01-01",
            source="Publisher Lifecycle",
        ),
    )

    class OneShot:
        name = "Action1"

        def missing(self) -> list[str]:
            return []

        def collect(self) -> list[Observation]:
            return [obs]

    runner_a = Runner([OneShot()], 60.0, cache_path=cache_file)
    runner_a.collect_once()

    runner_b = Runner([OneShot()], 60.0, cache_path=cache_file)
    records, _ = runner_b.snapshot()
    restored = records[0].observations[0]
    assert restored.os_family == "macos"
    assert restored.os_edition == "macOS"
    assert restored.os_release == "15"
    assert restored.protection == obs.protection
    assert restored.support == obs.support
    # Restored cached reading starts PENDING -> protection marked stale until live poll succeeds.
    view = build(records, NOW)
    assert view.unknown[0].protection is not None
    assert view.unknown[0].protection.status == "stale"
    assert view.unknown[0].protection.stale is True


def test_conflicting_reports_yield_unknown_and_outdated_definitions_need_attention():
    # Source: docs/v1.md ("A confirmed disabled engine or outdated protection needs attention.
    # A missing, conflicting, failed or expired report yields unknown.")
    conflict_a = Observation(
        source="LocalA",
        ref="c-1",
        observed_at=NOW,
        kind=Kind.COMPUTER,
        name="conflict-host",
        serial="TEST-SERIAL-CONFLICT",
        os_family="linux",
        protection=ProtectionReport(
            source_kind="local",
            provider="Scanner A",
            realtime_enabled=True,
            definitions_current=True,
            assessed_at=NOW - timedelta(minutes=5),
        ),
    )
    conflict_b = Observation(
        source="LocalB",
        ref="c-2",
        observed_at=NOW,
        kind=Kind.COMPUTER,
        name="conflict-host",
        serial="TEST-SERIAL-CONFLICT",
        os_family="linux",
        protection=ProtectionReport(
            source_kind="local",
            provider="Scanner B",
            realtime_enabled=False,
            definitions_current=True,
            assessed_at=NOW - timedelta(minutes=5),
        ),
    )
    outdated = _desktop(
        "outdated-host",
        os_family="windows",
        protection=ProtectionReport(
            source_kind="managed",
            provider="Test Managed Guard",
            realtime_enabled=True,
            definitions_current=False,
            assessed_at=NOW - timedelta(minutes=5),
        ),
    )
    view = build(
        [
            ok_record(conflict_a, name="LocalA"),
            ok_record(conflict_b, name="LocalB"),
            ok_record(outdated, name="Action1"),
        ],
        NOW,
    )
    assert [d.name for d in view.unknown] == ["conflict-host"]
    assert view.unknown[0].protection is not None
    assert view.unknown[0].protection.status == "unknown"
    assert [d.name for d in view.attention] == ["outdated-host"]
    assert view.attention[0].protection is not None
    assert view.attention[0].protection.status == "outdated"


def test_web_cache_invalidates_when_protection_assessment_crosses_24h_expiry(
    monkeypatch: pytest.MonkeyPatch,
):
    # Source: docs/v1.md (24-hour protection validity bound) + web._InventoryCache freshness.
    assessed = NOW - timedelta(hours=23, minutes=59)
    host = _desktop(
        "expiring-host",
        os_family="windows",
        protection=ProtectionReport(
            source_kind="managed",
            provider="Test Managed Guard",
            realtime_enabled=True,
            definitions_current=True,
            assessed_at=assessed,
        ),
    )
    web = client([ok_record(host)])

    _freeze_now(monkeypatch, NOW)
    first = web.get("/api/v1/devices", headers=HEADERS).json()["devices"][0]
    assert first["status"] == "healthy"
    assert first["protection"]["status"] == "protected"

    # Two minutes later, 24h01m have elapsed since assessed_at -> cache must expire to stale.
    _freeze_now(monkeypatch, NOW + timedelta(minutes=2))
    second = web.get("/api/v1/devices", headers=HEADERS).json()["devices"][0]
    assert second["status"] == "unknown"
    assert second["protection"]["status"] == "stale"
    assert second["protection"]["stale"] is True


def test_local_protection_collector_rejects_cross_origin_next_page_and_redacts_token():
    # Source: src/keep/AGENTS.md (collectors fail closed) + FLEET rule 40 (never log credentials).
    seen: list[str] = []

    def fake_fetch(url, headers=None, trust_pem=None, limits=None):
        seen.append(url)
        return {
            "total_items": 2,
            "items": [{"id": "host-1", "name": "host-1.example"}],
            "next_page": "https://evil.example.net/reports?page=2",
        }

    collector = LocalProtectionCollector(LOCAL_URL, "SUPER-SECRET-TOKEN", fetch=fake_fetch)
    assert "SUPER-SECRET-TOKEN" not in repr(collector)
    with pytest.raises(SourceError, match="next_page"):
        collector.collect()
    assert seen == [LOCAL_URL]


def test_newer_managed_reading_supersedes_an_earlier_state():
    # Different timestamps establish a sequence. Only equally dated reports can disagree.
    older = _desktop(
        "TEST-OLD",
        serial="TEST-SERIAL-SAME",
        protection=ProtectionReport(
            source_kind="managed",
            provider="TEST-ENGINE",
            realtime_enabled=False,
            definitions_current=True,
            assessed_at=NOW - timedelta(hours=4),
        ),
    )
    newer = _desktop(
        "TEST-NEW",
        serial="TEST-SERIAL-SAME",
        protection=ProtectionReport(
            source_kind="managed",
            provider="TEST-ENGINE",
            realtime_enabled=True,
            definitions_current=True,
            assessed_at=NOW - timedelta(hours=1),
        ),
    )
    [device] = build([ok_record(older, newer)], NOW).healthy
    assert device.protection.status == "protected"
    assert device.protection.assessed_at == NOW - timedelta(hours=1)


def test_explicit_uninstalled_engine_never_gets_credit():
    # Contradictory installation and activity flags cannot establish protection.
    report = ProtectionReport(
        source_kind="managed",
        provider="TEST-ENGINE",
        realtime_enabled=True,
        installed=False,
        definitions_current=True,
        assessed_at=NOW,
    )
    host = _desktop("TEST-NOT-INSTALLED", protection=report)
    assert not build([ok_record(host)], NOW).healthy


def test_inconsistent_page_totals_and_wrong_page_types_reject_the_whole_feed():
    # A changed count or malformed continuation can disguise a partial list.
    for continuation in (LOCAL_URL + "?page=2", True, []):
        pages = iter(
            [
                {"items": [{"id": "TEST-FIRST"}], "total_items": 2, "next_page": continuation},
                {"items": [], "total_items": 1},
            ]
        )
        reports = LocalProtectionCollector(
            LOCAL_URL, fetch=lambda *args, pages=pages, **kwargs: next(pages)
        )
        with pytest.raises(SourceError):
            reports.collect()


def test_report_origin_rejects_plaintext_before_sending_headers():
    # The local feed must never put its authorization header on plaintext.
    sent = []

    def fetch(url, **kwargs):
        sent.append(url)
        return {"items": [], "total_items": 0}

    reader = LocalProtectionCollector("http://reports.invalid", "TEST-PRIVATE", fetch=fetch)
    with pytest.raises(SourceError):
        reader.collect()
    assert sent == []


def test_missing_publication_date_does_not_prove_support():
    # A date without its dated lifecycle evidence has no verified provenance.
    host = _desktop(
        "TEST-UNDATED",
        os_edition="TEST-OS",
        os_release="3",
        support=SupportReport(
            edition="TEST-OS", release="3", end_of_support_on="2028-05-01", source="TEST-PUBLISHER"
        ),
    )
    view = build([ok_record(host)], NOW)
    assert not view.healthy
    assert view.unknown[0].support.status == "unknown"


def test_active_managed_report_expires_in_cached_inventory_and_owner_index():
    # Keep all readings in one generation. A display refresh must still expire both views.
    at = NOW - timedelta(hours=24)
    report = ProtectionReport(
        source_kind="managed",
        provider="TEST-ENGINE",
        realtime_enabled=True,
        definitions_current=True,
        assessed_at=at,
    )
    rows = [ok_record(_desktop("TEST-EDGE", protection=report))]
    cache = web_module._InventoryCache()
    first = cache.get_view(rows, 7, NOW)
    assert first.healthy[0].protection.status == "protected"
    before = cache.get_device_index(rows, 7, NOW)
    # The 24-hour evidence limit is inclusive through the final microsecond.
    later = NOW + timedelta(microseconds=1)
    after = cache.get_device_index(rows, 7, later)
    assert after is not before
    assert cache.get_view(rows, 7, later).unknown[0].protection.status == "stale"


def test_tied_uninstalled_and_installed_states_conflict():
    from dataclasses import replace

    # These reports agree on provider and time but disagree on installation.
    report = ProtectionReport(
        source_kind="local",
        provider="TEST-ENGINE",
        installed=True,
        realtime_enabled=True,
        definitions_current=True,
        assessed_at=NOW,
    )
    left = _desktop("TEST-CONFLICT", source="LocalA", serial="TEST-SERIAL-PAIR", protection=report)
    right = replace(left, source="LocalB", protection=replace(report, installed=False))
    view = build([ok_record(left, name="LocalA"), ok_record(right, name="LocalB")], NOW)
    [device] = view.unknown
    assert device.protection.status == "unknown" and "conflict" in device.protection.reason


def test_missing_provider_blocks_scheduled_scan_credit():
    # No work is done on the endpoint. A scheduled scan without a provider is incomplete.
    missing = ProtectionReport(
        source_kind="local",
        realtime_enabled=None,
        definitions_current=True,
        assessed_at=NOW,
        last_scan_at=NOW,
        scan_mode="scheduled",
    )
    host = _desktop("TEST-INCOMPLETE", os_family="linux", protection=missing)
    [device] = build([ok_record(host)], NOW).unknown
    assert device.protection.status == "unknown"


def test_support_boundary_uses_utc_day_for_both_guard_and_deadline():
    records = [ok_record(_desktop("TEST-BOUNDARY", os_edition="Test OS"))]
    east = datetime(9999, 12, 31, 0, 30, tzinfo=timezone(timedelta(hours=1)))
    west = datetime(9999, 12, 30, 23, 30, tzinfo=timezone(-timedelta(hours=1)))
    assert protection_valid_until(records, east) == datetime(9999, 12, 31, tzinfo=UTC)
    assert protection_valid_until(records, west) is None


def _assert_managed_report(obs):
    assert obs.os_family == "windows"
    assert obs.os_edition == "Windows 11 Pro"
    assert obs.os_release == "24H2"
    assert obs.protection is not None
    assert obs.protection.source_kind == "managed"
    assert obs.protection.provider == "Test Managed Guard"
    assert obs.protection.realtime_enabled is True
    assert obs.protection.definitions_current is True
    assert obs.protection.assessed_at == NOW - timedelta(hours=2)


def _retired_desktop():
    return _desktop(
        "TEST-RETIRED",
        serial="TEST-SERIAL-EOL-9",
        protection=ProtectionReport(
            source_kind="managed",
            provider="TEST-ENGINE",
            assessed_at=NOW,
            realtime_enabled=False,
            definitions_current=True,
        ),
        support=SupportReport(
            edition="TEST-OS",
            release="3",
            end_of_support_on="2025-01-01",
            published_on="2024-01-01",
            source="TEST-PUBLISHER",
        ),
    )


def test_failed_read_retains_both_findings_as_stale(tmp_path, monkeypatch):
    _freeze_now(monkeypatch, NOW)
    host = _retired_desktop()
    prior = ok_record(host)
    failed = replace(prior, state=SourceState.FAILED, reason="timed out")
    [device] = build([failed], NOW).attention
    assert device.support.status == "stale"
    assert device.support.stale
    assert {f.kind: f.stale for f in device.findings} == {"protection": True, "os_support": True}
    db = _security_db(tmp_path, [(host.source, host.ref, host.name)])
    web = client([failed], security_db=db)
    for path in ("/api/v1/devices", "/api/v1/security"):
        payload = web.get(path, headers=HEADERS).json()
        owner = payload["people"][0] if "people" in payload else payload
        [row] = owner["devices"]
        assert {f["kind"]: f["stale"] for f in row["findings"]} == {
            "protection": True,
            "os_support": True,
        }
    for path in ("/", "/security"):
        html = web.get(path, headers=HEADERS).text
        for finding in device.findings:
            assert finding.summary + " (stale)" in html


def _support_pair(other):
    original = _retired_desktop()
    newer = replace(other, observed_at=NOW + timedelta(minutes=5), source="LocalProtection")
    [device] = build(
        [ok_record(original), ok_record(newer, name=newer.source)], newer.observed_at
    ).attention
    assert len(device.observations) == 2
    return device


def test_release_only_reading_cannot_hide_dated_support():
    device = _support_pair(replace(_retired_desktop(), support=None, os_release="3"))
    assert device.support.status == "unsupported"
    assert device.support.end_of_support_on == "2025-01-01"
    assert any(f.kind == "os_support" for f in device.findings)


@pytest.mark.parametrize(
    "change", [{"edition": "TEST-OTHER"}, {"release": "4"}, {"end_of_support_on": "2028-01-01"}]
)
def test_disagreeing_complete_support_reports_explain_uncertainty(change):
    original = _retired_desktop()
    device = _support_pair(replace(original, support=replace(original.support, **change)))
    assert device.support.status == "unknown"
    assert "conflict" in device.support.reason.lower()
    assert any("conflict" in gap.lower() for gap in device.gaps)
    assert all(f.kind != "os_support" for f in device.findings)


def test_newest_agreeing_complete_report_supplies_the_citation():
    original = _retired_desktop()
    support = replace(original.support, source="TEST-LATEST", published_on="2024-02-01")
    device = _support_pair(replace(original, support=support))
    assert device.support.status == "unsupported"
    assert device.support.source == "TEST-LATEST"


def test_support_detail_escapes_malformed_end_date_and_marks_valid_date():
    from keep.page import _support_detail
    from keep.protection import SupportAssessment

    evidence = SupportAssessment(status="unsupported", end_of_support_on="<i>untrusted</i>")
    rendered = _support_detail(evidence, None)
    assert "&lt;i&gt;untrusted&lt;/i&gt;" in rendered
    assert "<i>" not in rendered
    valid = replace(evidence, end_of_support_on="2025-01-01")
    assert '<time datetime="2025-01-01">2025-01-01</time>' in _support_detail(valid, None)


@pytest.mark.parametrize("ahead", [timedelta(minutes=1), timedelta(days=400)])
def test_a_report_dated_ahead_never_hides_a_present_one(ahead):
    present = ProtectionReport(
        source_kind="managed",
        provider="TEST-ENGINE",
        realtime_enabled=False,
        definitions_current=True,
        assessed_at=NOW - timedelta(hours=1),
    )
    future = replace(present, realtime_enabled=True, assessed_at=NOW + ahead)
    host = _desktop("TEST-CLOCK", protection=present, serial="TEST-SERIAL-CLOCK")
    other = replace(host, source="TEST-OTHER", protection=future)
    view = build([ok_record(host), ok_record(other, name="TEST-OTHER")], NOW)
    (device,) = view.attention
    assert device.protection.status == "disabled"
    assert [f.kind for f in device.findings] == ["protection"]


def test_a_report_dated_ahead_alone_reads_unknown():
    report = ProtectionReport(
        source_kind="managed",
        provider="TEST-ENGINE",
        realtime_enabled=True,
        definitions_current=True,
        assessed_at=NOW + timedelta(days=1),
    )
    view = build([ok_record(_desktop("TEST-CLOCK", protection=report))], NOW)
    assert view.unknown[0].protection.status == "unknown"
