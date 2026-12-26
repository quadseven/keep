import json
from datetime import UTC, datetime

from fastapi.encoders import jsonable_encoder

from keep import api
from keep.inventory import Finding, Severity
from keep.model import Kind, SourceRecord, SourceState
from keep.security import (
    Breach,
    Control,
    CryptoAccount,
    DeviceReading,
    DeviceSecurity,
    Incident,
    Person,
    Security,
)
from test_web import HEADERS, NOW, client, obs, ok_record


def test_devices_come_back_worst_first_in_page_order():
    worst = obs("TEST-WORST", ref="1", serial="TEST-SERIAL-0001", vulns_critical=9)
    milder = obs("TEST-MILDER", ref="2", serial="TEST-SERIAL-0002", vulns_critical=1)
    healthy = obs("TEST-HEALTHY", ref="3", serial="TEST-SERIAL-0003", vulns_critical=0)
    response = client([ok_record(healthy, milder, worst)]).get("/api/v1/devices", headers=HEADERS)
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/json"
    devices = response.json()["devices"]
    assert [d["name"] for d in devices] == ["TEST-WORST", "TEST-MILDER", "TEST-HEALTHY"]
    assert [d["status"] for d in devices] == ["attention", "attention", "healthy"]
    assert devices[0]["worst"] == "critical"
    assert devices[0]["readings"][0]["vulns_critical"] == 9
    assert devices[2]["worst"] is None and devices[2]["findings"] == []


def test_unknown_counts_are_null_never_zero():
    unread = obs(
        "TEST-UNKNOWN",
        vulns_critical=None,
        vulns_other=None,
        updates_critical=None,
        updates_other=None,
    )
    devices = client([ok_record(unread)]).get("/api/v1/devices", headers=HEADERS).json()["devices"]
    reading = devices[0]["readings"][0]
    for key in ("vulns_critical", "vulns_other", "updates_critical", "updates_other"):
        assert reading[key] is None
    assert devices[0]["status"] == "unknown"
    assert any("did not report critical vulnerabilities" in gap for gap in devices[0]["unknown"])


def test_a_failed_source_never_makes_its_devices_healthy():
    stale = SourceRecord(
        "Action1",
        SourceState.FAILED,
        reason="timed out",
        last_success=NOW,
        observations=[obs("TEST-STALE", vulns_critical=0)],
    )
    web = client([stale])
    devices = web.get("/api/v1/devices", headers=HEADERS).json()["devices"]
    assert devices[0]["status"] == "unknown"
    assert any("stale: timed out" in gap for gap in devices[0]["unknown"])
    source = web.get("/api/v1/sources", headers=HEADERS).json()["sources"][0]
    assert source["state"] == "failed" and source["reason"] == "timed out"


def test_sources_match_the_page_panel():
    records = [
        ok_record(obs("TEST-DEVICE")),
        SourceRecord("UniFi", SourceState.NOT_CONFIGURED, reason="missing KEEP_UNIFI_API_KEY"),
    ]
    sources = client(records).get("/api/v1/sources", headers=HEADERS).json()["sources"]
    assert sources[0] == {
        "name": "Action1",
        "state": "ok",
        "reason": None,
        "last_attempt": None,
        "last_success": NOW.isoformat(),
        "records": 1,
    }
    assert sources[1]["state"] == "not configured"
    assert sources[1]["reason"] == "missing KEEP_UNIFI_API_KEY"
    assert sources[1]["records"] is None and sources[1]["last_success"] is None


def test_a_client_only_device_is_listed_last():
    seen = obs("TEST-CLIENT", source="Action1", kind=Kind.CLIENT, vulns_critical=None)
    flagged = obs("TEST-FLAGGED", ref="2", serial="TEST-SERIAL-0009")
    devices = client([ok_record(seen, flagged)]).get("/api/v1/devices", headers=HEADERS)
    assert [d["status"] for d in devices.json()["devices"]] == ["attention", "client"]


def test_the_api_refuses_whoever_the_page_refuses():
    web = client([ok_record(obs("TEST-DEVICE"))])
    for path in ("/api/v1/devices", "/api/v1/sources"):
        response = web.get(path, headers={})
        assert response.status_code == 403
        assert "TEST-DEVICE" not in response.text
        assert response.json()["error"] == "not allowed"


def test_the_api_has_no_write_routes():
    web = client([])
    for path in ("/api/v1/devices", "/api/v1/sources"):
        assert web.post(path, headers=HEADERS).status_code == 405


def test_timestamps_are_iso_strings():
    moment = datetime(2026, 1, 1, 12, tzinfo=UTC)
    reading = obs("TEST-DEVICE", last_seen=moment)
    devices = client([ok_record(reading)]).get("/api/v1/devices", headers=HEADERS).json()
    assert devices["devices"][0]["readings"][0]["last_seen"] == moment.isoformat()


def test_security_serializer_matches_jsonable_encoder_when_unconfigured():
    data = Security(configured=False)
    serialized = api.security(data)
    expected = jsonable_encoder(data)
    assert serialized == expected
    assert json.dumps(serialized) == json.dumps(expected)


def test_security_serializer_matches_jsonable_encoder_when_populated():
    t1 = datetime(2026, 1, 10, 8, 30, 15, tzinfo=UTC)
    t2 = datetime(2026, 1, 10, 9, 45, 0, tzinfo=UTC)
    incident = Incident(
        id=1,
        kind="vendor",
        service="TEST-SERVICE-1",
        title="TEST-VENDOR-NOTICE",
        severity="high",
        action="Update client",
        reported_on="2026-01-08",
        state="open",
        state_checked_on="2026-01-09",
        affected_people=["TEST-PERSON-1", "TEST-PERSON-2"],
    )
    data = Security(
        configured=True,
        people=[
            Person(
                name="TEST-PERSON-1",
                breach=Breach(
                    count=2,
                    latest_breach_name="TEST-BREACH-1",
                    latest_breach_on="2026-01-01",
                    passwords_involved=True,
                    checked_on="2026-01-02",
                ),
                controls=[
                    Control("equifax_freeze", "Equifax credit freeze", "in place", "2026-01-03"),
                    Control("experian_freeze", "Experian credit freeze", "missing", "2026-01-03"),
                    Control("transunion_freeze", "TransUnion credit freeze"),
                ],
                devices=[
                    DeviceSecurity(
                        name="TEST-LAPTOP",
                        readings=[
                            DeviceReading(
                                source="Action1",
                                source_state=SourceState.OK,
                                kind=Kind.COMPUTER,
                                observed_at=t1,
                                updates_critical=3,
                                updates_other=1,
                                firmware_pending=None,
                            ),
                            DeviceReading(
                                source="UniFi",
                                source_state=SourceState.PENDING,
                                kind=Kind.CLIENT,
                                observed_at=t2,
                                updates_critical=None,
                                updates_other=None,
                                firmware_pending=None,
                            ),
                        ],
                    ),
                    DeviceSecurity(
                        name="TEST-SWITCH",
                        readings=[
                            DeviceReading(
                                source="UniFi",
                                source_state=SourceState.FAILED,
                                kind=Kind.NETWORK_DEVICE,
                                observed_at=t2,
                                updates_critical=None,
                                updates_other=None,
                                firmware_pending=True,
                            ),
                            DeviceReading(
                                source="Action1",
                                source_state=SourceState.NOT_CONFIGURED,
                                kind=Kind.COMPUTER,
                                observed_at=t1,
                                updates_critical=0,
                                updates_other=None,
                                firmware_pending=False,
                            ),
                        ],
                        av_status="unknown",
                        os_support="unknown",
                    ),
                    DeviceSecurity(name="TEST-UNREAD"),
                ],
                crypto_accounts=[
                    CryptoAccount(
                        service="TEST-CUSTODY-1",
                        controls=[
                            Control("mfa", "Passkey or 2FA", "in place", "2026-01-04"),
                            Control(
                                "withdrawal",
                                "Withdrawal controls",
                                "not offered",
                                "2026-01-05",
                            ),
                        ],
                    )
                ],
            ),
            Person(
                name="TEST-PERSON-2",
                breach=Breach(
                    count=None,
                    latest_breach_name=None,
                    latest_breach_on=None,
                    passwords_involved=None,
                    checked_on=None,
                ),
                controls=[Control("email_mfa", "Primary email passkey or 2FA", "unknown", None)],
                devices=[],
                crypto_accounts=[],
            ),
        ],
        incidents=[
            incident,
            Incident(
                id=2,
                kind="breach",
                service=None,
                title="TEST-BREACH-NOTICE",
                severity="critical",
                action="Rotate password",
                reported_on="2026-01-05",
                state="done",
                state_checked_on="2026-01-06",
                affected_people=["TEST-PERSON-2"],
            ),
        ],
    )

    serialized = api.security(data)
    expected = jsonable_encoder(data)
    assert serialized == expected
    assert json.dumps(serialized) == json.dumps(expected)


def test_joined_device_exposes_deduplicated_sorted_identifiers():
    # RFC 7042 documentation range (00:00:5E:00:53:xx)
    mac_a_upper = "00-00-5E-00-53-02"
    mac_a_lower = "00:00:5e:00:53:02"
    mac_b = "00:00:5E:00:53:01"
    action1 = obs(
        "TEST-JOINED",
        source="Action1",
        ref="a1-1",
        serial="  TEST-SERIAL-001  ",
        machine_id="  TEST-MACHINE-001  ",
        macs=(mac_a_upper, mac_b),
    )
    tailscale = obs(
        "TEST-JOINED-TS",
        source="Tailscale",
        ref="ts-1",
        serial="test-serial-001",
        machine_id="test-machine-001",
        macs=(mac_a_lower,),
    )
    unifi = obs(
        "TEST-JOINED-NET",
        source="UniFi",
        ref="uf-1",
        kind=Kind.CLIENT,
        macs=(mac_b,),
        vulns_critical=None,
    )
    records = [
        ok_record(action1, name="Action1"),
        ok_record(tailscale, name="Tailscale"),
        ok_record(unifi, name="UniFi"),
    ]
    devices = client(records).get("/api/v1/devices", headers=HEADERS).json()["devices"]
    assert len(devices) == 1
    assert devices[0]["sources"] == ["Action1", "Tailscale", "UniFi"]
    assert devices[0]["identifiers"] == {
        "serials": ["TEST-SERIAL-001"],
        "machine_ids": ["test-machine-001"],
        # RFC 7042 documentation range (00:00:5E:00:53:xx)
        "macs": ["00:00:5e:00:53:01", "00:00:5e:00:53:02"],
    }


def test_identifiers_normalize_macs_and_exclude_invalid_values():
    reading = obs(
        "TEST-NORM",
        ref="norm-1",
        serial="N/A",
        machine_id="00000000-0000-0000-0000-000000000000",
        macs=(
            # RFC 7042 documentation range (00:00:5E:00:53:xx)
            "  00-00-5E-00-53-0B  ",
            "00:00:5e:00:53:0b",
            "00:00:5E:00:53:0A",
            "",
            "   ",
            "not-a-mac",
            "00:00:00:00:00:00",
            "ff:ff:ff:ff:ff:ff",
            # RFC 7042 section 2.1.2 multicast documentation range (01:00:5E:90:10:00-FF)
            "01:00:5e:90:10:01",
        ),
    )
    devices = client([ok_record(reading)]).get("/api/v1/devices", headers=HEADERS).json()["devices"]
    assert len(devices) == 1
    assert devices[0]["identifiers"] == {
        "serials": [],
        "machine_ids": [],
        # RFC 7042 documentation range (00:00:5E:00:53:xx)
        "macs": ["00:00:5e:00:53:0a", "00:00:5e:00:53:0b"],
    }


def test_device_without_identity_keys_returns_empty_identifier_lists():
    reading = obs("TEST-NO-IDS", ref="no-ids-1")
    devices = client([ok_record(reading)]).get("/api/v1/devices", headers=HEADERS).json()["devices"]
    assert len(devices) == 1
    assert devices[0]["identifiers"] == {
        "serials": [],
        "machine_ids": [],
        "macs": [],
    }


def test_security_serializer_encodes_finding_severities_as_lowercase_strings():
    data = Security(
        configured=True,
        people=[
            Person(
                name="TEST-PERSON-1",
                breach=Breach(None, None, None, None, None),
                controls=[],
                devices=[
                    DeviceSecurity(
                        name="TEST-HOST",
                        status="attention",
                        worst="critical",
                        findings=[
                            Finding(Severity.CRITICAL, "vulnerability", "2 critical vulns", None),
                            Finding(Severity.HIGH, "offline", "Offline", None),
                            Finding(Severity.MEDIUM, "updates", "1 other update missing", None),
                            Finding(Severity.LOW, "reboot", "Reboot required", None),
                        ],
                        unknown=["TEST-SOURCE-A did not report other updates"],
                    )
                ],
                crypto_accounts=[],
            )
        ],
        incidents=[],
    )
    device = api.security(data)["people"][0]["devices"][0]
    assert device["status"] == "attention"
    assert device["worst"] == "critical"
    assert [finding["severity"] for finding in device["findings"]] == [
        "critical",
        "high",
        "medium",
        "low",
    ]
    assert device["unknown"] == ["TEST-SOURCE-A did not report other updates"]


def test_a_workload_reading_exposes_digest_and_parent_only():
    workload = obs(
        "TEST-WEB",
        ref="TEST-POD-UID-0001:app",
        kind=Kind.WORKLOAD,
        detail="container app in namespace test",
        image_digest="sha256:" + "a1b2c3d4" * 8,
        parent_ref="TEST-RS-UID-0001",
        parent_name="web",
        online=False,
        updates_critical=None,
        updates_other=None,
        vulns_critical=None,
        vulns_other=None,
        reboot_required=None,
        link=None,
    )
    devices = client([ok_record(workload)]).get("/api/v1/devices", headers=HEADERS).json()
    reading = devices["devices"][0]["readings"][0]
    assert reading["kind"] == "workload"
    assert reading["image_digest"] == "sha256:" + "a1b2c3d4" * 8
    assert reading["parent_ref"] == "TEST-RS-UID-0001"
    assert reading["parent_name"] == "web"
    assert reading["updates_critical"] is None
    assert reading["vulns_critical"] is None
    assert devices["devices"][0]["status"] == "attention"


def test_a_computer_reading_leaves_workload_fields_null():
    response = client([ok_record(obs("TEST-HOST"))]).get("/api/v1/devices", headers=HEADERS)
    reading = response.json()["devices"][0]["readings"][0]
    assert reading["image_digest"] is None
    assert reading["parent_ref"] is None
    assert reading["parent_name"] is None
