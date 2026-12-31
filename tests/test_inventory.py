import re
from datetime import UTC, datetime, timedelta
from itertools import permutations

import pytest

from fixtures import mac
from keep.inventory import (
    Device,
    JoinConflict,
    JoinKey,
    Severity,
    build,
    relative_age,
    relative_age_valid_until,
)
from keep.model import Kind, Observation, SourceRecord, SourceState

NOW = datetime(2026, 1, 2, tzinfo=UTC)


def computer(name="host-1", **over):
    fields = dict(
        source="Action1",
        ref=name,
        observed_at=NOW,
        kind=Kind.COMPUTER,
        name=name,
        online=True,
        updates_critical=0,
        updates_other=0,
        vulns_critical=0,
        vulns_other=0,
        reboot_required=False,
    )
    fields.update(over)
    return Observation(**fields)


def network(name="switch-1", **over):
    fields = dict(
        source="UniFi",
        ref=name,
        observed_at=NOW,
        kind=Kind.NETWORK_DEVICE,
        name=name,
        online=True,
        firmware_pending=False,
    )
    fields.update(over)
    return Observation(**fields)


def client(address, name="client-1"):
    return Observation(
        source="UniFi",
        ref=mac,
        observed_at=NOW,
        kind=Kind.CLIENT,
        name=name,
        macs=(address,),
        online=True,
    )


def record(name, *observations, state=SourceState.OK, reason=None):
    return SourceRecord(name=name, state=state, reason=reason, observations=list(observations))


def test_a_fully_read_clean_device_is_healthy():
    view = build([record("Action1", computer()), record("UniFi", network())], NOW)
    assert [d.name for d in view.healthy] == ["host-1", "switch-1"]
    assert not view.attention and not view.unknown


def test_unknown_counts_are_never_healthy():
    view = build([record("Action1", computer(updates_critical=None, vulns_other=None))], NOW)
    assert not view.healthy
    assert len(view.unknown) == 1
    assert "did not report critical updates" in view.unknown[0].gaps[0]


def test_a_failed_source_makes_its_clean_devices_unknown():
    failed = record("Action1", computer(), state=SourceState.FAILED, reason="timed out")
    view = build([failed], NOW)
    assert not view.healthy
    assert "stale: timed out" in view.unknown[0].gaps[0]


def test_a_finding_from_a_stale_reading_stays_visible():
    failed = record("Action1", computer(vulns_critical=2), state=SourceState.FAILED, reason="x")
    view = build([failed], NOW)
    assert view.attention[0].gaps


def test_every_finding_from_a_failed_reading_carries_stale():
    # Ticket #108: a finding is confirmed only when its source read OK. The view
    # must carry the provenance itself - a failed read's vulnerability, offline
    # or reboot finding may stay visible, but never as a confirmed fact.
    failed = record(
        "Action1",
        computer(vulns_critical=2, reboot_required=True),
        computer("host-2", online=False, last_seen=NOW),
        state=SourceState.FAILED,
        reason="timed out",
    )
    view = build([failed], NOW)
    for device in view.attention:
        assert device.findings
        assert all(finding.stale for finding in device.findings)
    ok_view = build([record("Action1", computer(vulns_critical=2))], NOW)
    assert ok_view.attention[0].findings
    assert not any(finding.stale for finding in ok_view.attention[0].findings)


def test_worst_comes_first():
    view = build(
        [
            record(
                "Action1",
                computer("a-low", reboot_required=True),
                computer("b-offline", online=False, last_seen=NOW - timedelta(days=9)),
                computer("c-few", vulns_critical=1),
                computer("d-many", vulns_critical=40),
            )
        ],
        NOW,
    )
    assert [d.name for d in view.attention] == ["d-many", "c-few", "b-offline", "a-low"]
    assert view.attention[0].worst is Severity.CRITICAL
    assert "9 days ago" in view.attention[2].findings[0].summary


def test_a_pending_firmware_update_is_a_finding():
    view = build([record("UniFi", network(firmware_pending=True, firmware_target="9.9.9"))], NOW)
    assert "9.9.9" in view.attention[0].findings[0].summary


def test_records_join_by_mac_and_the_hostname_is_ignored():
    shared = mac(0x01)
    view = build(
        [
            record("Action1", computer("host-1", macs=(shared,))),
            record("UniFi", client(shared, "other-name")),
        ],
        NOW,
    )
    assert len(view.healthy) == 1
    assert view.healthy[0].sources == ["Action1", "UniFi"]
    assert view.healthy[0].name == "host-1"
    assert not view.clients


def test_the_same_hostname_does_not_join():
    view = build([record("Action1", computer("same")), record("UniFi", network("same"))], NOW)
    assert len(view.healthy) == 2


def test_a_serial_outranks_a_shared_mac():
    shared = mac(0x01)
    view = build(
        [
            record(
                "Action1",
                computer("a", serial="TEST-SERIAL-0001", macs=(shared,)),
                computer("b", serial="TEST-SERIAL-0002", macs=(shared,)),
            )
        ],
        NOW,
    )
    assert len(view.healthy) == 2


def test_a_serial_joins_across_different_macs():
    view = build(
        [
            record("Action1", computer("a", serial="TEST-SERIAL-0001", macs=(mac(0x01),))),
            record("UniFi", network("b", serial="TEST-SERIAL-0001", macs=(mac(0x02),))),
        ],
        NOW,
    )
    assert len(view.healthy) == 1


def test_machine_id_outranks_a_shared_mac():
    shared = mac(0x01)
    view = build(
        [
            record(
                "Action1",
                computer("a", machine_id="TEST-MACHINE-0001", macs=(shared,)),
                computer("b", machine_id="TEST-MACHINE-0002", macs=(shared,)),
            )
        ],
        NOW,
    )
    assert len(view.healthy) == 2


def test_a_serial_joins_across_different_machine_ids():
    view = build(
        [
            record(
                "Action1",
                computer("a", serial="TEST-SERIAL-0001", machine_id="TEST-MACHINE-0001"),
            ),
            record(
                "UniFi",
                network("b", serial="TEST-SERIAL-0001", machine_id="TEST-MACHINE-0002"),
            ),
        ],
        NOW,
    )
    assert len(view.healthy) == 1
    assert view.healthy[0].sources == ["Action1", "UniFi"]


def test_join_keys_ignore_case_and_whitespace():
    upper_mac = mac(0x05).upper()
    lower_mac = f"  {mac(0x05)}  "
    serial_obs = computer("a", serial="  TEST-SERIAL-0001 ")
    serial_peer = network("b", serial="test-serial-0001")
    machine_obs = computer("c", machine_id="TEST-MACHINE-0001")
    machine_peer = network("d", machine_id="  test-machine-0001 ")
    mac_obs = computer("e", macs=(upper_mac,))
    mac_peer = client(lower_mac, "client-e")

    view = build(
        [
            record("Action1", serial_obs, machine_obs, mac_obs),
            record("UniFi", serial_peer, machine_peer, mac_peer),
        ],
        NOW,
    )
    assert len(view.healthy) == 3
    assert not view.clients
    assert serial_obs.serial == "  TEST-SERIAL-0001 "
    assert machine_peer.machine_id == "  test-machine-0001 "
    assert mac_obs.macs == (upper_mac,)
    assert mac_peer.macs == (lower_mac,)


def test_blank_join_keys_do_not_join_or_conflict():
    view = build(
        [
            record("Action1", computer("a", serial="  ", machine_id="  ", macs=(" ",))),
            record("UniFi", network("b", serial="  ", machine_id="  ", macs=(" ",))),
        ],
        NOW,
    )
    assert len(view.healthy) == 2


def test_an_unjoined_client_is_never_called_healthy():
    view = build([record("UniFi", client(mac(0x30)))], NOW)
    assert len(view.clients) == 1 and not view.healthy


def test_no_data_gives_an_empty_view():
    view = build([record("Action1", state=SourceState.NOT_CONFIGURED)], NOW)
    assert not (view.attention or view.unknown or view.healthy or view.clients)


def test_representative_name_is_deterministic_across_kind_and_source_permutations():
    shared_mac = mac(0x10)
    records = [
        record(
            "UniFi",
            network(
                "switch-core",
                serial="TEST-SERIAL-0010",
                macs=(shared_mac,),
                detail="Switch 1.0",
            ),
            client(shared_mac, "client-alias"),
        ),
        record(
            "Action1",
            computer(
                "host-primary",
                serial="TEST-SERIAL-0010",
                detail="Linux 6.1",
            ),
        ),
    ]

    for ordered_records in permutations(records):
        view = build(ordered_records, NOW)
        assert len(view.healthy) == 1
        device = view.healthy[0]
        assert device.name == "host-primary"
        assert device.detail == "Linux 6.1, Switch 1.0"
        assert [(o.kind, o.source, o.name) for o in device.observations] == [
            (Kind.COMPUTER, "Action1", "host-primary"),
            (Kind.NETWORK_DEVICE, "UniFi", "switch-core"),
            (Kind.CLIENT, "UniFi", "client-alias"),
        ]


def test_representative_name_breaks_same_kind_ties_by_source_order():
    shared = mac(0x11)
    proxmox_obs = computer(
        "alpha-vm",
        source="Proxmox",
        macs=(shared,),
        detail="qemu on pve-1.example.com",
        updates_critical=None,
    )
    action1_obs = computer(
        "zebra-host",
        source="Action1",
        macs=(shared,),
        detail="Ubuntu 24.04",
        updates_other=None,
    )
    records = [record("Proxmox", proxmox_obs), record("Action1", action1_obs)]

    for ordered_records in permutations(records):
        view = build(ordered_records, NOW)
        assert len(view.unknown) == 1
        device = view.unknown[0]
        assert device.name == "zebra-host"
        assert device.detail == "Ubuntu 24.04, qemu on pve-1.example.com"
        assert device.gaps == [
            "Action1 did not report other updates",
            "Proxmox did not report critical updates",
        ]


def test_representative_name_breaks_same_source_ties_deterministically():
    shared = mac(0x12)
    obs_b = computer("host-b", macs=(shared,))
    obs_a_lower = computer("host-a", macs=(shared,))
    obs_a_upper = computer("Host-A", macs=(shared,))

    for ordered_obs in permutations((obs_b, obs_a_lower, obs_a_upper)):
        view = build([record("Action1", *ordered_obs)], NOW)
        assert len(view.healthy) == 1
        assert view.healthy[0].name == "Host-A"


def test_non_blank_name_outranks_blank_name_regardless_of_kind_or_order():
    shared = mac(0x13)
    blank_computer = computer("   ", macs=(shared,))
    named_client = client(shared, "  laptop-1  ")

    for ordered_records in permutations(
        [record("Action1", blank_computer), record("UniFi", named_client)]
    ):
        view = build(ordered_records, NOW)
        assert len(view.healthy) == 1
        assert view.healthy[0].name == "laptop-1"
        assert blank_computer.name == "   "
        assert named_client.name == "  laptop-1  "


def test_mac_join_keys_normalize_hyphens_and_ignore_invalid_or_multicast_macs():
    hyphen_mac = mac(0x06).replace(":", "-").upper()
    colon_mac = mac(0x06)
    view = build(
        [
            record(
                "Action1",
                computer("host-hyphen", macs=(hyphen_mac,)),
                computer("host-zero-a", macs=("00:00:00:00:00:00",)),
                # RFC 7042 section 2.1.2 multicast documentation range (01:00:5E:90:10:00-FF);
                # multicast MACs cannot use unicast 00:00:5E:00:53:xx.
                computer("host-mcast-a", macs=("01:00:5e:90:10:01",)),
            ),
            record(
                "UniFi",
                client(colon_mac, "client-colon"),
                network("switch-zero-b", macs=("00-00-00-00-00-00",)),
                # RFC 7042 section 2.1.2 multicast documentation range (01:00:5E:90:10:00-FF),
                # hyphen-formatted variant; multicast MACs cannot use unicast 00:00:5E:00:53:xx.
                network("switch-mcast-b", macs=("01-00-5E-90-10-01",)),
            ),
        ],
        NOW,
    )
    assert [d.name for d in view.healthy] == [
        "host-hyphen",
        "host-mcast-a",
        "host-zero-a",
        "switch-mcast-b",
        "switch-zero-b",
    ]
    assert view.healthy[0].sources == ["Action1", "UniFi"]
    assert not view.clients


@pytest.mark.parametrize(
    ("last_seen", "expected_summary"),
    [
        (NOW + timedelta(seconds=45), "Offline, last seen just now"),
        (NOW - timedelta(seconds=30), "Offline, last seen just now"),
        (NOW - timedelta(seconds=90), "Offline, last seen 1 minute ago"),
        (NOW - timedelta(minutes=15), "Offline, last seen 15 minutes ago"),
        (NOW - timedelta(seconds=5400), "Offline, last seen 1 hour ago"),
        (NOW - timedelta(hours=5), "Offline, last seen 5 hours ago"),
        (NOW - timedelta(seconds=129600), "Offline, last seen 1 day ago"),
        (NOW - timedelta(days=3), "Offline, last seen 3 days ago"),
    ],
)
def test_offline_finding_formats_sub_day_and_day_ages(last_seen, expected_summary):
    obs = computer(
        "TEST-OFFLINE-HOST",
        source="TEST-SOURCE-A",
        online=False,
        last_seen=last_seen,
    )
    view = build([record("TEST-SOURCE-A", obs)], NOW)
    assert len(view.attention) == 1
    assert view.attention[0].findings[0].summary == expected_summary


def _offline_severity(*readings, last_seen):
    """The severity of the offline finding of one machine, told by (source, more fields)."""
    records = [
        record(
            source,
            computer(
                "TEST-MACHINE",
                source=source,
                serial="TEST-SERIAL-SLEEPS",
                online=False,
                last_seen=last_seen,
                **more,
            ),
        )
        for source, more in readings
    ]
    [device] = build(records, NOW).attention
    return {f.severity for f in device.findings if f.kind == "offline"}


@pytest.mark.parametrize(
    "readings",
    [
        [("Action1", {"detail": "Windows 11 (24H2)", "os_family": "windows"})],
        [("Action1", {"detail": "macOS 15.2"})],
        [("Tailscale", {"detail": "iOS / 1.90.1"})],
        [("Tailscale", {"detail": "android / 1.90.1"})],
        [
            ("Action1", {"detail": "Windows 11 (24H2)", "os_family": "windows"}),
            ("Tailscale", {"detail": "windows / 1.90.1"}),
        ],
    ],
)
def test_a_personal_machine_that_is_off_counts_after_a_week_not_after_hours(readings):
    for age in (timedelta(hours=2), timedelta(days=6, hours=23)):
        assert _offline_severity(*readings, last_seen=NOW - age) == {Severity.LOW}
    for age in (timedelta(days=7), timedelta(days=40)):
        assert _offline_severity(*readings, last_seen=NOW - age) == {Severity.HIGH}


@pytest.mark.parametrize(
    "readings",
    [
        [("Action1", {"detail": "Windows Server 2025", "os_family": "windows"})],
        [
            (
                "Action1",
                {"detail": "Windows", "os_family": "windows", "os_edition": "Server Standard"},
            )
        ],
        [("Tailscale", {"detail": "linux / ubuntu noble / 1.90.1"})],
        [("Tailscale", {"detail": None})],
        [("Kubernetes", {"detail": "Windows 11"})],
        [("Proxmox", {"detail": "Windows 11"})],
        [("Beszel", {"detail": "macOS 15.2"})],
        [
            ("Tailscale", {"detail": "macOS / 1.90.1"}),
            ("Beszel", {"detail": "macOS 15.2"}),
        ],
    ],
)
def test_a_server_or_an_unknown_machine_that_is_off_counts_at_once(readings):
    assert _offline_severity(*readings, last_seen=NOW - timedelta(minutes=10)) == {Severity.HIGH}


def test_a_client_that_only_the_network_knows_is_personal_too():
    def severity(age):
        away = Observation(
            source="UniFi",
            ref="TEST-CLIENT",
            observed_at=NOW,
            kind=Kind.CLIENT,
            name="TEST-PHONE",
            macs=(mac(0x31),),
            online=False,
            last_seen=NOW - age,
        )
        view = build([record("UniFi", away)], NOW)
        [device] = [*view.attention, *view.clients]
        return [f.severity for f in device.findings if f.kind == "offline"]

    assert severity(timedelta(hours=2)) == [Severity.LOW]
    assert severity(timedelta(days=8)) == [Severity.HIGH]


def _gone_client(address, age, name=None, **more):
    """The offline finding of a client the network knows, gone for `age`."""
    away = Observation(
        source="UniFi",
        ref=address,
        observed_at=NOW,
        kind=Kind.CLIENT,
        name=name or address,
        macs=(address,),
        online=False,
        last_seen=None if age is None else NOW - age,
        **more,
    )
    view = build([record("UniFi", away)], NOW)
    [device] = [*view.attention, *view.clients]
    [offline] = [f for f in device.findings if f.kind == "offline"]
    return offline


FACTORY_ADDRESS = mac(0x31)
PRIVATE_ADDRESS = "02" + FACTORY_ADDRESS[2:]  # the bit that says "made up"


@pytest.mark.parametrize("name", [None, "TEST-PHONE"])
def test_a_client_with_a_made_up_address_never_counts_for_being_gone(name):
    for age in (timedelta(hours=2), timedelta(days=7), timedelta(days=400), None):
        assert _gone_client(PRIVATE_ADDRESS, age, name).severity is Severity.LOW


def test_a_nameless_client_with_its_makers_address_counts_after_a_week():
    assert _gone_client(FACTORY_ADDRESS, timedelta(days=6)).severity is Severity.LOW
    assert _gone_client(FACTORY_ADDRESS, timedelta(days=7)).severity is Severity.HIGH


@pytest.mark.parametrize(
    ("detail", "said"),
    [("wired", "(wired, no name in the router)"), (None, "(no name in the router)")],
)
def test_a_nameless_client_says_what_is_known_of_it(detail, said):
    offline = _gone_client(FACTORY_ADDRESS, timedelta(days=8), detail=detail)
    assert offline.summary == f"Offline, last seen 8 days ago {said}"


def test_a_named_client_says_nothing_of_a_name():
    offline = _gone_client(FACTORY_ADDRESS, timedelta(days=8), "TEST-CAM", detail="wired")
    assert offline.summary == "Offline, last seen 8 days ago"


def test_a_personal_machine_nobody_can_date_counts_at_once():
    assert _offline_severity(("Action1", {"detail": "Windows 11"}), last_seen=None) == {
        Severity.HIGH
    }


def test_joined_device_detail_combines_distinct_non_empty_details_in_order():
    shared = mac(0x20)
    obs_a = computer(
        "TEST-JOINED-HOST",
        source="TEST-SOURCE-A",
        macs=(shared,),
        detail="  OS 14  ",
    )
    obs_b = Observation(
        source="TEST-SOURCE-B",
        ref="b-1",
        observed_at=NOW,
        kind=Kind.NETWORK_DEVICE,
        name="TEST-JOINED-NET",
        macs=(shared,),
        detail="wired",
        online=True,
        firmware_pending=False,
    )
    obs_b_dup = Observation(
        source="TEST-SOURCE-B",
        ref="b-2",
        observed_at=NOW,
        kind=Kind.CLIENT,
        name="TEST-JOINED-CLIENT",
        macs=(shared,),
        detail="OS 14",
        online=True,
    )
    obs_c_blank = Observation(
        source="TEST-SOURCE-C",
        ref="c-1",
        observed_at=NOW,
        kind=Kind.CLIENT,
        name="TEST-JOINED-BLANK",
        macs=(shared,),
        detail="   ",
        online=True,
    )
    view = build(
        [
            record("TEST-SOURCE-A", obs_a),
            record("TEST-SOURCE-B", obs_b, obs_b_dup),
            record("TEST-SOURCE-C", obs_c_blank),
        ],
        NOW,
    )
    assert len(view.healthy) == 1
    assert view.healthy[0].detail == "OS 14, wired"


def test_device_detail_returns_none_when_all_details_are_empty_or_whitespace():
    device = Device(
        name="TEST-EMPTY-DETAIL",
        kinds={Kind.COMPUTER},
        observations=[
            computer("TEST-EMPTY-DETAIL", source="TEST-SOURCE-A", detail=None),
            computer("TEST-EMPTY-DETAIL", source="TEST-SOURCE-B", detail=""),
            computer("TEST-EMPTY-DETAIL", source="TEST-SOURCE-C", detail="  \t\n "),
        ],
    )
    assert device.detail is None


@pytest.mark.parametrize(
    ("moment", "expected_delta"),
    [
        (NOW + timedelta(seconds=30), timedelta(seconds=90)),
        (NOW - timedelta(seconds=30), timedelta(seconds=90)),
        (NOW - timedelta(seconds=90), timedelta(seconds=120)),
        (NOW - timedelta(seconds=5399), timedelta(seconds=5400)),
        (NOW - timedelta(seconds=5400), timedelta(seconds=7200)),
        (NOW - timedelta(seconds=129599), timedelta(seconds=129600)),
        (NOW - timedelta(seconds=129600), timedelta(days=2)),
    ],
)
def test_relative_age_valid_until_matches_exact_text_rollover(moment, expected_delta):
    valid_until = relative_age_valid_until(moment, NOW)
    current = relative_age(moment, NOW)
    assert valid_until == moment + expected_delta
    assert relative_age(moment, valid_until - timedelta(microseconds=1)) == current
    assert relative_age(moment, valid_until) != current


def test_updates_and_other_vulnerability_findings_sort_by_severity_and_keep_link():
    link = "https://console.example.com/endpoints/TEST-EP-0001"
    view = build(
        [
            record(
                "Action1",
                computer(
                    "host-findings",
                    updates_critical=2,
                    updates_other=5,
                    vulns_other=3,
                    reboot_required=True,
                    link=link,
                ),
            )
        ],
        NOW,
    )
    assert len(view.attention) == 1
    device = view.attention[0]
    assert device.worst is Severity.HIGH
    assert [(f.severity, f.kind, f.summary, f.link) for f in device.findings] == [
        (Severity.HIGH, "updates", "2 critical updates missing", link),
        (Severity.MEDIUM, "updates", "5 other updates missing", link),
        (Severity.MEDIUM, "vulnerability", "3 other vulnerabilities", link),
        (Severity.LOW, "reboot", "Reboot required", link),
    ]


def test_offline_finding_without_last_seen_omits_suffix():
    view = build(
        [record("Action1", computer("host-never", online=False, last_seen=None))],
        NOW,
    )
    assert len(view.attention) == 1
    assert view.attention[0].findings[0].summary == "Offline"


def test_pending_firmware_without_target_omits_version_suffix():
    view = build(
        [record("UniFi", network("ap-1", firmware_pending=True, firmware_target=None))],
        NOW,
    )
    assert len(view.attention) == 1
    finding = view.attention[0].findings[0]
    assert finding.severity is Severity.MEDIUM
    assert finding.kind == "firmware"
    assert finding.summary == "Firmware update available"


def test_missing_online_and_network_firmware_state_are_reported_as_gaps():
    view = build(
        [
            record("Action1", computer("host-no-online", online=None)),
            record("UniFi", network("switch-no-fw", firmware_pending=None)),
        ],
        NOW,
    )
    assert not view.healthy
    gaps_by_name = {d.name: d.gaps for d in view.unknown}
    assert gaps_by_name == {
        "host-no-online": ["Action1 did not report online state"],
        "switch-no-fw": ["UniFi did not report firmware state"],
    }


def test_computer_missing_all_optional_signals_reports_every_gap():
    view = build(
        [
            record(
                "Action1",
                computer(
                    "host-blank",
                    online=None,
                    updates_critical=None,
                    updates_other=None,
                    vulns_critical=None,
                    vulns_other=None,
                    reboot_required=None,
                ),
            )
        ],
        NOW,
    )
    assert len(view.unknown) == 1
    assert view.unknown[0].gaps == [
        "Action1 did not report online state",
        "Action1 did not report critical updates",
        "Action1 did not report other updates",
        "Action1 did not report critical vulnerabilities",
        "Action1 did not report other vulnerabilities",
        "Action1 did not report reboot state",
    ]


def test_stale_source_without_reason_uses_not_read_fallback():
    pending = record("Action1", computer("host-pending"), state=SourceState.PENDING, reason=None)
    view = build([pending], NOW)
    assert len(view.unknown) == 1
    assert view.unknown[0].gaps == ["Action1 reading is stale: not read"]


def test_unjoined_client_stays_in_clients_bucket_even_with_finding_or_gap():
    offline_client = Observation(
        source="UniFi",
        ref="client-offline",
        observed_at=NOW,
        kind=Kind.CLIENT,
        name="phone-1",
        macs=(mac(0x31),),
        online=False,
    )
    unknown_client = Observation(
        source="UniFi",
        ref="client-unknown",
        observed_at=NOW,
        kind=Kind.CLIENT,
        name="tablet-1",
        macs=(mac(0x32),),
        online=None,
    )
    view = build([record("UniFi", offline_client, unknown_client)], NOW)
    assert not view.attention and not view.unknown and not view.healthy
    by_name = {d.name: d for d in view.clients}
    assert list(by_name) == ["phone-1", "tablet-1"]
    assert by_name["phone-1"].findings[0].summary == "Offline"
    assert by_name["tablet-1"].gaps == ["UniFi did not report online state"]


def test_a_serial_outranks_a_shared_machine_id():
    view = build(
        [
            record(
                "Action1",
                computer("a", serial="TEST-SERIAL-0001", machine_id="TEST-MACHINE-0001"),
                computer("b", serial="TEST-SERIAL-0002", machine_id="TEST-MACHINE-0001"),
            )
        ],
        NOW,
    )
    assert len(view.healthy) == 2


def test_transitive_mac_join_respects_serial_conflict():
    mac_a, mac_b = mac(0x21), mac(0x22)
    obs_a = computer("a", serial="TEST-SERIAL-0001", macs=(mac_a,))
    obs_bridge = network("bridge", macs=(mac_a, mac_b))
    obs_c = computer("c", serial="TEST-SERIAL-0002", macs=(mac_b,))

    view = build([record("Action1", obs_a, obs_c), record("UniFi", obs_bridge)], NOW)
    assert len(view.healthy) == 2
    by_name = {d.name: d for d in view.healthy}
    assert sorted(o.name for o in by_name["a"].observations) == ["a", "bridge"]
    assert [o.name for o in by_name["c"].observations] == ["c"]


def test_multi_mac_observation_joins_multiple_peers_and_ignores_blank_macs():
    mac_a, mac_b = mac(0x23), mac(0x24)
    host = computer("host-multi", macs=("  ", mac_a, mac_b))
    peer_a = client(mac_a, "peer-a")
    peer_b = client(mac_b, "peer-b")

    view = build([record("Action1", host), record("UniFi", peer_a, peer_b)], NOW)
    assert len(view.healthy) == 1
    assert not view.clients
    assert view.healthy[0].sources == ["Action1", "UniFi"]
    assert len(view.healthy[0].observations) == 3


def test_detail_falls_back_to_next_observation_and_worst_defaults_to_low():
    shared = mac(0x25)
    view = build(
        [
            record("Action1", computer("host-1", macs=(shared,), detail=None)),
            record("UniFi", network("switch-1", macs=(shared,), detail="Switch 2.0")),
            record("Action1", computer("host-no-detail", detail=None)),
        ],
        NOW,
    )
    by_name = {d.name: d for d in view.healthy}
    assert by_name["host-1"].detail == "Switch 2.0"
    assert by_name["host-1"].worst is Severity.LOW
    assert by_name["host-no-detail"].detail is None


def test_all_blank_names_preserve_raw_name_and_tie_break_by_ref_and_detail():
    shared = mac(0x26)
    obs_2 = computer("   ", ref="ref-2", macs=(shared,), detail="Detail B")
    obs_1 = computer("   ", ref="ref-1", macs=(shared,), detail="Detail A")

    for ordered in permutations((obs_2, obs_1)):
        view = build([record("Action1", *ordered)], NOW)
        assert len(view.healthy) == 1
        device = view.healthy[0]
        assert device.name == "   "
        assert [o.ref for o in device.observations] == ["ref-1", "ref-2"]
        assert device.detail == "Detail A, Detail B"


def test_sort_key_sums_critical_vulns_across_joined_observations_and_accepts_generator():
    shared = mac(0x27)
    records = (
        r
        for r in [
            record(
                "Action1",
                computer("Beta", serial="TEST-SERIAL-0020", vulns_critical=2),
                computer("alpha", vulns_critical=3),
                computer("gamma", vulns_critical=3),
            ),
            record(
                "Proxmox",
                computer(
                    "beta-node",
                    source="Proxmox",
                    serial="TEST-SERIAL-0020",
                    macs=(shared,),
                    vulns_critical=2,
                ),
            ),
        ]
    )
    view = build(records, NOW)
    assert [d.name for d in view.attention] == ["Beta", "alpha", "gamma"]


def test_transitive_serial_conflict_via_machine_id_and_mac_blocks_merge():
    # RFC 7042 section 2.1.2 unicast documentation MAC (00:00:5E:00:53:00-FF).
    shared_mac = "00:00:5e:00:53:40"
    obs_no_serial = computer("bridge-host", machine_id="TEST-MACHINE-0040", macs=(shared_mac,))
    obs_serial_a = computer(
        "host-s1",
        source="Proxmox",
        serial="TEST-SERIAL-0040",
        machine_id="TEST-MACHINE-0040",
    )
    obs_serial_b = computer("host-s2", serial="TEST-SERIAL-0041", macs=(shared_mac,))

    for ordered in (
        [obs_no_serial, obs_serial_a, obs_serial_b],
        [obs_serial_a, obs_no_serial, obs_serial_b],
    ):
        view = build(
            [
                record("Action1", *[o for o in ordered if o.source == "Action1"]),
                record("Proxmox", *[o for o in ordered if o.source == "Proxmox"]),
            ],
            NOW,
        )
        assert len(view.healthy) == 2
        by_name = {d.name: d for d in view.healthy}
        assert sorted(o.name for o in by_name["bridge-host"].observations) == [
            "bridge-host",
            "host-s1",
        ]
        assert [o.name for o in by_name["host-s2"].observations] == ["host-s2"]


def test_serial_join_merges_multiple_machine_ids_and_enforces_mac_conflict():
    # RFC 7042 section 2.1.2 unicast documentation MACs (00:00:5E:00:53:00-FF).
    mac_a, mac_b = "00:00:5e:00:53:41", "00:00:5e:00:53:42"
    obs_1 = computer(
        "host-1",
        serial="TEST-SERIAL-0050",
        machine_id="TEST-MACHINE-0050",
        macs=(mac_a, mac_b),
    )
    obs_2 = computer(
        "host-2",
        source="Proxmox",
        serial="TEST-SERIAL-0050",
        machine_id="TEST-MACHINE-0051",
    )
    obs_matching_mid = computer(
        "host-match",
        source="Tailscale",
        machine_id="TEST-MACHINE-0051",
        macs=(mac_a,),
    )
    obs_conflicting_mid = computer(
        "host-conflict",
        source="Tailscale",
        machine_id="TEST-MACHINE-0052",
        macs=(mac_b,),
    )

    view = build(
        [
            record("Action1", obs_1),
            record("Proxmox", obs_2),
            record("Tailscale", obs_matching_mid, obs_conflicting_mid),
        ],
        NOW,
    )
    assert len(view.healthy) == 2
    by_name = {d.name: d for d in view.healthy}
    assert sorted(o.name for o in by_name["host-1"].observations) == [
        "host-1",
        "host-2",
        "host-match",
    ]
    assert [o.name for o in by_name["host-conflict"].observations] == ["host-conflict"]


def test_join_precedence_serial_then_machine_id_then_macs():
    # RFC 7042 section 2.1.2 unicast documentation MACs (00:00:5E:00:53:00-FF).
    mac_unique = "00:00:5e:00:53:47"
    mac_shared = "00:00:5e:00:53:43"
    obs_serial_1 = computer("host-a", serial="TEST-SERIAL-0060", machine_id="TEST-MACHINE-0060")
    obs_serial_2 = computer(
        "host-b",
        source="Proxmox",
        serial="TEST-SERIAL-0060",
        machine_id="TEST-MACHINE-0061",
    )
    obs_mid_peer = computer(
        "host-c",
        source="Tailscale",
        machine_id="TEST-MACHINE-0061",
        macs=(mac_unique, mac_shared),
    )
    obs_mac_client = client(mac_unique, "client-alias")
    obs_mac_conflict = computer(
        "host-other",
        source="Other",
        serial="TEST-SERIAL-0061",
        macs=(mac_shared,),
    )

    view = build(
        [
            record("Action1", obs_serial_1),
            record("Proxmox", obs_serial_2),
            record("Tailscale", obs_mid_peer),
            record("UniFi", obs_mac_client),
            record("Other", obs_mac_conflict),
        ],
        NOW,
    )
    assert not view.clients
    assert len(view.healthy) == 2
    by_name = {d.name: d for d in view.healthy}
    assert sorted(o.name for o in by_name["host-a"].observations) == [
        "client-alias",
        "host-a",
        "host-b",
        "host-c",
    ]
    assert [o.name for o in by_name["host-other"].observations] == ["host-other"]


def test_all_client_vs_mixed_kind_group_name_selection_and_bucketing():
    # RFC 7042 section 2.1.2 unicast documentation MACs (00:00:5E:00:53:00-FF).
    mac_clients = "00:00:5e:00:53:44"
    mac_mixed = "00:00:5e:00:53:45"
    client_z = client(mac_clients, "zebra-client")
    client_a = Observation(
        source="UniFi",
        ref="client-a",
        observed_at=NOW,
        kind=Kind.CLIENT,
        name="alpha-client",
        macs=(mac_clients,),
        online=True,
    )
    mixed_client = client(mac_mixed, "aaa-client")
    mixed_host = computer("zzz-host", macs=(mac_mixed,))

    view = build(
        [
            record("UniFi", client_z, client_a, mixed_client),
            record("Action1", mixed_host),
        ],
        NOW,
    )
    assert [d.name for d in view.clients] == ["alpha-client"]
    assert len(view.clients[0].observations) == 2
    assert [d.name for d in view.healthy] == ["zzz-host"]
    assert len(view.healthy[0].observations) == 2


def test_multi_finding_device_worst_and_sort_key_ordering():
    # RFC 7042 section 2.1.2 unicast documentation MAC (00:00:5E:00:53:00-FF).
    shared = "00:00:5e:00:53:46"
    single_critical = computer(
        "single-crit",
        vulns_critical=2,
        updates_critical=1,
        reboot_required=True,
    )
    joined_a = computer(
        "joined-crit",
        macs=(shared,),
        vulns_critical=2,
        vulns_other=4,
    )
    joined_b = computer(
        "joined-crit-peer",
        source="Proxmox",
        macs=(shared,),
        vulns_critical=3,
        reboot_required=True,
    )
    single_high = computer(
        "single-high",
        updates_critical=5,
        updates_other=2,
        reboot_required=True,
    )

    view = build(
        [
            record("Action1", single_high, single_critical, joined_a),
            record("Proxmox", joined_b),
        ],
        NOW,
    )
    assert [d.name for d in view.attention] == ["joined-crit", "single-crit", "single-high"]
    assert [d.worst for d in view.attention] == [
        Severity.CRITICAL,
        Severity.CRITICAL,
        Severity.HIGH,
    ]
    assert [d.sort_key for d in view.attention] == [
        (-int(Severity.CRITICAL), -5, "joined-crit"),
        (-int(Severity.CRITICAL), -2, "single-crit"),
        (-int(Severity.HIGH), 0, "single-high"),
    ]


def _synthetic_client(address: str, name: str, ref: str = "TEST-CLIENT-0001") -> Observation:
    return Observation(
        source="TEST-SOURCE-NET",
        ref=ref,
        observed_at=NOW,
        kind=Kind.CLIENT,
        name=name,
        macs=(address,),
        online=True,
    )


@pytest.mark.parametrize("order", list(permutations(range(3))))
def test_shared_mac_quarantined_across_conflicting_serials_in_all_permutations(order):
    # RFC 7042 section 2.1.2 unicast documentation MAC (00:00:5E:00:53:00-FF).
    shared_mac = "00:00:5e:00:53:40"
    entries = [
        record(
            "TEST-SOURCE-A",
            computer(
                "host-a.example",
                source="TEST-SOURCE-A",
                serial="TEST-SERIAL-0001",
                macs=(shared_mac,),
            ),
        ),
        record(
            "TEST-SOURCE-B",
            computer(
                "host-b.example",
                source="TEST-SOURCE-B",
                serial="TEST-SERIAL-0002",
                macs=(shared_mac,),
            ),
        ),
        record("TEST-SOURCE-NET", _synthetic_client(shared_mac, "dock-client.example")),
    ]
    view = build([entries[i] for i in order], NOW)
    assert [d.name for d in view.healthy] == ["host-a.example", "host-b.example"]
    assert [d.name for d in view.clients] == ["dock-client.example"]
    assert not view.attention and not view.unknown


@pytest.mark.parametrize("order", list(permutations(range(3))))
def test_shared_mac_quarantined_across_conflicting_machine_ids_in_all_permutations(order):
    # RFC 7042 section 2.1.2 unicast documentation MAC (00:00:5E:00:53:00-FF).
    shared_mac = "00:00:5e:00:53:41"
    entries = [
        record(
            "TEST-SOURCE-A",
            computer(
                "vm-a.example",
                source="TEST-SOURCE-A",
                machine_id="TEST-MID-0001",
                macs=(shared_mac,),
            ),
        ),
        record(
            "TEST-SOURCE-B",
            computer(
                "vm-b.example",
                source="TEST-SOURCE-B",
                machine_id="TEST-MID-0002",
                macs=(shared_mac,),
            ),
        ),
        record("TEST-SOURCE-NET", _synthetic_client(shared_mac, "bridge-client.example")),
    ]
    view = build([entries[i] for i in order], NOW)
    assert [d.name for d in view.healthy] == ["vm-a.example", "vm-b.example"]
    assert [d.name for d in view.clients] == ["bridge-client.example"]
    assert not view.attention and not view.unknown


@pytest.mark.parametrize("order", [(0, 1, 2, 3), (3, 2, 1, 0), (2, 3, 0, 1)])
def test_transitive_phase1_serial_group_quarantines_shared_mac(order):
    # RFC 7042 section 2.1.2 unicast documentation MAC (00:00:5E:00:53:00-FF).
    shared_mac = "00:00:5e:00:53:42"
    entries = [
        record(
            "TEST-SOURCE-A",
            computer("host-1.example", source="TEST-SOURCE-A", serial="TEST-SERIAL-0001"),
        ),
        record(
            "TEST-SOURCE-B",
            network(
                "nic-1.example",
                source="TEST-SOURCE-B",
                serial="TEST-SERIAL-0001",
                macs=(shared_mac,),
            ),
        ),
        record(
            "TEST-SOURCE-C",
            computer(
                "host-2.example",
                source="TEST-SOURCE-C",
                serial="TEST-SERIAL-0002",
                macs=(shared_mac,),
            ),
        ),
        record("TEST-SOURCE-NET", _synthetic_client(shared_mac, "shared-client.example")),
    ]
    view = build([entries[i] for i in order], NOW)
    assert [d.name for d in view.healthy] == ["host-1.example", "host-2.example"]
    assert view.healthy[0].sources == ["TEST-SOURCE-A", "TEST-SOURCE-B"]
    assert view.healthy[1].sources == ["TEST-SOURCE-C"]
    assert [d.name for d in view.clients] == ["shared-client.example"]


@pytest.mark.parametrize("order", [(0, 1), (1, 0)])
def test_unique_mac_joins_managed_host_and_client_in_both_orders(order):
    # RFC 7042 section 2.1.2 unicast documentation MAC (00:00:5E:00:53:00-FF).
    unique_mac = "00:00:5e:00:53:43"
    entries = [
        record(
            "TEST-SOURCE-A",
            computer(
                "workstation.example",
                source="TEST-SOURCE-A",
                serial="TEST-SERIAL-0003",
                macs=(unique_mac,),
            ),
        ),
        record("TEST-SOURCE-NET", _synthetic_client(unique_mac, "client-alias.example")),
    ]
    view = build([entries[i] for i in order], NOW)
    assert [d.name for d in view.healthy] == ["workstation.example"]
    assert view.healthy[0].sources == ["TEST-SOURCE-A", "TEST-SOURCE-NET"]
    assert not view.clients


def test_serial_joined_dual_machine_id_host_still_joins_client_on_unique_mac():
    # RFC 7042 section 2.1.2 unicast documentation MAC (00:00:5E:00:53:00-FF).
    unique_mac = "00:00:5e:00:53:44"
    entries = [
        record(
            "TEST-SOURCE-A",
            computer(
                "reimaged.example",
                source="TEST-SOURCE-A",
                serial="TEST-SERIAL-0004",
                machine_id="TEST-MID-0001",
                macs=(unique_mac,),
            ),
        ),
        record(
            "TEST-SOURCE-B",
            network(
                "reimaged-net.example",
                source="TEST-SOURCE-B",
                serial="TEST-SERIAL-0004",
                machine_id="TEST-MID-0002",
                macs=(unique_mac,),
            ),
        ),
        record("TEST-SOURCE-NET", _synthetic_client(unique_mac, "reimaged-client.example")),
    ]
    view = build(entries, NOW)
    assert [d.name for d in view.healthy] == ["reimaged.example"]
    assert len(view.healthy[0].observations) == 3
    assert not view.clients


@pytest.mark.parametrize("order", list(permutations(range(3))))
def test_equal_severity_findings_sort_deterministically_across_permutations(order):
    entries = [
        record(
            "TEST-SOURCE-C",
            computer(
                "host-findings.example",
                source="TEST-SOURCE-C",
                serial="TEST-SERIAL-0005",
                vulns_other=2,
                updates_other=4,
                link="https://console.example/z",
            ),
        ),
        record(
            "TEST-SOURCE-B",
            network(
                "host-findings-net.example",
                source="TEST-SOURCE-B",
                serial="TEST-SERIAL-0005",
                firmware_pending=True,
                firmware_target="9.9.9",
                link="https://console.example/b",
            ),
        ),
        record(
            "TEST-SOURCE-A",
            computer(
                "host-findings-alt.example",
                source="TEST-SOURCE-A",
                serial="TEST-SERIAL-0005",
                updates_other=1,
                link="https://console.example/a",
            ),
        ),
    ]
    view = build([entries[i] for i in order], NOW)
    assert len(view.attention) == 1
    assert [(f.severity, f.kind, f.summary, f.link) for f in view.attention[0].findings] == [
        (
            Severity.MEDIUM,
            "firmware",
            "Firmware update available: 9.9.9",
            "https://console.example/b",
        ),
        (Severity.MEDIUM, "updates", "1 other updates missing", "https://console.example/a"),
        (Severity.MEDIUM, "updates", "4 other updates missing", "https://console.example/z"),
        (Severity.MEDIUM, "vulnerability", "2 other vulnerabilities", "https://console.example/z"),
    ]


_DEVICE_ID_RE = re.compile(r"^dev-[0-9a-f]{16}$")


def test_device_id_serial_tier_is_opaque_normalized_and_permutation_invariant():
    # RFC 7042 section 2.1.2 unicast documentation MACs (00:00:5E:00:53:00-FF).
    entries = [
        record(
            "TEST-SOURCE-A",
            computer(
                "host-a.example",
                source="TEST-SOURCE-A",
                ref="ref-a",
                serial="  TEST-SERIAL-0100 ",
                machine_id="TEST-MID-0100",
                macs=("00:00:5e:00:53:50",),
            ),
        ),
        record(
            "TEST-SOURCE-B",
            network(
                "host-b.example",
                source="TEST-SOURCE-B",
                ref="ref-b",
                serial="test-serial-0100",
                machine_id="TEST-MID-0101",
                macs=("00:00:5e:00:53:51",),
            ),
        ),
    ]
    ids = [build([entries[i] for i in order], NOW).healthy[0].id for order in ((0, 1), (1, 0))]
    assert ids[0] == ids[1]
    assert _DEVICE_ID_RE.match(ids[0])
    assert "test-serial-0100" not in ids[0].lower()


def test_device_id_serial_outranks_machine_id_and_mac():
    # RFC 7042 section 2.1.2 unicast documentation MACs (00:00:5E:00:53:00-FF).
    base = computer("host-s1.example", source="TEST-SOURCE-A", serial="TEST-SERIAL-0101")
    with_extra = computer(
        "host-s2.example",
        source="TEST-SOURCE-B",
        serial="TEST-SERIAL-0101",
        machine_id="TEST-MID-0102",
        macs=("00:00:5e:00:53:52",),
    )
    id_base = build([record("TEST-SOURCE-A", base)], NOW).healthy[0].id
    id_extra = build([record("TEST-SOURCE-B", with_extra)], NOW).healthy[0].id
    assert id_base == id_extra


def test_device_id_machine_id_tier_outranks_mac_and_is_permutation_invariant():
    # RFC 7042 section 2.1.2 unicast documentation MACs (00:00:5E:00:53:00-FF).
    entries = [
        record(
            "TEST-SOURCE-A",
            computer(
                "vm-a.example",
                source="TEST-SOURCE-A",
                ref="ref-a",
                machine_id="  TEST-MID-0110 ",
                macs=("00:00:5e:00:53:53",),
            ),
        ),
        record(
            "TEST-SOURCE-B",
            network(
                "vm-b.example",
                source="TEST-SOURCE-B",
                ref="ref-b",
                machine_id="test-mid-0110",
                macs=("00:00:5e:00:53:54",),
            ),
        ),
    ]
    ids = [build([entries[i] for i in order], NOW).healthy[0].id for order in ((0, 1), (1, 0))]
    solo_id = build([entries[0]], NOW).healthy[0].id
    assert ids[0] == ids[1] == solo_id
    assert _DEVICE_ID_RE.match(ids[0])


def test_device_id_mac_tier_is_normalized_and_permutation_invariant():
    # RFC 7042 section 2.1.2 unicast documentation MAC (00:00:5E:00:53:00-FF).
    entries = [
        record(
            "TEST-SOURCE-A",
            computer("host-m.example", source="TEST-SOURCE-A", macs=("00-00-5E-00-53-55",)),
        ),
        record(
            "TEST-SOURCE-NET",
            _synthetic_client("00:00:5e:00:53:55", "client-m.example", ref="TEST-CLIENT-0100"),
        ),
    ]
    ids = [build([entries[i] for i in order], NOW).healthy[0].id for order in ((0, 1), (1, 0))]
    assert ids[0] == ids[1]
    assert _DEVICE_ID_RE.match(ids[0])
    assert "53:55" not in ids[0]


def test_device_id_falls_back_to_source_and_ref_when_no_joinable_hardware_id():
    # RFC 7042 section 2.1.2 multicast documentation MAC (01:00:5E:90:10:00-FF) is non-joinable.
    obs_a = computer(
        "fallback-a.example",
        source="TEST-SOURCE-A",
        ref="ref-001",
        macs=("01:00:5e:90:10:02", "00:00:00:00:00:00"),
    )
    obs_b = computer("fallback-b.example", source="TEST-SOURCE-A", ref="ref-002")
    view = build([record("TEST-SOURCE-A", obs_a, obs_b)], NOW)
    by_name = {d.name: d.id for d in view.healthy}
    assert _DEVICE_ID_RE.match(by_name["fallback-a.example"])
    assert by_name["fallback-a.example"] != by_name["fallback-b.example"]


def test_quarantined_mac_clients_receive_distinct_fallback_ids():
    # RFC 7042 section 2.1.2 unicast documentation MAC (00:00:5E:00:53:00-FF).
    shared_mac = "00:00:5e:00:53:56"
    view = build(
        [
            record(
                "TEST-SOURCE-A",
                computer(
                    "host-1.example",
                    source="TEST-SOURCE-A",
                    serial="TEST-SERIAL-0120",
                    macs=(shared_mac,),
                ),
            ),
            record(
                "TEST-SOURCE-B",
                computer(
                    "host-2.example",
                    source="TEST-SOURCE-B",
                    serial="TEST-SERIAL-0121",
                    macs=(shared_mac,),
                ),
            ),
            record(
                "TEST-SOURCE-NET",
                _synthetic_client(shared_mac, "client-1.example", ref="TEST-CLIENT-0101"),
                _synthetic_client(shared_mac, "client-2.example", ref="TEST-CLIENT-0102"),
            ),
        ],
        NOW,
    )
    client_ids = [d.id for d in view.clients]
    assert len(client_ids) == 2
    assert client_ids[0] != client_ids[1]


def test_single_observation_device_has_empty_join_keys_and_no_conflicts():
    view = build(
        [record("TEST-SOURCE-A", computer("solo.example", source="TEST-SOURCE-A"))],
        NOW,
    )
    device = view.healthy[0]
    assert device.join_keys == ()
    assert device.join_conflicts == ()
    assert view.conflicts == ()


@pytest.mark.parametrize("order", list(permutations(range(4))))
def test_multi_source_join_records_deterministic_join_keys_and_zero_conflicts(order):
    # RFC 7042 section 2.1.2 unicast documentation MAC (00:00:5E:00:53:00-FF).
    shared_mac = "00:00:5e:00:53:57"
    entries = [
        record(
            "TEST-SOURCE-A",
            computer(
                "host-a.example",
                source="TEST-SOURCE-A",
                ref="ref-a",
                serial="TEST-SERIAL-0130",
                machine_id="TEST-MID-0130",
            ),
        ),
        record(
            "TEST-SOURCE-B",
            network(
                "host-b.example",
                source="TEST-SOURCE-B",
                ref="ref-b",
                serial="test-serial-0130",
                machine_id="TEST-MID-0131",
            ),
        ),
        record(
            "TEST-SOURCE-C",
            computer(
                "host-c.example",
                source="TEST-SOURCE-C",
                ref="ref-c",
                machine_id="TEST-MID-0131",
                macs=(shared_mac,),
            ),
        ),
        record(
            "TEST-SOURCE-NET",
            _synthetic_client(shared_mac, "client-c.example", ref="ref-net"),
        ),
    ]
    view = build([entries[i] for i in order], NOW)
    device = view.healthy[0]
    assert view.conflicts == ()
    assert device.join_conflicts == ()
    assert device.join_keys == (
        JoinKey(
            kind="serial",
            value="test-serial-0130",
            refs=(("TEST-SOURCE-A", "ref-a"), ("TEST-SOURCE-B", "ref-b")),
        ),
        JoinKey(
            kind="machine_id",
            value="test-mid-0131",
            refs=(("TEST-SOURCE-B", "ref-b"), ("TEST-SOURCE-C", "ref-c")),
        ),
        JoinKey(
            kind="mac",
            value=shared_mac,
            refs=(("TEST-SOURCE-C", "ref-c"), ("TEST-SOURCE-NET", "ref-net")),
        ),
    )


@pytest.mark.parametrize("order", [(0, 1), (1, 0)])
def test_conflicting_serials_sharing_machine_id_emit_deterministic_conflict(order):
    entries = [
        record(
            "TEST-SOURCE-A",
            computer(
                "host-a.example",
                source="TEST-SOURCE-A",
                serial="TEST-SERIAL-0140",
                machine_id="TEST-MID-0140",
            ),
        ),
        record(
            "TEST-SOURCE-B",
            computer(
                "host-b.example",
                source="TEST-SOURCE-B",
                serial="TEST-SERIAL-0141",
                machine_id="test-mid-0140",
            ),
        ),
    ]
    view = build([entries[i] for i in order], NOW)
    by_name = {d.name: d for d in view.healthy}
    first, second = sorted(
        (by_name["host-a.example"], by_name["host-b.example"]),
        key=lambda d: (d.id, d.name),
    )
    expected = JoinConflict(
        key_kind="machine_id",
        key_value="test-mid-0140",
        reason="serial",
        device_ids=(first.id, second.id),
        device_names=(first.name, second.name),
        values=("test-serial-0140", "test-serial-0141"),
    )
    assert view.conflicts == (expected,)
    assert first.join_conflicts == (expected,)
    assert second.join_conflicts == (expected,)


@pytest.mark.parametrize("order", list(permutations(range(3))))
def test_quarantined_mac_serial_conflict_attaches_to_view_and_conflicting_hosts(order):
    # RFC 7042 section 2.1.2 unicast documentation MAC (00:00:5E:00:53:00-FF).
    shared_mac = "00:00:5e:00:53:58"
    entries = [
        record(
            "TEST-SOURCE-A",
            computer(
                "host-a.example",
                source="TEST-SOURCE-A",
                serial="TEST-SERIAL-0150",
                macs=(shared_mac,),
            ),
        ),
        record(
            "TEST-SOURCE-B",
            computer(
                "host-b.example",
                source="TEST-SOURCE-B",
                serial="TEST-SERIAL-0151",
                macs=(shared_mac,),
            ),
        ),
        record(
            "TEST-SOURCE-NET",
            _synthetic_client(shared_mac, "dock.example", ref="TEST-CLIENT-0150"),
        ),
    ]
    view = build([entries[i] for i in order], NOW)
    first, second = sorted(view.healthy, key=lambda d: (d.id, d.name))
    expected = JoinConflict(
        key_kind="mac",
        key_value=shared_mac,
        reason="serial",
        device_ids=(first.id, second.id),
        device_names=(first.name, second.name),
        values=("test-serial-0150", "test-serial-0151"),
    )
    assert view.conflicts == (expected,)
    assert first.join_conflicts == (expected,)
    assert second.join_conflicts == (expected,)
    assert view.clients[0].join_conflicts == ()


@pytest.mark.parametrize("order", list(permutations(range(3))))
def test_quarantined_mac_machine_id_conflict_emits_deterministic_conflict(order):
    # RFC 7042 section 2.1.2 unicast documentation MAC (00:00:5E:00:53:00-FF).
    shared_mac = "00:00:5e:00:53:59"
    entries = [
        record(
            "TEST-SOURCE-A",
            computer(
                "vm-a.example",
                source="TEST-SOURCE-A",
                machine_id="TEST-MID-0160",
                macs=(shared_mac,),
            ),
        ),
        record(
            "TEST-SOURCE-B",
            computer(
                "vm-b.example",
                source="TEST-SOURCE-B",
                machine_id="TEST-MID-0161",
                macs=(shared_mac,),
            ),
        ),
        record(
            "TEST-SOURCE-NET",
            _synthetic_client(shared_mac, "bridge.example", ref="TEST-CLIENT-0160"),
        ),
    ]
    view = build([entries[i] for i in order], NOW)
    first, second = sorted(view.healthy, key=lambda d: (d.id, d.name))
    expected = JoinConflict(
        key_kind="mac",
        key_value=shared_mac,
        reason="machine_id",
        device_ids=(first.id, second.id),
        device_names=(first.name, second.name),
        values=("test-mid-0160", "test-mid-0161"),
    )
    assert view.conflicts == (expected,)
    assert first.join_conflicts == (expected,)
    assert second.join_conflicts == (expected,)
    assert view.clients[0].join_conflicts == ()


def test_transitive_mac_join_serial_conflict_records_conflict():
    # RFC 7042 section 2.1.2 unicast documentation MACs (00:00:5E:00:53:00-FF).
    mac_a, mac_b = "00:00:5e:00:53:5a", "00:00:5e:00:53:5b"
    obs_a = computer(
        "host-a.example",
        source="TEST-SOURCE-A",
        serial="TEST-SERIAL-0170",
        macs=(mac_a,),
    )
    obs_bridge = network(
        "bridge.example",
        source="TEST-SOURCE-B",
        macs=(mac_a, mac_b),
    )
    obs_c = computer(
        "host-c.example",
        source="TEST-SOURCE-A",
        serial="TEST-SERIAL-0171",
        macs=(mac_b,),
    )
    view = build(
        [record("TEST-SOURCE-A", obs_a, obs_c), record("TEST-SOURCE-B", obs_bridge)],
        NOW,
    )
    first, second = sorted(view.healthy, key=lambda d: (d.id, d.name))
    expected = JoinConflict(
        key_kind="mac",
        key_value=mac_b,
        reason="serial",
        device_ids=(first.id, second.id),
        device_names=(first.name, second.name),
        values=("test-serial-0170", "test-serial-0171"),
    )
    assert view.conflicts == (expected,)
    assert first.join_conflicts == (expected,)
    assert second.join_conflicts == (expected,)


def workload(name="web-1", **over):
    fields = dict(
        source="Kubernetes",
        ref="TEST-POD-UID-0001:app",
        observed_at=NOW,
        kind=Kind.WORKLOAD,
        name=name,
        detail="container app in namespace test",
        online=True,
        image_digest="sha256:" + "a1b2c3d4" * 8,
        parent_ref="TEST-RS-UID-0001",
        parent_name="web",
    )
    fields.update(over)
    return Observation(**fields)


def workload_record(*observations, state=SourceState.OK):
    return SourceRecord(
        "Kubernetes", state, last_success=NOW, last_attempt=NOW, observations=list(observations)
    )


def test_recreated_instance_with_the_same_label_stays_separate():
    old = workload(name="web-1", ref="TEST-POD-UID-0001:app")
    new = workload(name="web-1", ref="TEST-POD-UID-0002:app")
    view = build([workload_record(old, new)], NOW)
    assert [d.name for d in view.unknown] == ["web-1", "web-1"]
    ids = {d.id for d in view.unknown}
    assert len(ids) == 2


def test_two_replicas_share_the_digest_and_keep_separate_parents():
    replica_a = workload(
        name="web-a",
        ref="TEST-POD-UID-0001:app",
        parent_ref="TEST-POD-UID-0001",
        parent_name="web-a",
    )
    replica_b = workload(
        name="web-b",
        ref="TEST-POD-UID-0002:app",
        parent_ref="TEST-POD-UID-0002",
        parent_name="web-b",
    )
    view = build([workload_record(replica_a, replica_b)], NOW)
    assert len(view.unknown) == 2
    digests = {o.image_digest for d in view.unknown for o in d.observations if o.image_digest}
    assert digests == {"sha256:" + "a1b2c3d4" * 8}
    parents = {o.parent_ref for d in view.unknown for o in d.observations}
    assert parents == {"TEST-POD-UID-0001", "TEST-POD-UID-0002"}


def test_unready_workload_lands_in_attention_as_unready():
    unready = workload(name="web-2", ref="TEST-POD-UID-0003:app", online=False)
    view = build([workload_record(unready)], NOW)
    assert [d.name for d in view.attention] == ["web-2"]
    finding = view.attention[0].findings[0]
    assert finding.severity is Severity.HIGH
    assert finding.summary.startswith("Unready")


def test_offline_computer_still_says_offline():
    host = computer(name="host-9", online=False)
    record = SourceRecord("Action1", SourceState.OK, last_success=NOW, observations=[host])
    view = build([record], NOW)
    assert view.attention[0].findings[0].summary.startswith("Offline")


def test_ready_workload_without_digest_or_vulnerability_evidence_is_unknown():
    ready = workload(
        name="web-3",
        ref="TEST-POD-UID-0004:app",
        image_digest=None,
        parent_ref=None,
        parent_name=None,
    )
    view = build([workload_record(ready)], NOW)
    assert [d.name for d in view.unknown] == ["web-3"]
    gaps = view.unknown[0].gaps
    assert any("did not report the image digest" in gap for gap in gaps)
    assert any("did not report critical vulnerabilities" in gap for gap in gaps)
    assert any("did not report other vulnerabilities" in gap for gap in gaps)
    assert view.healthy == []


def test_a_workload_with_full_evidence_is_not_unknown():
    covered = workload(name="web-4", ref="TEST-POD-UID-0005:app", vulns_critical=0, vulns_other=0)
    view = build([workload_record(covered)], NOW)
    assert view.healthy != []
    assert view.unknown == []


@pytest.mark.parametrize("order", list(permutations(range(3))))
def test_a_machine_id_two_devices_share_joins_no_third_one(order):
    entries = [
        record("Action1", computer("a", serial="TEST-SERIAL-0201", machine_id="TEST-MID-0200")),
        record(
            "Proxmox",
            computer("b", source="Proxmox", serial="TEST-SERIAL-0202", machine_id="TEST-MID-0200"),
        ),
        record("Tailscale", computer("c", source="Tailscale", machine_id="TEST-MID-0200")),
    ]
    view = build([entries[i] for i in order], NOW)
    assert sorted(d.name for d in view.healthy) == ["a", "b", "c"]
    assert len({d.id for d in view.healthy}) == 3
    assert [sorted(c.device_names) for c in view.conflicts] == [["a", "b"]]


def test_two_devices_without_a_serial_on_a_shared_machine_id_keep_their_own_ids():
    rows = [
        computer("a", serial="TEST-SERIAL-0211", machine_id="TEST-MID-0210"),
        computer("b", serial="TEST-SERIAL-0212", machine_id="TEST-MID-0210"),
        computer("c", machine_id="TEST-MID-0210"),
        computer("d", machine_id="TEST-MID-0210"),
    ]
    view = build([record("Action1", *rows)], NOW)
    assert len({d.id for d in view.healthy}) == 4


def test_a_network_card_still_joins_what_a_shared_machine_id_cannot():
    card = mac(0x61)
    rows = [
        computer("a", serial="TEST-SERIAL-0221", machine_id="TEST-MID-0220", macs=(card,)),
        computer("b", serial="TEST-SERIAL-0222", machine_id="TEST-MID-0220"),
    ]
    third = computer("a-again", source="Proxmox", machine_id="TEST-MID-0220", macs=(card,))
    view = build([record("Action1", *rows), record("Proxmox", third)], NOW)
    assert sorted(len(d.observations) for d in view.healthy) == [1, 2]
    joined = next(d for d in view.healthy if len(d.observations) == 2)
    assert {o.name for o in joined.observations} == {"a", "a-again"}
