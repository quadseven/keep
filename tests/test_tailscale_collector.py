from datetime import UTC, datetime

import pytest

from keep.collectors.tailscale import DEFAULT_BASE_URL, TailscaleCollector
from keep.inventory import build
from keep.model import Kind, SourceError, SourceRecord, SourceState

BASE = "https://tailscale.example.com"


def device(**over):
    item = {
        "id": "TEST-ID-0001",
        "nodeId": "TEST-NODE-0001",
        "hostname": "host-1",
        "name": "host-1.example.com",
        "os": "linux",
        "distro": {"name": "ExampleOS", "version": "24.04"},
        "clientVersion": "1.76.1",
        "connectedToControl": True,
        "lastSeen": "2026-01-02T03:04:05Z",
        "addresses": ["192.0.2.10"],
        "postureIdentity": {
            "serialNumbers": ["TEST-SERIAL-0001"],
            "macAddresses": ["00:00:5E:00:53:01"],
        },
        "user": "operator@example.com",
    }
    item.update(over)
    return item


def api(devices=None):
    calls = []

    def fetch(url, headers=None, **_):
        calls.append((url, headers))
        return {"devices": devices if devices is not None else [device()]}

    fetch.calls = calls
    return fetch


def collector(fetch, *, tailnet="example.com", base_url=BASE):
    return TailscaleCollector("TEST-API-KEY", tailnet, base_url=base_url, fetch=fetch)


def test_missing_config_is_named():
    assert TailscaleCollector(None, None).missing() == [
        "KEEP_TAILSCALE_API_KEY",
        "KEEP_TAILSCALE_TAILNET",
    ]
    assert TailscaleCollector("TEST-API-KEY", "  ").missing() == ["KEEP_TAILSCALE_TAILNET"]
    assert TailscaleCollector("", "example.com").missing() == ["KEEP_TAILSCALE_API_KEY"]
    assert TailscaleCollector("TEST-API-KEY", "example.com").missing() == []


def test_it_uses_default_base_url_and_encodes_tailnet():
    fetch = api([])
    TailscaleCollector("TEST-API-KEY", "org+1@example.com", fetch=fetch).collect()
    assert fetch.calls == [
        (
            f"{DEFAULT_BASE_URL}/api/v2/tailnet/org%2B1%40example.com/devices?fields=all",
            {"Authorization": "Bearer TEST-API-KEY", "Accept": "application/json"},
        )
    ]


def test_it_strips_trailing_slash_from_custom_base_url():
    fetch = api([])
    collector(fetch, base_url=f"{BASE}/").collect()
    assert fetch.calls[0][0] == f"{BASE}/api/v2/tailnet/example.com/devices?fields=all"


def test_it_reads_online_device_fields():
    [obs] = collector(api([device()])).collect()

    assert obs.source == "Tailscale"
    assert obs.kind is Kind.COMPUTER
    assert obs.ref == "TEST-NODE-0001"
    assert obs.name == "host-1"
    assert obs.detail == "linux / ExampleOS 24.04 / 1.76.1"
    assert obs.serial == "TEST-SERIAL-0001"
    assert obs.online is True
    assert obs.last_seen == datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)


def test_unknown_counts_stay_none():
    [obs] = collector(api([device()])).collect()

    assert obs.updates_critical is None
    assert obs.updates_other is None
    assert obs.vulns_critical is None
    assert obs.vulns_other is None
    assert obs.reboot_required is None


def test_it_reads_offline_device_and_normalizes_timezone_and_serial():
    offline_item = device(
        nodeId="TEST-NODE-0002",
        id="TEST-ID-0002",
        hostname="host-2",
        name="host-2.example.com",
        os="macOS",
        distro=None,
        clientVersion="1.76.2",
        connectedToControl=False,
        lastSeen="2026-01-02T05:04:05+02:00",
        postureIdentity={"serialNumbers": ["N/A", "TEST-SERIAL-0002", "TEST-SERIAL-0003"]},
    )
    [obs] = collector(api([offline_item])).collect()

    assert obs.ref == "TEST-NODE-0002"
    assert obs.name == "host-2"
    assert obs.detail == "macOS / 1.76.2"
    assert obs.serial == "TEST-SERIAL-0002"
    assert obs.online is False
    assert obs.last_seen == datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)


def test_it_keeps_only_the_fields_it_uses():
    [obs] = collector(
        api([device(user="operator@example.com", addresses=["192.0.2.99"])])
    ).collect()
    assert "operator@example.com" not in repr(obs)
    assert "192.0.2.99" not in repr(obs)


def test_fallbacks_for_id_name_detail_serial_and_online():
    item = {
        "id": "TEST-ID-0009",
        "connectedToControl": "yes",
        "postureIdentity": {"serialNumbers": ["unknown", ""]},
    }
    [obs] = collector(api([item])).collect()
    assert obs.ref == "TEST-ID-0009"
    assert obs.name == "TEST-ID-0009"
    assert obs.detail is None
    assert obs.serial is None
    assert obs.online is None
    assert obs.last_seen is None

    named = {"id": "TEST-ID-0010", "name": "fallback.example.com"}
    [obs2] = collector(api([named])).collect()
    assert obs2.name == "fallback.example.com"


def test_tailscale_observations_stay_unknown_when_online_and_flag_offline():
    observations = collector(
        api(
            [
                device(connectedToControl=True),
                device(
                    nodeId="TEST-NODE-0002",
                    hostname="host-2",
                    connectedToControl=False,
                    postureIdentity={"serialNumbers": ["TEST-SERIAL-0002"]},
                ),
            ]
        )
    ).collect()
    now = datetime(2026, 1, 3, tzinfo=UTC)
    record = SourceRecord("Tailscale", SourceState.OK, last_success=now, observations=observations)
    view = build([record], now)
    assert len(view.healthy) == 0
    assert len(view.unknown) == 1
    assert len(view.attention) == 1


@pytest.mark.parametrize("reason", ["timed out", "auth refused (HTTP 401)"])
def test_transport_and_auth_failures_propagate(reason):
    def down(*_, **__):
        raise SourceError(reason)

    with pytest.raises(SourceError):
        collector(down).collect()


@pytest.mark.parametrize(
    "document",
    [None, [], {}, {"devices": None}, {"devices": "bad"}, {"devices": ["not-a-dict"]}],
)
def test_malformed_payloads_fail_the_source(document):
    with pytest.raises(SourceError):
        collector(lambda *_, **__: document).collect()


@pytest.mark.parametrize(
    "item",
    [
        {"hostname": "no-id.example.com"},
        {"nodeId": "", "id": "   ", "hostname": "blank-id.example.com"},
    ],
)
def test_missing_device_id_fails_the_source(item):
    with pytest.raises(SourceError):
        collector(api([item])).collect()


def test_duplicate_device_ids_fail_the_source():
    first = device(nodeId="TEST-NODE-0001")
    second = device(nodeId="TEST-NODE-0001", hostname="host-2")
    with pytest.raises(SourceError):
        collector(api([first, second])).collect()


def test_duplicate_id_across_node_id_and_fallback_id_fails_the_source():
    first = device(nodeId="TEST-ID-0001")
    second = {"id": "TEST-ID-0001", "hostname": "host-2"}
    with pytest.raises(SourceError):
        collector(api([first, second])).collect()


@pytest.mark.parametrize(
    "stamp",
    [
        None,
        "",
        "   ",
        "0001-01-01T00:00:00Z",
        "0001-01-01T00:00:00+05:00",
    ],
)
def test_absent_or_zero_last_seen_stays_unknown(stamp):
    [obs] = collector(api([device(lastSeen=stamp)])).collect()
    assert obs.last_seen is None
    assert obs.ref == "TEST-NODE-0001"


@pytest.mark.parametrize(
    "stamp",
    [
        "not-a-timestamp",
        "99999-01-01T00:00:00Z",
        "9999-12-31T23:59:59-05:00",
        1700000000,
    ],
)
def test_invalid_or_out_of_range_last_seen_fails_the_source(stamp):
    with pytest.raises(SourceError):
        collector(api([device(lastSeen=stamp)])).collect()


@pytest.mark.parametrize(
    "posture",
    [
        None,
        "TEST-SERIAL-0001",
        ["TEST-SERIAL-0001"],
        123,
    ],
)
def test_non_dict_posture_identity_keeps_serial_none(posture):
    [obs] = collector(api([device(postureIdentity=posture)])).collect()
    assert obs.serial is None


@pytest.mark.parametrize(
    "posture",
    [
        {},
        {"serialNumbers": None},
        {"serialNumbers": "TEST-SERIAL-0001"},
        {"serialNumbers": {"0": "TEST-SERIAL-0001"}},
        {"serialNumbers": 123},
    ],
)
def test_non_list_serial_numbers_keeps_serial_none(posture):
    [obs] = collector(api([device(postureIdentity=posture)])).collect()
    assert obs.serial is None


@pytest.mark.parametrize(
    "serial_numbers,expected",
    [
        ([], None),
        (
            [
                None,
                123,
                "",
                "   ",
                "0",
                "none",
                "N/A",
                "na",
                "unknown",
                "Default String",
                "To Be Filled By O.E.M.",
                "System Serial Number",
            ],
            None,
        ),
        (
            [None, "", "N/A", "Default String", "  TEST-SERIAL-0005  ", "TEST-SERIAL-0006"],
            "TEST-SERIAL-0005",
        ),
    ],
)
def test_serial_numbers_skips_empty_non_string_and_placeholder_values(serial_numbers, expected):
    [obs] = collector(api([device(postureIdentity={"serialNumbers": serial_numbers})])).collect()
    assert obs.serial == expected


@pytest.mark.parametrize(
    "os_name,distro,client_version,expected",
    [
        ("Linux", "linux", "1.76.1", "Linux / 1.76.1"),
        ("linux", {"name": "LINUX", "version": ""}, "1.76.1", "linux / 1.76.1"),
        ("linux", {"name": "ExampleOS", "version": None}, "1.76.1", "linux / ExampleOS / 1.76.1"),
        ("linux", {"name": "  ", "version": "24.04"}, "1.76.1", "linux / 24.04 / 1.76.1"),
        ("linux", {"name": " ", "version": " "}, "1.76.1", "linux / 1.76.1"),
        ("linux", "  ExampleOS 24.04  ", "ExampleOS 24.04", "linux / ExampleOS 24.04"),
        ("linux", 123, "1.76.1", "linux / 1.76.1"),
        (None, "ExampleOS", "1.76.1", "ExampleOS / 1.76.1"),
        ("  ", None, "  ", None),
    ],
)
def test_detail_deduplicates_case_insensitively_and_preserves_order(
    os_name, distro, client_version, expected
):
    item = device(os=os_name, distro=distro, clientVersion=client_version)
    [obs] = collector(api([item])).collect()
    assert obs.detail == expected


@pytest.mark.parametrize(
    "stamp,expected",
    [
        ("2026-01-02T03:04:05", datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)),
        ("  2026-01-02T03:04:05  ", datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)),
        ("  2026-01-01T22:04:05-05:00  ", datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)),
        ("0001-01-01T00:00:00", None),
    ],
)
def test_last_seen_handles_naive_whitespace_negative_offset_and_naive_zero(stamp, expected):
    [obs] = collector(api([device(lastSeen=stamp)])).collect()
    assert obs.last_seen == expected


@pytest.mark.parametrize("stamp", [True, ["2026-01-02T03:04:05Z"], {"ts": "2026-01-02T03:04:05Z"}])
def test_non_string_last_seen_reports_malformed_payload(stamp):
    with pytest.raises(SourceError, match="malformed payload: lastSeen"):
        collector(api([device(lastSeen=stamp)])).collect()


def test_whitespace_config_values_and_base_url_normalization():
    assert TailscaleCollector("   ", "example.com").missing() == ["KEEP_TAILSCALE_API_KEY"]

    fetch = api([])
    TailscaleCollector("TEST-API-KEY", "  example.com  ", base_url="   ", fetch=fetch).collect()
    assert fetch.calls[0][0] == f"{DEFAULT_BASE_URL}/api/v2/tailnet/example.com/devices?fields=all"

    fetch_custom = api([])
    TailscaleCollector(
        "TEST-API-KEY",
        "example.com",
        base_url=f"  {BASE}///  ",
        fetch=fetch_custom,
    ).collect()
    assert fetch_custom.calls[0][0] == f"{BASE}/api/v2/tailnet/example.com/devices?fields=all"


@pytest.mark.parametrize("connected", [None, 0, 1, "true"])
def test_non_bool_connected_to_control_stays_none(connected):
    [obs] = collector(api([device(connectedToControl=connected)])).collect()
    assert obs.online is None


def test_non_string_node_id_falls_back_to_id_and_rejects_non_string_both():
    [obs] = collector(api([{"nodeId": 123, "id": "TEST-ID-0011"}])).collect()
    assert obs.ref == "TEST-ID-0011"
    assert obs.name == "TEST-ID-0011"

    with pytest.raises(SourceError, match="malformed payload: device id"):
        collector(api([{"nodeId": 123, "id": 456}])).collect()


def test_malformed_payload_error_reasons():
    with pytest.raises(SourceError, match="malformed payload: devices"):
        collector(lambda *_, **__: {"devices": [device(), "not-a-dict"]}).collect()

    with pytest.raises(SourceError, match="malformed payload: duplicate device id"):
        collector(api([device(nodeId="TEST-NODE-0001"), device(nodeId="TEST-NODE-0001")])).collect()
