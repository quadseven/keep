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
