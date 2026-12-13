import threading

import pytest

from fixtures import mac
from keep.collectors.unifi import UnifiCollector
from keep.model import Kind, SourceError

BASE = "https://198.51.100.1"


def device(**over):
    item = {
        "mac": mac(0x10),
        "name": "switch-1",
        "model": "TEST",
        "version": "1.2.3",
        "serial": "TEST-SERIAL-0010",
        "state": 1,
        "upgradable": False,
        "last_seen": 1700000000,
    }
    item.update(over)
    return item


def client(**over):
    item = {"mac": mac(0x20), "hostname": "client-1.example", "is_wired": True}
    item.update(over)
    return item


def api(devices=None, clients=None, rc="ok"):
    calls = []

    def fetch(url, headers=None, trust_pem=None):
        calls.append((url, headers, trust_pem))
        rows = devices if url.endswith("stat/device") else clients
        return {"meta": {"rc": rc}, "data": rows if rows is not None else []}

    fetch.calls = calls
    return fetch


def collector(fetch):
    return UnifiCollector(BASE, "TEST-KEY", "TEST-PEM", fetch=fetch)


def test_it_reads_devices_and_clients_through_the_trusted_cert():
    fetch = api([device()], [client()])
    d, c = collector(fetch).collect()
    assert d.kind is Kind.NETWORK_DEVICE and d.online is True and d.firmware_pending is False
    assert c.kind is Kind.CLIENT and c.name == "client-1.example" and c.detail == "wired"
    assert all(pem == "TEST-PEM" for _, _, pem in fetch.calls)


def test_a_disconnected_device_is_offline():
    [d] = collector(api([device(state=0)])).collect()
    assert d.online is False


def test_an_unrecognized_state_stays_unknown():
    [d] = collector(api([device(state=5)])).collect()
    assert d.online is None


def test_a_missing_upgrade_flag_stays_unknown():
    item = device()
    del item["upgradable"]
    [d] = collector(api([item])).collect()
    assert d.firmware_pending is None


def test_a_console_error_fails_the_source():
    with pytest.raises(SourceError, match="source reported an error"):
        collector(api(rc="error")).collect()


@pytest.mark.parametrize(
    "document",
    [None, [], {"meta": {"rc": "ok"}}, {"meta": {"rc": "ok"}, "data": ["x"]}, {"data": []}],
)
def test_a_bad_payload_fails_the_source(document):
    with pytest.raises(SourceError):
        collector(lambda *_, **__: document).collect()


def test_a_device_without_a_mac_fails_the_source():
    with pytest.raises(SourceError, match="device mac"):
        collector(api([device(mac="")])).collect()


def test_a_transport_failure_propagates():
    def down(*_, **__):
        raise SourceError("connection failed")

    with pytest.raises(SourceError, match="connection failed"):
        collector(down).collect()


def test_missing_config_is_named():
    assert UnifiCollector(None, None).missing() == ["KEEP_UNIFI_BASE_URL", "KEEP_UNIFI_API_KEY"]


def test_a_usable_last_seen_is_read():
    [d] = collector(api([device()])).collect()
    assert d.last_seen is not None and d.last_seen.year == 2023


# Past the year 9999 that datetime can hold: a timestamp sent in milliseconds
# (about 1.7e12), and one beyond what the platform clock can convert at all.
@pytest.mark.parametrize("stamp", [1_700_000_000_000, 10**20])
def test_an_out_of_range_last_seen_stays_unknown_instead_of_failing_the_source(stamp):
    d, c = collector(api([device(last_seen=stamp)], [client(last_seen=stamp)])).collect()
    assert d.last_seen is None and c.last_seen is None
    assert d.name == "switch-1" and c.name == "client-1.example"


def test_devices_and_clients_are_fetched_concurrently():
    barrier = threading.Barrier(2, timeout=2.0)

    def fetch(url, headers=None, trust_pem=None):
        barrier.wait()
        rows = [device()] if url.endswith("stat/device") else [client()]
        return {"meta": {"rc": "ok"}, "data": rows}

    d, c = collector(fetch).collect()
    assert d.kind is Kind.NETWORK_DEVICE and d.name == "switch-1"
    assert c.kind is Kind.CLIENT and c.name == "client-1.example"
    assert d.observed_at == c.observed_at


def test_output_order_is_devices_then_clients_even_when_clients_finish_first():
    clients_done = threading.Event()
    devices_payload = [
        device(mac=mac(0x10), name="switch-1"),
        device(mac=mac(0x11), name="ap-1"),
    ]
    clients_payload = [
        client(mac=mac(0x20), hostname="client-1.example"),
        client(mac=mac(0x21), hostname="client-2.example"),
    ]

    def fetch(url, headers=None, trust_pem=None):
        if url.endswith("stat/device"):
            assert clients_done.wait(timeout=2.0)
            return {"meta": {"rc": "ok"}, "data": devices_payload}
        clients_done.set()
        return {"meta": {"rc": "ok"}, "data": clients_payload}

    observations = collector(fetch).collect()
    assert [obs.kind for obs in observations] == [
        Kind.NETWORK_DEVICE,
        Kind.NETWORK_DEVICE,
        Kind.CLIENT,
        Kind.CLIENT,
    ]
    assert [obs.name for obs in observations] == [
        "switch-1",
        "ap-1",
        "client-1.example",
        "client-2.example",
    ]
    assert len({obs.observed_at for obs in observations}) == 1


@pytest.mark.parametrize("failing_path", ["stat/device", "stat/sta"])
@pytest.mark.parametrize(
    ("error", "match"),
    [
        (SourceError("timed out"), "timed out"),
        (RuntimeError("unexpected boom"), "unexpected boom"),
    ],
)
def test_partial_endpoint_failure_fails_closed(failing_path, error, match):
    def fetch(url, headers=None, trust_pem=None):
        if url.endswith(failing_path):
            raise error
        rows = [device()] if url.endswith("stat/device") else [client()]
        return {"meta": {"rc": "ok"}, "data": rows}

    with pytest.raises(type(error), match=match):
        collector(fetch).collect()
