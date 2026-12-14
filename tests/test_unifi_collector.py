import threading
from datetime import UTC, datetime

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


def api(devices=None, clients=None, known_clients=None, rc="ok"):
    calls = []

    def fetch(url, headers=None, trust_pem=None):
        calls.append((url, headers, trust_pem))
        if url.endswith("stat/device"):
            rows = devices
        elif url.endswith("stat/sta"):
            rows = clients
        elif url.endswith("rest/user"):
            rows = known_clients
        else:
            raise AssertionError(f"unexpected path: {url}")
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
    barrier = threading.Barrier(3, timeout=2.0)

    def fetch(url, headers=None, trust_pem=None):
        barrier.wait()
        if url.endswith("stat/device"):
            rows = [device()]
        elif url.endswith("stat/sta"):
            rows = [client()]
        else:
            rows = []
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
        if url.endswith("stat/sta"):
            clients_done.set()
            return {"meta": {"rc": "ok"}, "data": clients_payload}
        return {"meta": {"rc": "ok"}, "data": []}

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


@pytest.mark.parametrize("failing_path", ["stat/device", "stat/sta", "rest/user"])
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
        if url.endswith("stat/device"):
            rows = [device()]
        elif url.endswith("stat/sta"):
            rows = [client()]
        else:
            rows = []
        return {"meta": {"rc": "ok"}, "data": rows}

    with pytest.raises(type(error), match=match):
        collector(fetch).collect()


def test_active_client_in_both_stat_sta_and_rest_user_is_emitted_once_online():
    # RFC 7042 documentation range (00:00:5E:00:53:xx)
    active_mac = "00:00:5e:00:53:20"
    known_mac = "00-00-5E-00-53-20"
    fetch = api(
        clients=[
            {
                "mac": active_mac,
                "name": "laptop-active",
                "hostname": "laptop.example.com",
                "is_wired": False,
                "last_seen": 1700000200,
            }
        ],
        known_clients=[
            {
                "mac": known_mac,
                "name": "laptop-stale",
                "hostname": "stale.example.com",
                "is_wired": True,
                "last_seen": 1700000100,
            }
        ],
    )

    [obs] = collector(fetch).collect()
    assert obs.kind is Kind.CLIENT
    assert obs.ref == active_mac
    assert obs.macs == (active_mac,)
    assert obs.online is True
    assert obs.name == "laptop-active"
    assert obs.detail == "wireless"
    assert obs.last_seen is not None and int(obs.last_seen.timestamp()) == 1700000200


@pytest.mark.parametrize(
    ("row", "expected_ref", "expected_name", "expected_detail", "expected_last_seen"),
    [
        # RFC 7042 documentation range (00:00:5E:00:53:xx)
        (
            {
                "mac": "00-00-5E-00-53-32",
                "name": "workstation",
                "hostname": "ws.example.com",
                "is_wired": True,
                "last_seen": 1700000100,
            },
            "00:00:5e:00:53:32",
            "workstation",
            "wired",
            datetime.fromtimestamp(1700000100, UTC),
        ),
        (
            {
                "mac": "00:00:5E:00:53:31",
                "hostname": "tablet.example.com",
                "is_wired": False,
            },
            "00:00:5e:00:53:31",
            "tablet.example.com",
            "wireless",
            None,
        ),
        (
            {
                "mac": "00:00:5e:00:53:30",
                "last_seen": 1700000000,
            },
            "00:00:5e:00:53:30",
            "00:00:5e:00:53:30",
            None,
            datetime.fromtimestamp(1700000000, UTC),
        ),
    ],
)
def test_offline_known_client_fallbacks_are_emitted(
    row, expected_ref, expected_name, expected_detail, expected_last_seen
):
    [obs] = collector(api(known_clients=[row])).collect()
    assert (obs.kind, obs.online, obs.ref, obs.macs) == (
        Kind.CLIENT,
        False,
        expected_ref,
        (expected_ref,),
    )
    assert (obs.name, obs.detail, obs.last_seen) == (
        expected_name,
        expected_detail,
        expected_last_seen,
    )


def test_offline_known_clients_are_sorted_by_normalized_mac():
    # RFC 7042 documentation range (00:00:5E:00:53:xx)
    known = [
        {"mac": "00-00-5E-00-53-32", "name": "workstation"},
        {"mac": "00:00:5E:00:53:31", "hostname": "tablet.example.com"},
        {"mac": "00:00:5e:00:53:30"},
    ]

    observations = collector(api(known_clients=known)).collect()
    assert [obs.ref for obs in observations] == [
        "00:00:5e:00:53:30",
        "00:00:5e:00:53:31",
        "00:00:5e:00:53:32",
    ]


def test_rest_user_duplicate_mac_is_emitted_once():
    # RFC 7042 documentation range (00:00:5E:00:53:xx)
    known = [
        {"mac": "00:00:5e:00:53:35", "name": "first-entry", "is_wired": True},
        {"mac": "00-00-5E-00-53-35", "name": "second-entry", "is_wired": False},
    ]

    [obs] = collector(api(known_clients=known)).collect()
    assert obs.ref == "00:00:5e:00:53:35"
    assert obs.name == "first-entry"
    assert obs.online is False


def test_rest_user_invalid_multicast_blank_and_device_macs_are_skipped():
    # RFC 7042 documentation range (00:00:5E:00:53:xx)
    device_mac = "00:00:5e:00:53:10"
    valid_client_mac = "00:00:5e:00:53:40"
    # RFC 7042 section 2.1.2 multicast documentation range (01:00:5E:90:10:00-FF)
    multicast_mac = "01:00:5e:90:10:01"
    known = [
        {"name": "missing-mac"},
        {"mac": "", "name": "blank-mac"},
        {"mac": "not-a-mac", "name": "bad-mac"},
        {"mac": "00:00:00:00:00:00", "name": "all-zero-mac"},
        {"mac": "ff:ff:ff:ff:ff:ff", "name": "broadcast-mac"},
        {"mac": multicast_mac, "name": "multicast-mac"},
        {"mac": device_mac.upper(), "name": "device-duplicate"},
        {"mac": valid_client_mac, "hostname": "desktop.example.com", "last_seen": 1700000300},
    ]

    observations = collector(api(devices=[device(mac=device_mac)], known_clients=known)).collect()
    assert len(observations) == 2
    dev, cli = observations
    assert dev.kind is Kind.NETWORK_DEVICE and dev.ref == device_mac
    assert cli.kind is Kind.CLIENT and cli.ref == valid_client_mac and cli.online is False
    assert cli.name == "desktop.example.com"


def test_active_client_matching_device_mac_is_not_duplicated():
    # RFC 7042 documentation range (00:00:5E:00:53:xx)
    device_mac = "00:00:5e:00:53:10"
    observations = collector(
        api(devices=[device(mac=device_mac)], clients=[client(mac=device_mac)])
    ).collect()
    assert len(observations) == 1
    assert observations[0].kind is Kind.NETWORK_DEVICE
    assert observations[0].ref == device_mac


def test_locally_administered_macs_keep_ref_and_omit_join_macs():
    # Sets the IEEE 802 locally administered bit (0x02) on the RFC 7042
    # documentation prefix (00:00:5E:00:53:xx) for testing.
    local_device_mac = "02-00-5E-00-53-10"
    local_active_mac = "02-00-5E-00-53-20"
    local_known_mac = "02-00-5E-00-53-30"
    global_active_mac = "00:00:5e:00:53:21"
    global_known_mac = "00:00:5e:00:53:31"

    observations = collector(
        api(
            devices=[device(mac=local_device_mac, name="virtual-switch")],
            clients=[
                client(mac=local_active_mac, hostname="phone.example", is_wired=False),
                client(mac=global_active_mac, hostname="desktop.example", is_wired=True),
            ],
            known_clients=[
                {"mac": local_known_mac, "hostname": "tablet-offline.example", "is_wired": False},
                {"mac": global_known_mac, "hostname": "printer-offline.example", "is_wired": True},
            ],
        )
    ).collect()

    by_ref = {obs.ref: obs for obs in observations}
    assert set(by_ref) == {
        "02:00:5e:00:53:10",
        "02:00:5e:00:53:20",
        "00:00:5e:00:53:21",
        "02:00:5e:00:53:30",
        "00:00:5e:00:53:31",
    }
    assert by_ref["02:00:5e:00:53:10"].macs == ()
    assert by_ref["02:00:5e:00:53:20"].macs == ()
    assert by_ref["02:00:5e:00:53:20"].online is True
    assert by_ref["00:00:5e:00:53:21"].macs == ("00:00:5e:00:53:21",)
    assert by_ref["02:00:5e:00:53:30"].macs == ()
    assert by_ref["02:00:5e:00:53:30"].online is False
    assert by_ref["00:00:5e:00:53:31"].macs == ("00:00:5e:00:53:31",)


def test_locally_administered_client_in_both_stat_sta_and_rest_user_is_deduplicated():
    # Sets the IEEE 802 locally administered bit (0x02) on the RFC 7042
    # documentation prefix (00:00:5E:00:53:xx) for testing.
    local_mac = "02:00:5e:00:53:25"
    observations = collector(
        api(
            clients=[client(mac=local_mac, name="phone-active", is_wired=False)],
            known_clients=[
                {"mac": "02-00-5E-00-53-25", "name": "phone-offline", "is_wired": False}
            ],
        )
    ).collect()
    assert len(observations) == 1
    obs = observations[0]
    assert obs.ref == local_mac
    assert obs.macs == ()
    assert obs.online is True
    assert obs.name == "phone-active"


@pytest.mark.parametrize(
    "bad_mac",
    [
        None,
        "",
        "not-a-mac",
        "00:00:00:00:00:00",
        "ff:ff:ff:ff:ff:ff",
        # RFC 7042 section 2.1.2 multicast documentation address.
        "01:00:5e:90:10:01",
    ],
)
def test_invalid_zero_broadcast_and_multicast_macs_fail_closed_on_device_and_active_client(bad_mac):
    with pytest.raises(SourceError, match="device mac"):
        collector(api(devices=[device(mac=bad_mac)])).collect()
    with pytest.raises(SourceError, match="client mac"):
        collector(api(clients=[client(mac=bad_mac)])).collect()
