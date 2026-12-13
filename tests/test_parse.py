import pytest

from keep.collectors.parse import mac, machine_id, serial


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("00:00:5e:00:53:01", "00:00:5e:00:53:01"),
        ("00:00:5E:00:53:0A", "00:00:5e:00:53:0a"),
        ("00-00-5E-00-53-FF", "00:00:5e:00:53:ff"),
        ("  00:00:5e:00:53:02  ", "00:00:5e:00:53:02"),
    ],
)
def test_mac_normalizes_valid_unicast_addresses(raw, expected):
    assert mac(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        None,
        123,
        "",
        "   ",
        "not-a-mac",
        "00:00:5e:00:53",
        "00:00:5e:00:53:01:02",
        "00:00:5e:00:53:gg",
        "00005e005301",
        "00:00:00:00:00:00",
        "00-00-00-00-00-00",
        # Universal Ethernet broadcast and RFC 7042 section 2.1.2
        # documentation multicast addresses.
        "ff:ff:ff:ff:ff:ff",
        "FF-FF-FF-FF-FF-FF",
        "01:00:5e:90:10:00",
        "01-00-5E-90-10-01",
        "01:00:5e:90:10:ff",
    ],
)
def test_mac_rejects_invalid_zero_broadcast_and_multicast_addresses(raw):
    assert mac(raw) is None


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("TEST-SERIAL-0001", "TEST-SERIAL-0001"),
        ("  TEST-SERIAL-0002  ", "TEST-SERIAL-0002"),
    ],
)
def test_serial_accepts_and_strips_valid_values(raw, expected):
    assert serial(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        None,
        42,
        "",
        "   ",
        "0",
        "none",
        "NONE",
        "n/a",
        "N/A",
        "na",
        "unknown",
        "Unknown",
        "default string",
        "Default String",
        "to be filled by o.e.m.",
        "To Be Filled By O.E.M.",
        "system serial number",
        "  System Serial Number  ",
    ],
)
def test_serial_rejects_placeholders_and_non_strings(raw):
    assert serial(raw) is None


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("TEST-MACHINE-0001", "test-machine-0001"),
        ("  TEST-MACHINE-0002  ", "test-machine-0002"),
        (
            "11111111-2222-3333-4444-555555555555",
            "11111111-2222-3333-4444-555555555555",
        ),
        (
            "  11111111-2222-3333-4444-ABCDEFABCDEF  ",
            "11111111-2222-3333-4444-abcdefabcdef",
        ),
        (
            "00000000-0000-0000-0000-000000000001",
            "00000000-0000-0000-0000-000000000001",
        ),
        (
            "ffffffff-ffff-ffff-ffff-fffffffffffe",
            "ffffffff-ffff-ffff-ffff-fffffffffffe",
        ),
    ],
)
def test_machine_id_normalizes_valid_values(raw, expected):
    assert machine_id(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        None,
        123,
        "",
        "   ",
        "---",
        "0",
        "none",
        "NONE",
        "n/a",
        "N/A",
        "na",
        "unknown",
        "default string",
        "To Be Filled By O.E.M.",
        "System Serial Number",
        "00000000-0000-0000-0000-000000000000",
        "00000000000000000000000000000000",
        "0000",
        "ffffffff-ffff-ffff-ffff-ffffffffffff",
        "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF",
        "ffffffffffffffffffffffffffffffff",
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
        "ffff",
    ],
)
def test_machine_id_rejects_placeholders_and_all_zero_or_all_f_values(raw):
    assert machine_id(raw) is None
