import pytest

from keep.collectors.parse import count, mac, machine_id, required, serial, text
from keep.model import SourceError


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("hello", "hello"),
        ("  hello  ", "hello"),
        ("\t hello world \r\n", "hello world"),
        ("a  b", "a  b"),
    ],
)
def test_text_returns_stripped_non_empty_string(raw, expected):
    assert text(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        None,
        "",
        "   ",
        "\t\r\n",
        0,
        123,
        True,
        False,
        [],
        {},
        b"bytes",
    ],
)
def test_text_returns_none_for_blank_or_non_string(raw):
    assert text(raw) is None


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("00:00:5e:00:53:01", "00:00:5e:00:53:01"),
        ("00:00:5E:00:53:0A", "00:00:5e:00:53:0a"),
        ("00-00-5E-00-53-FF", "00:00:5e:00:53:ff"),
        ("  00:00:5e:00:53:02  ", "00:00:5e:00:53:02"),
        ("\t00:00:5E:00:53:03\n", "00:00:5e:00:53:03"),
        ("00:00-5E:00-53:04", "00:00:5e:00:53:04"),
        # Locally administered unicast (bit 1 set, multicast bit 0 clear).
        ("02:00:5e:00:53:01", "02:00:5e:00:53:01"),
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
        "03:00:5e:00:53:01",
        "33:33:00:00:00:01",
        True,
        False,
        [],
        {},
    ],
)
def test_mac_rejects_invalid_zero_broadcast_and_multicast_addresses(raw):
    assert mac(raw) is None


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("TEST-SERIAL-0001", "TEST-SERIAL-0001"),
        ("  TEST-SERIAL-0002  ", "TEST-SERIAL-0002"),
        ("  Test-Serial-AbCd  ", "TEST-SERIAL-ABCD"),
        ("test-serial-0003", "TEST-SERIAL-0003"),
        ("0000-0001", "0000-0001"),
        ("ffff-fffe", "FFFF-FFFE"),
        ("EX-SN-0000F123", "EX-SN-0000F123"),
    ],
)
def test_serial_accepts_strips_and_uppercases_valid_values(raw, expected):
    assert serial(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        None,
        42,
        "",
        "   ",
        "---",
        "- -",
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
        "to be filled by oem",
        "  To Be Filled By OEM  ",
        "system serial number",
        "  System Serial Number  ",
        "not specified",
        "Not Specified",
        "not available",
        "  NOT AVAILABLE  ",
        "chassis serial number",
        "Chassis Serial Number",
        "base board serial number",
        "Base Board Serial Number",
        "board serial number",
        "Board Serial Number",
        "null",
        "NULL",
        "nil",
        "NIL",
        "invalid",
        "Invalid",
        "default",
        "DEFAULT",
        "empty",
        "Empty",
        "uninitialized",
        "  Uninitialized  ",
        "00000000",
        "0000-0000",
        "0000 0000",
        "  0000-0000-0000  ",
        "ffffffff",
        "FFFFFFFF",
        "ffff-ffff",
        "FFFF-FFFF",
        "ffff ffff",
        "  FFFF FFFF  ",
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
        "  0000-0000  ",
        "  FFFF-FFFF  ",
        "  Unknown  ",
        False,
        [],
        {},
    ],
)
def test_machine_id_rejects_placeholders_and_all_zero_or_all_f_values(raw):
    assert machine_id(raw) is None


@pytest.mark.parametrize(
    "raw,expected", [(None, None), (0, 0), (1, 1), (42, 42), (100_000, 100_000)]
)
def test_count_accepts_none_zero_and_positive_ints(raw, expected):
    assert count(raw, "updates") == expected


@pytest.mark.parametrize(
    "raw",
    [
        True,
        False,
        -1,
        -100,
        0.0,
        1.5,
        "0",
        "5",
        "",
        [],
        {},
    ],
)
def test_count_rejects_booleans_negatives_and_non_ints(raw):
    with pytest.raises(SourceError, match="malformed payload: missing_updates"):
        count(raw, "missing_updates")


@pytest.mark.parametrize(
    "item,expected",
    [
        ({"id": "TEST-ID-0001"}, "TEST-ID-0001"),
        ({"id": "  TEST-ID-0002 \t"}, "TEST-ID-0002"),
    ],
)
def test_required_returns_stripped_value(item, expected):
    assert required(item, "id") == expected


@pytest.mark.parametrize(
    "item",
    [
        {},
        {"id": None},
        {"id": ""},
        {"id": "   "},
        {"id": "\t\n"},
        {"id": 0},
        {"id": 123},
        {"id": True},
        {"id": []},
        {"id": {}},
    ],
)
def test_required_rejects_missing_blank_or_non_string_values(item):
    with pytest.raises(SourceError, match="malformed payload: id"):
        required(item, "id")
