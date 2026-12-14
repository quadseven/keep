import threading
from datetime import UTC, datetime

import pytest

from fixtures import mac
from keep.collectors import action1
from keep.collectors.action1 import Action1Collector, _last_seen
from keep.model import Kind, SourceError

BASE = "https://action1.example.com/api/3.0"


def endpoint(**over):
    item = {
        "id": "TEST-ENDPOINT-0001",
        "name": "host-1.example",
        "OS": "Test OS 1",
        "status": "Connected",
        "last_seen": "2026-01-02_03-04-05",
        "MAC": mac(1).upper(),
        "serial": "TEST-SERIAL-0001",
        "reboot_required": "No",
        "missing_updates": {"critical": 1, "other": 2},
        "vulnerabilities": {"critical": 3, "other": 4},
    }
    item.update(over)
    return item


class FakeApi:
    def __init__(self, pages=None, total=None, organizations=None, token=None):
        self.pages = pages if pages is not None else [([endpoint()], None)]
        self.total = total
        self.organizations = organizations or {
            "items": [{"id": "TEST-ORG-0001"}],
            "total_items": 1,
        }
        self.token = token or {"access_token": "TEST-TOKEN"}
        self.seen = []
        self.page = 0
        self.lock = threading.Lock()

    def __call__(self, url, headers=None, body=None, **_):
        with self.lock:
            self.seen.append((url, headers))
            if url.endswith("/oauth2/token"):
                assert body
                return self.token
            if "/organizations" in url:
                if isinstance(self.organizations, dict) and "pages" in self.organizations:
                    return self.organizations["pages"][url]
                return self.organizations
            items, next_page = self.pages[self.page]
            self.page += 1
            total = self.total if self.total is not None else sum(len(p[0]) for p in self.pages)
            return {"items": items, "next_page": next_page, "total_items": str(total)}


def collector(api):
    return Action1Collector(BASE, "TEST-ID", "TEST-SECRET", fetch=api)


def test_it_reads_an_endpoint():
    [o] = collector(FakeApi()).collect()
    assert o.kind is Kind.COMPUTER
    assert o.serial == "TEST-SERIAL-0001"
    assert o.macs == (mac(0x01),)
    assert (o.updates_critical, o.updates_other, o.vulns_critical, o.vulns_other) == (1, 2, 3, 4)
    assert o.online is True and o.reboot_required is False
    assert o.last_seen.year == 2026


@pytest.mark.parametrize(
    "raw",
    [
        f"{mac(1).upper()}, {mac(2).upper()}",
        f"{mac(1).upper()};{mac(2).replace(':', '-')}",
        f"{mac(1).upper()} {mac(2).upper()} {mac(1)}",
    ],
)
def test_it_reads_delimited_multiple_macs(raw):
    [o] = collector(FakeApi(pages=[([endpoint(MAC=raw)], None)])).collect()
    assert o.macs == (mac(1), mac(2))


@pytest.mark.parametrize("seq", [list, tuple])
def test_it_reads_a_sequence_of_macs_deduplicated_and_filtered(seq):
    raw = seq(
        [
            mac(1).upper(),
            "00:00:00:00:00:00",
            "not-a-mac",
            None,
            mac(1).replace(":", "-"),
            mac(2).upper(),
        ]
    )
    [o] = collector(FakeApi(pages=[([endpoint(MAC=raw)], None)])).collect()
    assert o.macs == (mac(1), mac(2))


@pytest.mark.parametrize("raw", [None, "", "not-a-mac", "00:00:00:00:00:00", 123])
def test_missing_or_invalid_mac_produces_empty_tuple(raw):
    [o] = collector(FakeApi(pages=[([endpoint(MAC=raw)], None)])).collect()
    assert o.macs == ()


def test_locally_administered_macs_are_dropped_while_global_macs_are_preserved():
    # Sets the IEEE 802 locally administered bit (0x02) on the RFC 7042
    # documentation prefix (00:00:5E:00:53:xx) for testing.
    local_mac = "02:00:5e:00:53:01"
    raw = [local_mac, mac(1).upper(), "06-00-5E-00-53-02", mac(2).upper()]
    [o] = collector(FakeApi(pages=[([endpoint(MAC=raw)], None)])).collect()
    assert o.macs == (mac(1), mac(2))

    [local_only] = collector(FakeApi(pages=[([endpoint(MAC=local_mac)], None)])).collect()
    assert local_only.macs == ()


def test_absent_mac_key_produces_empty_tuple():
    item = endpoint()
    del item["MAC"]
    [o] = collector(FakeApi(pages=[([item], None)])).collect()
    assert o.macs == ()


def test_it_keeps_only_the_fields_it_uses():
    [o] = collector(FakeApi(pages=[([endpoint(user="TEST-USER")], None)])).collect()
    assert "TEST-USER" not in repr(o)


def test_missing_counts_stay_unknown_and_never_become_zero():
    item = endpoint()
    del item["missing_updates"], item["vulnerabilities"]
    [o] = collector(FakeApi(pages=[([item], None)])).collect()
    assert o.updates_critical is None and o.vulns_critical is None and o.vulns_other is None


def test_it_follows_pages():
    second = f"{BASE}/endpoints/managed/TEST-ORG-0001?page=2"
    api = FakeApi(pages=[([endpoint()], second), ([endpoint(id="TEST-ENDPOINT-0002")], None)])
    assert len(collector(api).collect()) == 2


def test_a_short_list_is_a_failure_not_fewer_devices():
    with pytest.raises(SourceError, match="partial response"):
        collector(FakeApi(total=2)).collect()


def test_an_endpoint_listed_twice_is_a_partial_response():
    # The list changed between page reads: an endpoint added at the front
    # pushed TEST-ENDPOINT-0002 onto the second page as well, so the count
    # still matches total_items while the new endpoint was never returned.
    second = f"{BASE}/endpoints/managed/TEST-ORG-0001?from=2"
    third = f"{BASE}/endpoints/managed/TEST-ORG-0001?from=4"
    ids = [f"TEST-ENDPOINT-000{n}" for n in range(1, 5)]
    api = FakeApi(
        pages=[
            ([endpoint(id=ids[0]), endpoint(id=ids[1])], second),
            ([endpoint(id=ids[1]), endpoint(id=ids[2])], third),
            ([endpoint(id=ids[3])], None),
        ],
    )
    with pytest.raises(SourceError, match="partial response"):
        collector(api).collect()


def test_a_next_page_on_another_host_never_gets_the_token():
    api = FakeApi(pages=[([endpoint()], "https://evil.example.net/x"), ([], None)])
    with pytest.raises(SourceError, match="next_page"):
        collector(api).collect()
    assert not any("evil" in url for url, _ in api.seen)


@pytest.mark.parametrize(
    "item",
    [
        {"name": "no-id"},
        endpoint(missing_updates={"critical": "many"}),
        endpoint(vulnerabilities="none"),
        endpoint(missing_updates={"critical": -1}),
    ],
)
def test_a_bad_endpoint_fails_the_source(item):
    with pytest.raises(SourceError, match="malformed payload"):
        collector(FakeApi(pages=[([item], None)])).collect()


def org_pages(*pages):
    """Organization pages keyed by URL; each holds its ids and whether a page follows."""
    total = sum(len(ids) for ids, _ in pages)
    urls = [f"{BASE}/organizations"] + [f"{BASE}/organizations?from={n}" for n in range(1, 9)]
    return {
        "pages": {
            urls[n]: {
                "items": [{"id": ref} for ref in ids],
                "total_items": total,
                "next_page": urls[n + 1] if more else "",
            }
            for n, (ids, more) in enumerate(pages)
        }
    }


def test_it_follows_organization_pages():
    # Before, only the first page of organizations was read and the source
    # still read as OK, so every endpoint of the second organization was lost.
    api = FakeApi(
        pages=[([endpoint()], None), ([endpoint(id="TEST-ENDPOINT-0002")], None)],
        organizations=org_pages((["TEST-ORG-0001"], True), (["TEST-ORG-0002"], False)),
    )
    api.total = 1
    refs = sorted(o.ref for o in collector(api).collect())
    assert refs == ["TEST-ENDPOINT-0001", "TEST-ENDPOINT-0002"]
    assert any(url.endswith("/organizations?from=1") for url, _ in api.seen)


def test_a_short_organization_list_is_a_failure():
    api = FakeApi(organizations={"items": [{"id": "TEST-ORG-0001"}], "total_items": 2})
    with pytest.raises(SourceError, match="partial response"):
        collector(api).collect()


def test_an_organization_list_without_a_total_fails_the_source():
    api = FakeApi(organizations={"items": [{"id": "TEST-ORG-0001"}]})
    with pytest.raises(SourceError, match="malformed payload: total_items"):
        collector(api).collect()


def test_an_organization_next_page_on_another_host_never_gets_the_token():
    api = FakeApi(
        organizations={
            "items": [{"id": "TEST-ORG-0001"}],
            "total_items": 2,
            "next_page": "https://evil.example.net/organizations",
        }
    )
    with pytest.raises(SourceError, match="next_page"):
        collector(api).collect()
    assert not any("evil" in url for url, _ in api.seen)


@pytest.mark.parametrize("document", [{}, [], {"items": "x"}, {"items": ["x"]}])
def test_a_bad_organization_list_fails_the_source(document):
    api = FakeApi()
    api.organizations = document
    with pytest.raises(SourceError, match="malformed payload"):
        collector(api).collect()


def test_a_token_response_without_a_token_fails_the_source():
    with pytest.raises(SourceError, match="malformed payload: token"):
        collector(FakeApi(token={"nope": 1})).collect()


def test_a_transport_failure_propagates():
    def down(*_, **__):
        raise SourceError("timed out")

    with pytest.raises(SourceError, match="timed out"):
        collector(down).collect()


def test_missing_config_is_named():
    assert Action1Collector(BASE, None, "").missing() == [
        "KEEP_ACTION1_CLIENT_ID",
        "KEEP_ACTION1_CLIENT_SECRET",
    ]


def test_multiple_organizations_are_fetched_concurrently():
    barrier = threading.Barrier(2, timeout=2.0)

    def fetch(url, headers=None, body=None, **_):
        if url.endswith("/oauth2/token"):
            return {"access_token": "TEST-TOKEN"}
        if url == f"{BASE}/organizations":
            return {
                "items": [{"id": "TEST-ORG-0001"}, {"id": "TEST-ORG-0002"}],
                "total_items": 2,
            }
        if "/endpoints/managed/TEST-ORG-0001" in url:
            barrier.wait()
            return {"items": [endpoint(id="TEST-ENDPOINT-0001")], "total_items": 1}
        if "/endpoints/managed/TEST-ORG-0002" in url:
            barrier.wait()
            return {"items": [endpoint(id="TEST-ENDPOINT-0002")], "total_items": 1}
        raise AssertionError(f"unexpected URL: {url}")

    observations = collector(fetch).collect()
    assert [o.ref for o in observations] == ["TEST-ENDPOINT-0001", "TEST-ENDPOINT-0002"]


def test_multiple_organizations_preserve_organization_order():
    later_done = threading.Event()

    def fetch(url, headers=None, body=None, **_):
        if url.endswith("/oauth2/token"):
            return {"access_token": "TEST-TOKEN"}
        if url == f"{BASE}/organizations":
            return {
                "items": [
                    {"id": "TEST-ORG-0001"},
                    {"id": "TEST-ORG-0002"},
                    {"id": "TEST-ORG-0003"},
                ],
                "total_items": 3,
            }
        if "/endpoints/managed/TEST-ORG-0001" in url:
            assert later_done.wait(timeout=2.0)
            return {
                "items": [endpoint(id="TEST-ENDPOINT-0001"), endpoint(id="TEST-ENDPOINT-0002")],
                "total_items": 2,
            }
        if "/endpoints/managed/TEST-ORG-0002" in url:
            return {"items": [endpoint(id="TEST-ENDPOINT-0003")], "total_items": 1}
        if "/endpoints/managed/TEST-ORG-0003" in url:
            later_done.set()
            return {"items": [endpoint(id="TEST-ENDPOINT-0004")], "total_items": 1}
        raise AssertionError(f"unexpected URL: {url}")

    observations = collector(fetch).collect()
    assert [o.ref for o in observations] == [
        "TEST-ENDPOINT-0001",
        "TEST-ENDPOINT-0002",
        "TEST-ENDPOINT-0003",
        "TEST-ENDPOINT-0004",
    ]


def test_a_failing_organization_fails_closed():
    def fetch(url, headers=None, body=None, **_):
        if url.endswith("/oauth2/token"):
            return {"access_token": "TEST-TOKEN"}
        if url == f"{BASE}/organizations":
            return {
                "items": [{"id": "TEST-ORG-0001"}, {"id": "TEST-ORG-0002"}],
                "total_items": 2,
            }
        if "/endpoints/managed/TEST-ORG-0001" in url:
            return {"items": [endpoint(id="TEST-ENDPOINT-0001")], "total_items": 1}
        if "/endpoints/managed/TEST-ORG-0002" in url:
            raise SourceError("timed out")
        raise AssertionError(f"unexpected URL: {url}")

    with pytest.raises(SourceError, match="timed out"):
        collector(fetch).collect()


def test_missing_organization_id_fails_before_fetching_endpoints():
    seen_urls = []

    def fetch(url, headers=None, body=None, **_):
        seen_urls.append(url)
        if url.endswith("/oauth2/token"):
            return {"access_token": "TEST-TOKEN"}
        if url == f"{BASE}/organizations":
            return {
                "items": [{"id": "TEST-ORG-0001"}, {"name": "missing-id"}],
                "total_items": 2,
            }
        raise AssertionError(f"unexpected URL: {url}")

    with pytest.raises(SourceError, match="malformed payload: id"):
        collector(fetch).collect()
    assert not any("/endpoints/managed/" in url for url in seen_urls)


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("2026-01-02_03-04-05", datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)),
        ("  2026-01-02_03-04-05  ", datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)),
        ("2024-02-29_23-59-59", datetime(2024, 2, 29, 23, 59, 59, tzinfo=UTC)),
    ],
)
def test_last_seen_parses_valid_utc_timestamps(raw, expected):
    parsed = _last_seen(raw)
    assert parsed == expected
    assert parsed.tzinfo is UTC


@pytest.mark.parametrize(
    "raw",
    [
        None,
        "",
        "   ",
        1704164645,
        0,
        False,
        [],
        {},
        "2026-01-02T03:04:05Z",
        "2026-01-02 03:04:05",
        "2026-01-02",
        "2026-01-02_03-04-05Z",
        "2026-01-02_03-04-05 extra",
        "2026-02-30_03-04-05",
        "2026-13-01_00-00-00",
        "2026-01-02_25-00-00",
        "never",
    ],
)
def test_last_seen_returns_none_for_missing_non_string_or_malformed_values(raw):
    assert _last_seen(raw) is None


def test_malformed_last_seen_in_endpoint_stays_none_without_failing():
    [o] = collector(FakeApi(pages=[([endpoint(last_seen="2026-01-02T03:04:05Z")], None)])).collect()
    assert o.last_seen is None


def test_endpoint_pagination_succeeds_at_exact_max_pages(monkeypatch):
    monkeypatch.setattr(action1, "MAX_PAGES", 3)
    pages = [
        ([endpoint(id="TEST-ENDPOINT-0001")], f"{BASE}/endpoints/managed/TEST-ORG-0001?page=2"),
        ([endpoint(id="TEST-ENDPOINT-0002")], f"{BASE}/endpoints/managed/TEST-ORG-0001?page=3"),
        ([endpoint(id="TEST-ENDPOINT-0003")], None),
    ]
    api = FakeApi(pages=pages)
    observations = collector(api).collect()
    assert [o.ref for o in observations] == [
        "TEST-ENDPOINT-0001",
        "TEST-ENDPOINT-0002",
        "TEST-ENDPOINT-0003",
    ]


def test_endpoint_pagination_fails_when_exceeding_max_pages(monkeypatch):
    monkeypatch.setattr(action1, "MAX_PAGES", 3)
    fetched = []

    def fetch(url, headers=None, body=None, **_):
        fetched.append(url)
        if url.endswith("/oauth2/token"):
            return {"access_token": "TEST-TOKEN"}
        if url == f"{BASE}/organizations":
            return {"items": [{"id": "TEST-ORG-0001"}], "total_items": 1}
        page_num = sum(1 for seen in fetched if "/endpoints/managed/" in seen)
        return {
            "items": [endpoint(id=f"TEST-ENDPOINT-{page_num:04d}")],
            "total_items": 4,
            "next_page": f"{BASE}/endpoints/managed/TEST-ORG-0001?page={page_num + 1}",
        }

    with pytest.raises(SourceError, match="too many pages"):
        collector(fetch).collect()
    endpoint_requests = [url for url in fetched if "/endpoints/managed/" in url]
    assert len(endpoint_requests) == 3


def test_organization_pagination_fails_when_exceeding_max_pages(monkeypatch):
    monkeypatch.setattr(action1, "MAX_PAGES", 2)
    fetched = []

    def fetch(url, headers=None, body=None, **_):
        fetched.append(url)
        if url.endswith("/oauth2/token"):
            return {"access_token": "TEST-TOKEN"}
        org_page = sum(1 for seen in fetched if "/organizations" in seen)
        return {
            "items": [{"id": f"TEST-ORG-{org_page:04d}"}],
            "total_items": 3,
            "next_page": f"{BASE}/organizations?from={org_page}",
        }

    with pytest.raises(SourceError, match="too many pages"):
        collector(fetch).collect()
    org_requests = [url for url in fetched if "/organizations" in url]
    assert len(org_requests) == 2


def test_next_page_prefix_spoof_is_rejected():
    spoofed = f"{BASE}.evil.example.net/endpoints"
    api = FakeApi(pages=[([endpoint()], spoofed), ([], None)])
    with pytest.raises(SourceError, match="malformed payload: next_page"):
        collector(api).collect()
    assert not any("evil" in url for url, _ in api.seen)


def test_non_numeric_total_items_fails_endpoints():
    api = FakeApi(pages=[([endpoint()], None)], total="many")
    with pytest.raises(SourceError, match="malformed payload: total_items"):
        collector(api).collect()


def test_extra_items_beyond_total_items_fails_as_partial_response():
    api = FakeApi(
        pages=[([endpoint(id="TEST-ENDPOINT-0001"), endpoint(id="TEST-ENDPOINT-0002")], None)],
        total=1,
    )
    with pytest.raises(SourceError, match="partial response"):
        collector(api).collect()


def test_duplicate_organization_ids_across_pages_fail_as_partial_response():
    api = FakeApi(
        organizations=org_pages((["TEST-ORG-0001"], True), (["TEST-ORG-0001"], False)),
    )
    with pytest.raises(SourceError, match="partial response"):
        collector(api).collect()


def test_empty_organization_list_returns_no_observations():
    api = FakeApi(organizations={"items": [], "total_items": 0})
    assert collector(api).collect() == []
    assert not any("/endpoints/managed/" in url for url, _ in api.seen)


@pytest.mark.parametrize(
    "status,expected_online,reboot,expected_reboot",
    [
        ("Disconnected", False, "Yes", True),
        ("  connected  ", True, "  YES  ", True),
        ("  DISCONNECTED ", False, "  no ", False),
        ("Unknown", None, "Maybe", None),
        (None, None, None, None),
        (True, None, True, None),
    ],
)
def test_status_and_reboot_required_normalization(status, expected_online, reboot, expected_reboot):
    item = endpoint(status=status, reboot_required=reboot)
    [o] = collector(FakeApi(pages=[([item], None)])).collect()
    assert o.online is expected_online
    assert o.reboot_required is expected_reboot


def test_partial_count_dicts_preserve_known_and_unknown_sides():
    item = endpoint(missing_updates={"critical": 2}, vulnerabilities={"other": 0})
    [o] = collector(FakeApi(pages=[([item], None)])).collect()
    assert (o.updates_critical, o.updates_other) == (2, None)
    assert (o.vulns_critical, o.vulns_other) == (None, 0)


@pytest.mark.parametrize(
    "item",
    [
        endpoint(missing_updates={"critical": True}),
        endpoint(vulnerabilities={"other": False}),
    ],
)
def test_boolean_counts_fail_the_source(item):
    with pytest.raises(SourceError, match="malformed payload"):
        collector(FakeApi(pages=[([item], None)])).collect()


def test_observation_fallbacks_and_link_normalization():
    item_device_name = endpoint(name="  ", device_name="device-2.example", OS="", platform="Linux")
    item_id_only = endpoint(id="TEST-ENDPOINT-0002", name=None, OS=None)
    api = FakeApi(pages=[([item_device_name, item_id_only], None)])
    first, second = Action1Collector(f"{BASE}/", "TEST-ID", "TEST-SECRET", fetch=api).collect()
    assert first.name == "device-2.example"
    assert first.detail == "Linux"
    assert first.link == "https://action1.example.com"
    assert second.name == "TEST-ENDPOINT-0002"
    assert second.detail is None


def test_organization_id_is_url_quoted_in_endpoint_request():
    api = FakeApi(
        organizations={"items": [{"id": "TEST ORG/1"}], "total_items": 1},
        pages=[([endpoint()], None)],
    )
    collector(api).collect()
    endpoint_urls = [url for url, _ in api.seen if "/endpoints/managed/" in url]
    assert endpoint_urls == [f"{BASE}/endpoints/managed/TEST%20ORG%2F1?fields=*&limit=100"]


@pytest.mark.parametrize("token_doc", [[], "not-a-dict", {"access_token": "   "}])
def test_non_dict_or_blank_token_response_fails(token_doc):
    api = FakeApi()
    api.token = token_doc
    with pytest.raises(SourceError, match="malformed payload: token"):
        collector(api).collect()


@pytest.mark.parametrize("base_url", [None, "", "/"])
def test_missing_config_reports_empty_base_url(base_url):
    assert Action1Collector(base_url, "TEST-ID", "TEST-SECRET").missing() == [
        "KEEP_ACTION1_BASE_URL"
    ]


@pytest.mark.parametrize(
    "field,raw,expected",
    [
        ("machine_id", "TEST-MACHINE-0001", "test-machine-0001"),
        (
            "system_uuid",
            "  11111111-2222-3333-4444-ABCDEFABCDEF  ",
            "11111111-2222-3333-4444-abcdefabcdef",
        ),
        (
            "bios_uuid",
            "11111111-2222-3333-4444-555555555555",
            "11111111-2222-3333-4444-555555555555",
        ),
        ("uuid", "  TEST-UUID-0001\t", "test-uuid-0001"),
        ("UUID", "TEST-UUID-0002", "test-uuid-0002"),
        ("OS_id", "  TEST-OS-ID-0001  ", "test-os-id-0001"),
    ],
)
def test_machine_id_extracts_and_normalizes_supported_fields(field, raw, expected):
    [o] = collector(FakeApi(pages=[([endpoint(**{field: raw})], None)])).collect()
    assert o.machine_id == expected


@pytest.mark.parametrize(
    "raw",
    [
        None,
        "",
        "   ",
        123,
        False,
        [],
        {},
        "0",
        "none",
        "N/A",
        "Unknown",
        "Default String",
        "To Be Filled By O.E.M.",
        "00000000-0000-0000-0000-000000000000",
        "00000000000000000000000000000000",
        "ffffffff-ffff-ffff-ffff-ffffffffffff",
        "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF",
    ],
)
def test_machine_id_rejects_blank_placeholder_and_all_zero_or_all_f_values(raw):
    [o] = collector(FakeApi(pages=[([endpoint(system_uuid=raw)], None)])).collect()
    assert o.machine_id is None


def test_machine_id_falls_back_past_rejected_higher_precedence_fields():
    item = endpoint(
        machine_id="00000000-0000-0000-0000-000000000000",
        system_uuid="Unknown",
        bios_uuid="   ",
        OS_id="  11111111-2222-3333-4444-ABCDEFABCDEF  ",
    )
    [o] = collector(FakeApi(pages=[([item], None)])).collect()
    assert o.machine_id == "11111111-2222-3333-4444-abcdefabcdef"


def test_machine_id_prefers_higher_precedence_field_when_multiple_are_valid():
    item = endpoint(
        machine_id="TEST-MACHINE-0001",
        system_uuid="11111111-2222-3333-4444-555555555555",
        OS_id="TEST-OS-ID-0001",
    )
    [o] = collector(FakeApi(pages=[([item], None)])).collect()
    assert o.machine_id == "test-machine-0001"


def test_missing_machine_id_fields_leave_machine_id_none():
    [o] = collector(FakeApi(pages=[([endpoint()], None)])).collect()
    assert o.machine_id is None
