import inspect
from datetime import UTC, datetime

import pytest

from keep.collectors import beszel
from keep.collectors.beszel import MAX_PAGES, PER_PAGE, BeszelCollector
from keep.model import Kind, SourceError, SourceState
from keep.net import CONNECT_TIMEOUT, TOTAL_TIMEOUT, Limits, fetch_json
from keep.runner import Runner

BASE = "https://192.0.2.20:8090"


def system(
    name="host-1.example",
    *,
    system_id="TEST-SYS-0001",
    status="up",
    updated="2026-01-02 03:04:05.000Z",
    info=None,
    omit_info=False,
):
    record = {"name": name, "status": status, "updated": updated}
    if system_id is not None:
        record["id"] = system_id
    if not omit_info:
        record["info"] = (
            {
                "os": 0,
                "k": "6.8.0-test",
                "v": "0.0.1-test",
                "m": "Test CPU (test fixture)",
            }
            if info is None
            else info
        )
    return record


def page_doc(items, *, page=1, total_pages=1):
    return {
        "page": page,
        "perPage": PER_PAGE,
        "totalItems": len(items),
        "totalPages": total_pages,
        "items": items,
    }


def api(*pages):
    calls = []
    index = 0

    def fetch(url, headers=None, trust_pem=None, limits=None):
        nonlocal index
        calls.append((url, headers, trust_pem, limits))
        page = pages[index]
        index += 1
        return page

    fetch.calls = calls
    return fetch


def collector(fetch, cert_pem="TEST-CA-PEM"):
    return BeszelCollector(BASE, "TEST-TOKEN", cert_pem, fetch=fetch)


def test_fake_fetch_matches_fetch_json_signature():
    real_sig = inspect.signature(fetch_json)
    fake_sig = inspect.signature(api({}))
    url = f"{BASE}/api/collections/systems/records?perPage={PER_PAGE}&page=1"
    bound_real = real_sig.bind(url, headers={}, trust_pem=None, limits=Limits())
    bound_fake = fake_sig.bind(url, headers={}, trust_pem=None, limits=Limits())
    assert list(bound_real.arguments) == ["url", "headers", "trust_pem", "limits"]
    assert list(bound_fake.arguments) == ["url", "headers", "trust_pem", "limits"]


def test_missing_config_is_named():
    assert BeszelCollector(None, "").missing() == [
        "KEEP_BESZEL_BASE_URL",
        "KEEP_BESZEL_TOKEN",
    ]
    assert BeszelCollector(BASE, "   ").missing() == ["KEEP_BESZEL_TOKEN"]
    assert BeszelCollector("   ", "TEST-TOKEN").missing() == ["KEEP_BESZEL_BASE_URL"]
    assert BeszelCollector(BASE, "TEST-TOKEN").missing() == []


def test_repr_redacts_token():
    rendered = repr(BeszelCollector(BASE, "TEST-TOKEN", "TEST-CA-PEM"))
    assert "TEST-TOKEN" not in rendered
    assert "***" in rendered
    assert "token=None" in repr(BeszelCollector(BASE, None))


@pytest.mark.parametrize(
    "bad_url",
    [
        "file:///etc/passwd",
        "ftp://192.0.2.20:8090",
        "https://",
        "http:///api/collections/systems/records",
        "",
    ],
)
def test_invalid_base_url_fails_closed(bad_url):
    fetch = api(page_doc([system()]))
    with pytest.raises(SourceError, match="^invalid base URL$"):
        BeszelCollector(bad_url, "TEST-TOKEN", fetch=fetch).collect()
    assert fetch.calls == []


def test_runner_marks_unconfigured_collector_not_configured():
    runner = Runner([BeszelCollector(None, None)], 60)
    runner.collect_once()
    (record,), failures = runner.snapshot()

    assert record.name == "Beszel"
    assert record.state is SourceState.NOT_CONFIGURED
    assert record.reason == "missing KEEP_BESZEL_BASE_URL, KEEP_BESZEL_TOKEN"
    assert failures == []


def test_it_reads_an_up_system():
    fetch = api(page_doc([system("host-1.example", system_id="TEST-SYS-0001")]))
    (obs,) = collector(fetch).collect()

    assert (obs.source, obs.kind) == ("Beszel", Kind.COMPUTER)
    assert (obs.ref, obs.name) == ("TEST-SYS-0001", "host-1.example")
    assert obs.detail == "Linux, 6.8.0-test, 0.0.1-test, Test CPU (test fixture)"
    assert obs.online is True
    assert obs.last_seen == datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)


def test_it_reads_a_down_system_with_fallbacks():
    fetch = api(
        page_doc(
            [
                system(
                    "host-2.example",
                    system_id=None,
                    status="down",
                    updated="2026-01-02T05:06:07+02:00",
                    info={"os": "Test OS (test fixture)", "k": "", "v": "0.0.2-test"},
                )
            ]
        )
    )
    (obs,) = collector(fetch).collect()

    assert obs.ref == "host-2.example"
    assert obs.detail == "Test OS (test fixture), 0.0.2-test"
    assert obs.online is False
    assert obs.last_seen == datetime(2026, 1, 2, 3, 6, 7, tzinfo=UTC)


@pytest.mark.parametrize("status", ["paused", "pending", "other", "", None])
def test_non_binary_statuses_leave_online_unknown(status):
    fetch = api(page_doc([system("host-3.example", status=status, omit_info=True, updated="")]))
    (obs,) = collector(fetch).collect()

    assert obs.online is None
    assert obs.detail is None
    assert obs.last_seen is None


def test_naive_timestamp_normalizes_to_utc():
    fetch = api(page_doc([system("host-4.example", updated="2026-01-02T03:04:05")]))
    (obs,) = collector(fetch).collect()
    assert obs.last_seen == datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)


def test_it_leaves_unknown_counts_as_none():
    fetch = api(page_doc([system()]))
    (obs,) = collector(fetch).collect()

    assert obs.updates_critical is None
    assert obs.updates_other is None
    assert obs.vulns_critical is None
    assert obs.vulns_other is None
    assert obs.reboot_required is None


def test_it_sends_headers_trust_pem_and_limits():
    fetch = api(page_doc([system()]))
    collector(fetch, cert_pem="TEST-CA-PEM").collect()
    expected_url = f"{BASE}/api/collections/systems/records?perPage={PER_PAGE}&page=1"
    expected_limits = Limits(connect_timeout=CONNECT_TIMEOUT, total_timeout=TOTAL_TIMEOUT)
    assert fetch.calls == [
        (
            expected_url,
            {"Authorization": "Bearer TEST-TOKEN", "Accept": "application/json"},
            "TEST-CA-PEM",
            expected_limits,
        )
    ]


def test_it_paginates_across_multiple_pages():
    fetch = api(
        page_doc([system("host-1.example", system_id="TEST-SYS-0001")], page=1, total_pages=2),
        page_doc([system("host-2.example", system_id="TEST-SYS-0002")], page=2, total_pages=2),
    )
    observations = collector(fetch).collect()
    assert [o.name for o in observations] == ["host-1.example", "host-2.example"]
    assert fetch.calls[0][0] == f"{BASE}/api/collections/systems/records?perPage={PER_PAGE}&page=1"
    assert fetch.calls[1][0] == f"{BASE}/api/collections/systems/records?perPage={PER_PAGE}&page=2"


def test_single_page_terminates_without_extra_requests():
    fetch = api(
        page_doc([system("host-1.example")], page=1, total_pages=1),
        page_doc([system("host-2.example", system_id="TEST-SYS-0002")], page=2, total_pages=2),
    )
    observations = collector(fetch).collect()
    assert [o.name for o in observations] == ["host-1.example"]
    assert len(fetch.calls) == 1


@pytest.mark.parametrize("total_pages", [0, 1])
def test_empty_collection_returns_no_observations(total_pages):
    fetch = api(page_doc([], page=1, total_pages=total_pages))
    assert collector(fetch).collect() == []
    assert len(fetch.calls) == 1


def test_duplicate_system_names_across_pages_fail_the_source():
    fetch = api(
        page_doc([system("host-1.example", system_id="TEST-SYS-0001")], page=1, total_pages=2),
        page_doc([system("host-1.example", system_id="TEST-SYS-0002")], page=2, total_pages=2),
    )
    with pytest.raises(SourceError, match="^malformed payload: duplicate system$"):
        collector(fetch).collect()


def test_duplicate_system_ids_across_pages_fail_the_source():
    fetch = api(
        page_doc([system("host-1.example", system_id="TEST-SYS-0001")], page=1, total_pages=2),
        page_doc([system("host-2.example", system_id="TEST-SYS-0001")], page=2, total_pages=2),
    )
    with pytest.raises(SourceError, match="^malformed payload: duplicate system$"):
        collector(fetch).collect()


def test_too_many_pages_declared_fails_closed():
    fetch = api(page_doc([system()], page=1, total_pages=MAX_PAGES + 1))
    with pytest.raises(SourceError, match="^too many pages$"):
        collector(fetch).collect()
    assert len(fetch.calls) == 1


def test_too_many_pages_loop_bound_fails_closed():
    calls = 0

    def infinite(url, headers=None, trust_pem=None, limits=None):
        nonlocal calls
        calls += 1
        return page_doc(
            [system(f"host-{calls}.example", system_id=f"TEST-SYS-{calls:04d}")],
            page=calls,
            total_pages=calls + 1,
        )

    with pytest.raises(SourceError, match="^too many pages$"):
        collector(infinite).collect()
    assert calls == MAX_PAGES


def test_too_many_systems_fails_the_source(monkeypatch):
    monkeypatch.setattr(beszel, "MAX_SYSTEMS", 2)
    fetch = api(
        page_doc(
            [
                system("host-1.example", system_id="TEST-SYS-0001"),
                system("host-2.example", system_id="TEST-SYS-0002"),
            ],
            page=1,
            total_pages=2,
        ),
        page_doc(
            [system("host-3.example", system_id="TEST-SYS-0003")],
            page=2,
            total_pages=2,
        ),
    )
    with pytest.raises(SourceError, match="^too many systems$"):
        collector(fetch).collect()
    assert len(fetch.calls) == 2


@pytest.mark.parametrize("reason", ["timed out", "auth refused (HTTP 401)"])
def test_transport_and_auth_failures_propagate(reason):
    def down(*_, **__):
        raise SourceError(reason)

    with pytest.raises(SourceError) as exc_info:
        collector(down).collect()
    assert str(exc_info.value) == reason


@pytest.mark.parametrize(
    ("document", "expected_message"),
    [
        (None, "malformed payload: systems"),
        ([], "malformed payload: systems"),
        ({}, "malformed payload: systems"),
        ({"items": "not-a-list", "page": 1, "totalPages": 1}, "malformed payload: systems"),
        ({"items": ["not-a-dict"], "page": 1, "totalPages": 1}, "malformed payload: systems"),
        ({"items": [], "page": "1", "totalPages": 0}, "malformed payload: page"),
        ({"items": [], "page": True, "totalPages": 0}, "malformed payload: page"),
        ({"items": [], "page": 2, "totalPages": 2}, "malformed payload: page"),
        ({"items": [], "page": 1, "totalPages": -1}, "malformed payload: totalPages"),
        ({"items": [], "page": 1, "totalPages": "1"}, "malformed payload: totalPages"),
        ({"items": [], "page": 1, "totalPages": False}, "malformed payload: totalPages"),
        (page_doc([system()], page=1, total_pages=0), "malformed payload: totalPages"),
        (page_doc([{}]), "malformed payload: name"),
        (page_doc([{"name": "  "}]), "malformed payload: name"),
        (page_doc([{"name": "host-1.example", "id": 123}]), "malformed payload: id"),
        (page_doc([{"name": "host-1.example", "status": 123}]), "malformed payload: status"),
        (page_doc([{"name": "host-1.example", "info": "bad"}]), "malformed payload: info"),
        (page_doc([{"name": "host-1.example", "info": {"os": True}}]), "malformed payload: info"),
        (page_doc([{"name": "host-1.example", "info": {"os": []}}]), "malformed payload: info"),
        (page_doc([{"name": "host-1.example", "updated": 123}]), "malformed payload: updated"),
        (
            page_doc([{"name": "host-1.example", "updated": "not-a-date"}]),
            "malformed payload: updated",
        ),
    ],
)
def test_malformed_payloads_fail_the_source(document, expected_message):
    with pytest.raises(SourceError) as exc_info:
        collector(api(document)).collect()
    assert str(exc_info.value) == expected_message
