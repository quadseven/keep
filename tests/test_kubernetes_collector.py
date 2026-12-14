import inspect
from datetime import UTC, datetime

import pytest

from keep.collectors import kubernetes
from keep.collectors.kubernetes import MAX_PAGES, KubernetesCollector
from keep.model import Kind, SourceError, SourceState
from keep.net import fetch_json
from keep.runner import Runner

BASE = "https://192.0.2.10:6443"


def node(
    name="node-1.example",
    *,
    uid="TEST-UID-0001",
    machine_id="TEST-MACHINE-0001",
    system_uuid="TEST-SYSUUID-0001",
    os_image="Test Linux 24.04",
    kernel="6.8.0-test",
    kubelet="v1.31.0",
    ready_status="True",
    heartbeat="2026-01-02T03:04:05Z",
):
    metadata = {"name": name}
    if uid is not None:
        metadata["uid"] = uid
    node_info = {}
    if machine_id is not None:
        node_info["machineID"] = machine_id
    if system_uuid is not None:
        node_info["systemUUID"] = system_uuid
    if os_image is not None:
        node_info["osImage"] = os_image
    if kernel is not None:
        node_info["kernelVersion"] = kernel
    if kubelet is not None:
        node_info["kubeletVersion"] = kubelet
    conditions = []
    if ready_status is not None:
        entry = {"type": "Ready", "status": ready_status}
        if heartbeat is not None:
            entry["lastHeartbeatTime"] = heartbeat
        conditions.append(entry)
    return {
        "metadata": metadata,
        "status": {"nodeInfo": node_info, "conditions": conditions},
    }


def api(*pages):
    calls = []
    index = 0

    def fetch(url, headers=None, trust_pem=None):
        nonlocal index
        calls.append((url, headers, trust_pem))
        page = pages[index]
        index += 1
        return page

    fetch.calls = calls
    return fetch


def collector(fetch, cert_pem="TEST-CA-PEM"):
    return KubernetesCollector(BASE, "TEST-TOKEN", cert_pem, fetch=fetch)


def test_fake_fetch_matches_fetch_json_signature():
    real_sig = inspect.signature(fetch_json)
    fake_sig = inspect.signature(api({}))
    bound_real = real_sig.bind(f"{BASE}/api/v1/nodes", headers={}, trust_pem=None)
    bound_fake = fake_sig.bind(f"{BASE}/api/v1/nodes", headers={}, trust_pem=None)
    assert list(bound_real.arguments) == ["url", "headers", "trust_pem"]
    assert list(bound_fake.arguments) == ["url", "headers", "trust_pem"]


def test_missing_config_is_named():
    assert KubernetesCollector(None, "").missing() == [
        "KEEP_KUBERNETES_BASE_URL",
        "KEEP_KUBERNETES_TOKEN",
    ]
    assert KubernetesCollector(BASE, "TEST-TOKEN").missing() == []


def test_repr_redacts_token():
    rendered = repr(KubernetesCollector(BASE, "TEST-TOKEN", "TEST-CA-PEM"))
    assert "TEST-TOKEN" not in rendered
    assert "***" in rendered
    assert "token=None" in repr(KubernetesCollector(BASE, None))


@pytest.mark.parametrize(
    "bad_url",
    [
        "file:///etc/passwd",
        "ftp://192.0.2.10:6443",
        "https://",
        "http:///api/v1/nodes",
        "",
    ],
)
def test_invalid_base_url_fails_closed(bad_url):
    fetch = api({"items": [node()]})
    with pytest.raises(SourceError, match="^invalid base URL$"):
        KubernetesCollector(bad_url, "TEST-TOKEN", fetch=fetch).collect()
    assert fetch.calls == []


def test_runner_marks_unconfigured_collector_not_configured():
    runner = Runner([KubernetesCollector(None, None)], 60)
    runner.collect_once()
    (record,), failures = runner.snapshot()

    assert record.name == "Kubernetes"
    assert record.state is SourceState.NOT_CONFIGURED
    assert record.reason == "missing KEEP_KUBERNETES_BASE_URL, KEEP_KUBERNETES_TOKEN"
    assert failures == []


def test_it_reads_a_ready_node():
    fetch = api({"metadata": {}, "items": [node("node-1.example", uid="TEST-UID-0001")]})
    (obs,) = collector(fetch).collect()

    assert (obs.source, obs.kind) == ("Kubernetes", Kind.COMPUTER)
    assert obs.ref == "TEST-UID-0001"
    assert obs.name == "node-1.example"
    assert obs.machine_id == "TEST-MACHINE-0001"
    assert obs.detail == "Test Linux 24.04, 6.8.0-test, v1.31.0"
    assert obs.online is True
    assert obs.last_seen == datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)


def test_it_reads_a_not_ready_node_with_fallbacks():
    fetch = api(
        {
            "metadata": {},
            "items": [
                node(
                    "node-2.example",
                    uid=None,
                    machine_id="",
                    system_uuid="TEST-SYSUUID-0002",
                    os_image="Test Linux",
                    kernel="",
                    kubelet="v1.31.1",
                    ready_status="False",
                    heartbeat="2026-01-02T05:06:07+02:00",
                ),
            ],
        }
    )
    (obs,) = collector(fetch).collect()

    assert obs.ref == "node-2.example"
    assert obs.machine_id == "TEST-SYSUUID-0002"
    assert obs.detail == "Test Linux, v1.31.1"
    assert obs.online is False
    assert obs.last_seen == datetime(2026, 1, 2, 3, 6, 7, tzinfo=UTC)


def test_it_leaves_unknown_and_absent_ready_conditions_unknown():
    fetch = api(
        {
            "metadata": {},
            "items": [
                node(
                    "node-3.example",
                    uid="TEST-UID-0003",
                    ready_status="Unknown",
                    heartbeat="not-a-date",
                ),
                node(
                    "node-4.example",
                    uid="TEST-UID-0004",
                    os_image="",
                    kernel="",
                    kubelet="",
                    ready_status=None,
                ),
            ],
        }
    )
    n3, n4 = collector(fetch).collect()

    assert n3.online is None
    assert n3.last_seen is None
    assert n4.detail is None
    assert n4.online is None
    assert n4.last_seen is None


def test_it_leaves_unknown_counts_as_none():
    fetch = api({"metadata": {}, "items": [node("node-1.example", uid="TEST-UID-0001")]})
    (obs,) = collector(fetch).collect()

    assert obs.updates_critical is None
    assert obs.updates_other is None
    assert obs.vulns_critical is None
    assert obs.vulns_other is None
    assert obs.reboot_required is None


def test_it_sends_headers_and_forwards_trust_pem():
    fetch = api({"items": [node()]})
    collector(fetch, cert_pem="TEST-CA-PEM").collect()
    assert fetch.calls == [
        (
            f"{BASE}/api/v1/nodes",
            {"Authorization": "Bearer TEST-TOKEN", "Accept": "application/json"},
            "TEST-CA-PEM",
        )
    ]


def test_it_follows_continue_pagination():
    fetch = api(
        {"metadata": {"continue": "page+2/token="}, "items": [node("node-1.example")]},
        {"metadata": {"continue": ""}, "items": [node("node-2.example", uid="TEST-UID-0002")]},
    )
    observations = collector(fetch).collect()
    assert [o.name for o in observations] == ["node-1.example", "node-2.example"]
    assert fetch.calls[0][0] == f"{BASE}/api/v1/nodes"
    assert fetch.calls[1][0] == f"{BASE}/api/v1/nodes?continue=page%2B2%2Ftoken%3D"


@pytest.mark.parametrize("bad_token", ["   ", 123])
def test_invalid_continue_token_fails_closed(bad_token):
    fetch = api(
        {"metadata": {"continue": bad_token}, "items": [node("node-1.example")]},
        {"metadata": {}, "items": [node("node-2.example", uid="TEST-UID-0002")]},
    )
    with pytest.raises(SourceError, match="^malformed payload: continue$"):
        collector(fetch).collect()
    assert len(fetch.calls) == 1


@pytest.mark.parametrize("metadata", [{}, {"continue": ""}, {"continue": None}])
def test_empty_or_omitted_continue_terminates_pagination(metadata):
    fetch = api(
        {"metadata": metadata, "items": [node("node-1.example")]},
        {"metadata": {}, "items": [node("node-2.example", uid="TEST-UID-0002")]},
    )
    observations = collector(fetch).collect()
    assert [o.name for o in observations] == ["node-1.example"]
    assert len(fetch.calls) == 1


def test_missing_metadata_key_terminates_pagination():
    fetch = api(
        {"items": [node("node-1.example")]},
        {"metadata": {}, "items": [node("node-2.example", uid="TEST-UID-0002")]},
    )
    observations = collector(fetch).collect()
    assert [o.name for o in observations] == ["node-1.example"]
    assert len(fetch.calls) == 1


def test_empty_collection_returns_no_observations():
    fetch = api({"metadata": {}, "items": []})
    assert collector(fetch).collect() == []
    assert len(fetch.calls) == 1


def test_duplicate_node_names_fail_the_source():
    fetch = api(
        {"metadata": {"continue": "next"}, "items": [node("node-1.example")]},
        {"metadata": {}, "items": [node("node-1.example", uid="TEST-UID-0002")]},
    )
    with pytest.raises(SourceError, match="duplicate node"):
        collector(fetch).collect()


def test_too_many_pages_fails_the_source():
    calls = 0

    def infinite(url, headers=None, trust_pem=None):
        nonlocal calls
        calls += 1
        return {"metadata": {"continue": f"tok-{calls}"}, "items": [node(f"node-{calls}.example")]}

    with pytest.raises(SourceError, match="too many pages"):
        collector(infinite).collect()
    assert calls == MAX_PAGES


def test_too_many_nodes_fails_the_source(monkeypatch):
    monkeypatch.setattr(kubernetes, "MAX_NODES", 2)
    fetch = api(
        {
            "metadata": {"continue": "next"},
            "items": [
                node("node-1.example", uid="TEST-UID-0001"),
                node("node-2.example", uid="TEST-UID-0002"),
            ],
        },
        {
            "metadata": {},
            "items": [node("node-3.example", uid="TEST-UID-0003")],
        },
    )
    with pytest.raises(SourceError, match="^too many nodes$"):
        collector(fetch).collect()
    assert len(fetch.calls) == 2


@pytest.mark.parametrize("reason", ["timed out", "auth refused (HTTP 401)"])
def test_transport_and_auth_failures_propagate(reason):
    def down(*_, **__):
        raise SourceError(reason)

    with pytest.raises(SourceError, match=reason.replace("(", r"\(").replace(")", r"\)")):
        collector(down).collect()


@pytest.mark.parametrize(
    ("document", "expected_message"),
    [
        (None, "malformed payload: nodes"),
        ([], "malformed payload: nodes"),
        ({}, "malformed payload: nodes"),
        ({"items": "not-a-list"}, "malformed payload: nodes"),
        ({"items": ["not-a-dict"]}, "malformed payload: nodes"),
        ({"metadata": "bad", "items": []}, "malformed payload: metadata"),
        ({"metadata": {"continue": 123}, "items": []}, "malformed payload: continue"),
        ({"items": [{"metadata": "bad"}]}, "malformed payload: metadata"),
        ({"items": [{"metadata": {}}]}, "malformed payload: name"),
        ({"items": [{"metadata": {"name": "  "}}]}, "malformed payload: name"),
        (
            {"items": [{"metadata": {"name": "node-1.example"}, "status": "bad"}]},
            "malformed payload: status",
        ),
        (
            {"items": [{"metadata": {"name": "node-1.example"}, "status": {"nodeInfo": "bad"}}]},
            "malformed payload: nodeInfo",
        ),
        (
            {"items": [{"metadata": {"name": "node-1.example"}, "status": {"conditions": "bad"}}]},
            "malformed payload: conditions",
        ),
        (
            {
                "items": [
                    {"metadata": {"name": "node-1.example"}, "status": {"conditions": ["bad"]}}
                ]
            },
            "malformed payload: conditions",
        ),
    ],
)
def test_malformed_payloads_fail_the_source(document, expected_message):
    with pytest.raises(SourceError) as exc_info:
        collector(api(document)).collect()
    assert str(exc_info.value) == expected_message
