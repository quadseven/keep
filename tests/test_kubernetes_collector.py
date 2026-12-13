from datetime import UTC, datetime

import pytest

from keep.collectors.kubernetes import MAX_PAGES, KubernetesCollector
from keep.model import Kind, SourceError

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


def test_missing_config_is_named():
    assert KubernetesCollector(None, "").missing() == [
        "KEEP_KUBERNETES_BASE_URL",
        "KEEP_KUBERNETES_TOKEN",
    ]
    assert KubernetesCollector(BASE, "TEST-TOKEN").missing() == []


def test_it_reads_ready_not_ready_and_unknown_nodes():
    fetch = api(
        {
            "metadata": {},
            "items": [
                node("node-1.example", uid="TEST-UID-0001", ready_status="True"),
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
    n1, n2, n3, n4 = collector(fetch).collect()

    assert n1.source == "Kubernetes"
    assert n1.kind is Kind.COMPUTER
    assert n1.ref == "TEST-UID-0001"
    assert n1.name == "node-1.example"
    assert n1.machine_id == "TEST-MACHINE-0001"
    assert n1.detail == "Test Linux 24.04, 6.8.0-test, v1.31.0"
    assert n1.online is True
    assert n1.last_seen == datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)

    assert n2.ref == "node-2.example"
    assert n2.machine_id == "TEST-SYSUUID-0002"
    assert n2.detail == "Test Linux, v1.31.1"
    assert n2.online is False
    assert n2.last_seen == datetime(2026, 1, 2, 3, 6, 7, tzinfo=UTC)

    assert n3.online is None
    assert n3.last_seen is None

    assert n4.detail is None
    assert n4.online is None
    assert n4.last_seen is None

    for obs in (n1, n2, n3, n4):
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


@pytest.mark.parametrize("reason", ["timed out", "auth refused (HTTP 401)"])
def test_transport_and_auth_failures_propagate(reason):
    def down(*_, **__):
        raise SourceError(reason)

    with pytest.raises(SourceError, match=reason.replace("(", r"\(").replace(")", r"\)")):
        collector(down).collect()


@pytest.mark.parametrize(
    "document",
    [
        None,
        [],
        {},
        {"items": "not-a-list"},
        {"items": ["not-a-dict"]},
        {"metadata": "bad", "items": []},
        {"metadata": {"continue": 123}, "items": []},
        {"items": [{"metadata": "bad"}]},
        {"items": [{"metadata": {}}]},
        {"items": [{"metadata": {"name": "  "}}]},
        {"items": [{"metadata": {"name": "node-1.example"}, "status": "bad"}]},
        {"items": [{"metadata": {"name": "node-1.example"}, "status": {"nodeInfo": "bad"}}]},
        {"items": [{"metadata": {"name": "node-1.example"}, "status": {"conditions": "bad"}}]},
        {"items": [{"metadata": {"name": "node-1.example"}, "status": {"conditions": ["bad"]}}]},
    ],
)
def test_malformed_payloads_fail_the_source(document):
    with pytest.raises(SourceError, match="malformed payload"):
        collector(api(document)).collect()
