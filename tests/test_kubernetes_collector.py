import inspect
from datetime import UTC, datetime
from itertools import chain

import pytest

from keep.collectors import kubernetes
from keep.collectors.kubernetes import MAX_PAGES, KubernetesCollector
from keep.inventory import build
from keep.model import Kind, SourceError, SourceRecord, SourceState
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
    fetch = api(
        {"metadata": {}, "items": [node("node-1.example", uid="TEST-UID-0001")]},
        pods_page(),
    )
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
        },
        pods_page(),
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
        },
        pods_page(),
    )
    n3, n4 = collector(fetch).collect()

    assert n3.online is None
    assert n3.last_seen is None
    assert n4.detail is None
    assert n4.online is None
    assert n4.last_seen is None


def test_it_leaves_unknown_counts_as_none():
    fetch = api(
        {"metadata": {}, "items": [node("node-1.example", uid="TEST-UID-0001")]},
        pods_page(),
    )
    (obs,) = collector(fetch).collect()

    assert obs.updates_critical is None
    assert obs.updates_other is None
    assert obs.vulns_critical is None
    assert obs.vulns_other is None
    assert obs.reboot_required is None


def test_it_sends_headers_and_forwards_trust_pem():
    fetch = api({"items": [node()]}, {"items": []})
    collector(fetch, cert_pem="TEST-CA-PEM").collect()
    assert fetch.calls == [
        (
            f"{BASE}/api/v1/nodes",
            {"Authorization": "Bearer TEST-TOKEN", "Accept": "application/json"},
            "TEST-CA-PEM",
        ),
        (
            f"{BASE}/api/v1/pods",
            {"Authorization": "Bearer TEST-TOKEN", "Accept": "application/json"},
            "TEST-CA-PEM",
        ),
    ]


def test_it_follows_continue_pagination():
    fetch = api(
        {"metadata": {"continue": "page+2/token="}, "items": [node("node-1.example")]},
        {"metadata": {"continue": ""}, "items": [node("node-2.example", uid="TEST-UID-0002")]},
        pods_page(),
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
        pods_page(pod("web-1", uid="TEST-POD-UID-0002")),
    )
    observations = collector(fetch).collect()
    assert [o.name for o in observations] == ["node-1.example", "web-1"]
    assert [c[0] for c in fetch.calls if "/nodes" in c[0]] == [f"{BASE}/api/v1/nodes"]


def test_missing_metadata_key_terminates_pagination():
    fetch = api(
        {"items": [node("node-1.example")]},
        pods_page(pod("web-1", uid="TEST-POD-UID-0002")),
    )
    observations = collector(fetch).collect()
    assert [o.name for o in observations] == ["node-1.example", "web-1"]
    assert [c[0] for c in fetch.calls if "/nodes" in c[0]] == [f"{BASE}/api/v1/nodes"]


def test_empty_collection_returns_no_observations():
    fetch = api({"metadata": {}, "items": []}, pods_page())
    assert collector(fetch).collect() == []
    assert [c[0] for c in fetch.calls if "/nodes" in c[0]] == [f"{BASE}/api/v1/nodes"]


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


def pod(
    name="web-1",
    *,
    uid="TEST-POD-UID-0001",
    namespace="test",
    container="app",
    image_id="sha256:" + "a1b2c3d4" * 8,
    ready_status="True",
    transition="2026-01-02T03:04:05Z",
    owner=None,
    containers=None,
    with_status=True,
    phase=None,
):
    """A synthetic pod. owner is (kind, name, uid) or None."""
    metadata = {"name": name, "namespace": namespace}
    if uid is not None:
        metadata["uid"] = uid
    if owner is not None:
        kind, owner_name, owner_uid = owner
        metadata["ownerReferences"] = [
            {"kind": kind, "name": owner_name, "uid": owner_uid, "controller": True}
        ]
    conditions = []
    if ready_status is not None:
        entry = {"type": "Ready", "status": ready_status}
        if transition is not None:
            entry["lastTransitionTime"] = transition
        conditions.append(entry)
    status = {"conditions": conditions}
    if with_status:
        statuses = []
        if containers is None:
            entries = [(container, image_id)]
        else:
            entries = containers
        for entry_name, entry_image in entries:
            status_entry = {"name": entry_name, "image": "registry.example/app:v1"}
            if entry_image is not None:
                status_entry["imageID"] = entry_image
            statuses.append(status_entry)
        status["containerStatuses"] = statuses
    else:
        if containers is None:
            declared = [{"name": container, "image": "registry.example/app:v1"}]
        else:
            declared = [
                {"name": entry_name, "image": "registry.example/app:v1"}
                for entry_name, _ in containers
            ]
        status["containerStatuses"] = []
        if phase is not None:
            status["phase"] = phase
        return {
            "metadata": metadata,
            "spec": {"containers": declared},
            "status": status,
        }
    if phase is not None:
        status["phase"] = phase
    return {"metadata": metadata, "status": status}


def nodes_page(*nodes):
    return {"metadata": {}, "items": list(nodes)}


def pods_page(*pods, token=None):
    document = {"items": list(pods)}
    document["metadata"] = {} if token is None else {"continue": token}
    return document


def both_collector(fetch, cert_pem="TEST-CA-PEM"):
    return collector(fetch, cert_pem)


def test_it_reads_a_ready_workload_with_digest_and_parent():
    fetch = api(
        nodes_page(node("node-1.example")),
        pods_page(
            pod(
                "web-1",
                uid="TEST-POD-UID-0001",
                namespace="team-a",
                container="app",
                image_id="containerd://sha256:" + "a1b2c3d4" * 8,
                owner=("ReplicaSet", "web", "TEST-RS-UID-0001"),
            ),
        ),
    )
    observations = both_collector(fetch).collect()

    assert len(observations) == 2
    workload = observations[1]
    assert (workload.source, workload.kind) == ("Kubernetes", Kind.WORKLOAD)
    assert workload.name == "web-1"
    assert workload.ref == "TEST-POD-UID-0001:app"
    assert workload.detail == "container app in namespace team-a"
    assert workload.image_digest == "sha256:" + "a1b2c3d4" * 8
    assert workload.parent_ref == "TEST-RS-UID-0001"
    assert workload.parent_name == "web"
    assert workload.online is True
    assert workload.last_seen == datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)


def test_a_bare_pod_is_its_own_parent():
    fetch = api(nodes_page(), pods_page(pod("lonely-1", uid="TEST-POD-UID-0002", owner=None)))
    (workload,) = both_collector(fetch).collect()
    assert workload.parent_ref == "TEST-POD-UID-0002"
    assert workload.parent_name == "lonely-1"


def test_an_unready_workload_reports_false_readiness():
    fetch = api(
        nodes_page(),
        pods_page(
            pod(
                "web-2",
                uid="TEST-POD-UID-0003",
                ready_status="False",
                transition="2026-01-02T05:06:07Z",
            ),
        ),
    )
    (workload,) = both_collector(fetch).collect()
    assert workload.online is False
    assert workload.last_seen == datetime(2026, 1, 2, 5, 6, 7, tzinfo=UTC)


def test_a_succeeded_pod_is_not_a_running_workload():
    # A finished run is not a running workload: it must never surface as an
    # unready finding (job history lingers until the cluster garbage-collects).
    fetch = api(
        nodes_page(node("node-1.example")),
        pods_page(
            pod(
                "job-1",
                uid="TEST-POD-DONE-0001",
                namespace="batch",
                phase="Succeeded",
                ready_status="False",
            ),
        ),
    )
    observations = both_collector(fetch).collect()
    assert [item.name for item in observations] == ["node-1.example"]
    assert not any(item.kind is Kind.WORKLOAD for item in observations)


def test_a_failed_pod_still_reads_unready():
    fetch = api(
        nodes_page(),
        pods_page(
            pod(
                "job-2",
                uid="TEST-POD-FAIL-0001",
                namespace="batch",
                phase="Failed",
                ready_status="False",
                transition="2026-01-02T05:06:07Z",
            ),
        ),
    )
    (workload,) = both_collector(fetch).collect()
    assert workload.online is False
    assert workload.last_seen == datetime(2026, 1, 2, 5, 6, 7, tzinfo=UTC)


def test_workload_counts_stay_unknown_never_zero():
    fetch = api(nodes_page(), pods_page(pod("web-3", uid="TEST-POD-UID-0004")))
    (workload,) = both_collector(fetch).collect()
    assert workload.updates_critical is None
    assert workload.updates_other is None
    assert workload.vulns_critical is None
    assert workload.vulns_other is None
    assert workload.serial is None
    assert workload.machine_id is None
    assert workload.macs == ()


def test_each_container_is_its_own_workload():
    digest_a = "sha256:" + "a1b2c3d4" * 8
    digest_b = "sha256:" + "0e1f2e3d" * 8
    fetch = api(
        nodes_page(),
        pods_page(
            pod(
                "multi-1",
                uid="TEST-POD-UID-0005",
                containers=[("app", digest_a), ("sidecar", digest_b)],
            ),
        ),
    )
    workloads = both_collector(fetch).collect()
    assert [w.ref for w in workloads] == ["TEST-POD-UID-0005:app", "TEST-POD-UID-0005:sidecar"]
    assert [w.image_digest for w in workloads] == [digest_a, digest_b]


def test_an_image_id_without_a_digest_leaves_the_digest_unknown():
    fetch = api(
        nodes_page(),
        pods_page(
            pod("web-4", uid="TEST-POD-UID-0006", image_id="docker://registry.example/app:v1"),
        ),
    )
    (workload,) = both_collector(fetch).collect()
    assert workload.image_digest is None


def test_a_pending_pod_falls_back_to_declared_containers_with_unknown_digest():
    fetch = api(
        nodes_page(),
        pods_page(pod("pending-1", uid="TEST-POD-UID-0007", with_status=False, ready_status=None)),
    )
    (workload,) = both_collector(fetch).collect()
    assert workload.ref == "TEST-POD-UID-0007:app"
    assert workload.image_digest is None
    assert workload.online is None


def test_it_follows_pod_pagination():
    fetch = api(
        nodes_page(node("node-1.example")),
        pods_page(pod("web-1", uid="TEST-POD-UID-0001"), token="page+2/token="),
        pods_page(pod("web-2", uid="TEST-POD-UID-0002")),
    )
    observations = both_collector(fetch).collect()
    assert [o.name for o in observations] == ["node-1.example", "web-1", "web-2"]
    assert fetch.calls[1][0] == f"{BASE}/api/v1/pods"
    assert fetch.calls[2][0] == f"{BASE}/api/v1/pods?continue=page%2B2%2Ftoken%3D"


def test_two_namespaces_may_hold_the_same_pod_label():
    fetch = api(
        nodes_page(),
        pods_page(
            pod("web-1", uid="TEST-POD-UID-0001", namespace="team-a"),
            pod("web-1", uid="TEST-POD-UID-0002", namespace="team-b"),
        ),
    )
    workloads = both_collector(fetch).collect()
    assert len(workloads) == 2
    assert {w.ref for w in workloads} == {"TEST-POD-UID-0001:app", "TEST-POD-UID-0002:app"}


def test_a_failed_pod_page_fails_the_whole_read():
    fetch = api(
        nodes_page(node("node-1.example")),
        pods_page(pod("web-1", uid="TEST-POD-UID-0001"), token="next"),
        {"metadata": {}, "items": "not-a-list"},
    )
    with pytest.raises(SourceError, match="malformed payload: nodes"):
        both_collector(fetch).collect()
    assert len(fetch.calls) == 3


def test_missing_pod_permission_fails_the_source():
    fetch = api(nodes_page(node("node-1.example")))

    def forbidden(url, headers=None, trust_pem=None):
        raise SourceError("auth refused (HTTP 403)")

    collector_with_pods = both_collector(fetch)
    collector_with_pods.fetch = forbidden
    with pytest.raises(SourceError, match="^auth refused \\(HTTP 403\\)$"):
        collector_with_pods.collect()


def test_duplicate_pod_uids_fail_the_source():
    fetch = api(
        nodes_page(),
        pods_page(
            pod("web-1", uid="TEST-POD-UID-0001", namespace="team-a"),
            pod("web-1", uid="TEST-POD-UID-0001", namespace="team-b"),
        ),
    )
    with pytest.raises(SourceError, match="duplicate pod"):
        both_collector(fetch).collect()


def test_too_many_pods_fails_the_source(monkeypatch):
    monkeypatch.setattr(kubernetes, "MAX_PODS", 1)
    fetch = api(
        nodes_page(),
        pods_page(
            pod("web-1", uid="TEST-POD-UID-0001"),
            pod("web-2", uid="TEST-POD-UID-0002"),
        ),
    )
    with pytest.raises(SourceError, match="^too many pods$"):
        both_collector(fetch).collect()
    assert len(fetch.calls) == 2


@pytest.mark.parametrize(
    ("document", "expected_message"),
    [
        (
            {"items": [{"metadata": {"name": "web-1", "namespace": "test"}, "status": "bad"}]},
            "malformed payload: status",
        ),
        (
            {
                "items": [
                    {
                        "metadata": {"name": "web-1", "namespace": "test"},
                        "status": {"containerStatuses": "bad"},
                    }
                ]
            },
            "malformed payload: containerStatuses",
        ),
        (
            {
                "items": [
                    {
                        "metadata": {"name": "web-1", "namespace": "test"},
                        "spec": "bad",
                        "status": {},
                    }
                ]
            },
            "malformed payload: spec",
        ),
        (
            {
                "items": [
                    {
                        "metadata": {"name": "web-1", "namespace": "test"},
                        "spec": {"containers": "bad"},
                        "status": {},
                    }
                ]
            },
            "malformed payload: containers",
        ),
        (
            {
                "items": [
                    {
                        "metadata": {
                            "name": "web-1",
                            "namespace": "test",
                            "ownerReferences": "bad",
                        },
                        "status": {},
                    }
                ]
            },
            "malformed payload: ownerReferences",
        ),
    ],
)
def test_malformed_pods_fail_the_source(document, expected_message):
    with pytest.raises(SourceError) as exc_info:
        collector(api(nodes_page(), document)).collect()
    assert str(exc_info.value) == expected_message


def test_a_failed_pod_read_reports_a_gap_and_keeps_prior_readings_stale():
    documents = [
        nodes_page(node("node-1.example")),
        pods_page(pod("web-1", uid="TEST-POD-UID-0001")),
    ]
    calls = 0

    def fetch(url, headers=None, trust_pem=None):
        nonlocal calls
        calls += 1
        if calls > 2:
            raise SourceError("auth refused (HTTP 403)")
        return documents[calls - 1]

    runner = Runner([KubernetesCollector(BASE, "TEST-TOKEN", fetch=fetch)], 60)
    runner.collect_once()
    (record,), _ = runner.snapshot()
    assert record.state is SourceState.OK
    assert len(record.observations) == 2

    runner.collect_once()
    (record,), failures = runner.snapshot()
    assert record.state is SourceState.FAILED
    assert record.reason == "auth refused (HTTP 403)"
    assert record.last_success is not None
    assert len(record.observations) == 2
    assert [failure.reason for failure in failures] == ["auth refused (HTTP 403)"]


def test_duplicate_container_names_fail_the_source():
    digest_a = "sha256:" + "a1b2c3d4" * 8
    fetch = api(
        nodes_page(),
        pods_page(
            pod(
                "multi-2",
                uid="TEST-POD-UID-0008",
                containers=[("app", digest_a), ("app", digest_a)],
            ),
        ),
    )
    with pytest.raises(SourceError, match="duplicate container"):
        both_collector(fetch).collect()


@pytest.mark.parametrize("placeholder", ["uninitialized", "0" * 32, "None", "f" * 32])
def test_nodes_with_a_placeholder_id_stay_apart(placeholder):
    names = [f"node-{n}.example" for n in (1, 2, 3)]
    fetch = api(
        {
            "metadata": {},
            "items": [
                node(name, uid=name, machine_id=placeholder, system_uuid=placeholder)
                for name in names
            ],
        },
        pods_page(),
    )
    observations = collector(fetch).collect()
    assert [o.machine_id for o in observations] == [None, None, None]
    record = SourceRecord(name="Kubernetes", state=SourceState.OK, observations=observations)
    view = build([record], datetime(2026, 1, 2, 3, 5, tzinfo=UTC))
    assert sorted(d.name for d in chain(view.attention, view.unknown, view.healthy)) == names


def test_a_node_with_a_placeholder_machine_id_is_known_by_its_system_uuid():
    fetch = api(
        {
            "metadata": {},
            "items": [node("node-1.example", machine_id="0" * 32, system_uuid="TEST-SYSUUID-0003")],
        },
        pods_page(),
    )
    (obs,) = collector(fetch).collect()
    assert obs.machine_id == "TEST-SYSUUID-0003"
