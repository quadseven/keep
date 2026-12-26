import threading

import pytest

import keep.collectors.proxmox as proxmox
from keep.collectors.proxmox import ProxmoxCollector
from keep.model import Kind, SourceError
from keep.net import CONNECT_TIMEOUT, TOTAL_TIMEOUT

BASE = "https://192.0.2.2:8006"
TOKEN = "USER@pve!TEST-TOKEN-FAKE-0001"  # obviously fake placeholder


def node_resource(**over):
    item = {
        "id": "node/pve-1.example.com",
        "type": "node",
        "node": "pve-1.example.com",
        "status": "online",
    }
    item.update(over)
    return item


def qemu_resource(**over):
    item = {
        "id": "qemu/100",
        "type": "qemu",
        "name": "vm-1.example.com",
        "node": "pve-1.example.com",
        "status": "running",
    }
    item.update(over)
    return item


def lxc_resource(**over):
    item = {
        "id": "lxc/200",
        "type": "lxc",
        "name": "ct-1.example.com",
        "node": "pve-1.example.com",
        "status": "stopped",
    }
    item.update(over)
    return item


def api(resources=None, apt_updates=None):
    calls = []
    lock = threading.Lock()
    updates_by_node = apt_updates if apt_updates is not None else {}

    def fetch(url, headers=None, trust_pem=None, limits=None):
        with lock:
            calls.append((url, headers, trust_pem, limits))
        if url.endswith("/api2/json/cluster/resources"):
            return {"data": resources if resources is not None else []}
        prefix = f"{BASE}/api2/json/nodes/"
        suffix = "/apt/update"
        if url.startswith(prefix) and url.endswith(suffix):
            node = url[len(prefix) : -len(suffix)]
            return {"data": updates_by_node.get(node, [])}
        raise AssertionError(f"unexpected URL: {url}")

    fetch.calls = calls
    return fetch


def collector(fetch, cert_pem="TEST-PEM"):
    return ProxmoxCollector(BASE, TOKEN, cert_pem, fetch=fetch)


def test_missing_config_is_named():
    assert ProxmoxCollector(None, None).missing() == [
        "KEEP_PROXMOX_BASE_URL",
        "KEEP_PROXMOX_API_TOKEN",
    ]
    assert ProxmoxCollector(BASE, "").missing() == ["KEEP_PROXMOX_API_TOKEN"]
    assert ProxmoxCollector(BASE, TOKEN).missing() == []


def test_it_collects_an_online_node_with_apt_updates():
    fetch = api(
        resources=[node_resource()],
        apt_updates={
            "pve-1.example.com": [
                {"Package": "pkg-a", "Version": "1.2"},
                {"Package": "pkg-b", "Version": "2.0"},
            ]
        },
    )
    [node] = collector(fetch).collect()
    assert (node.source, node.ref, node.kind, node.name, node.detail, node.online, node.link) == (
        "Proxmox",
        "node/pve-1.example.com",
        Kind.COMPUTER,
        "pve-1.example.com",
        "node",
        True,
        BASE,
    )
    assert (
        node.updates_other,
        node.updates_critical,
        node.vulns_critical,
        node.vulns_other,
        node.reboot_required,
    ) == (2, None, None, None, None)


def test_offline_node_skips_apt_updates():
    fetch = api(
        resources=[
            node_resource(
                id="node/pve-2.example.com",
                node="pve-2.example.com",
                status="offline",
            )
        ]
    )
    [node] = collector(fetch).collect()
    assert node.ref == "node/pve-2.example.com"
    assert node.online is False
    assert node.updates_other is None
    assert len(fetch.calls) == 1


def test_it_collects_a_qemu_vm():
    [vm] = collector(api(resources=[qemu_resource()])).collect()
    assert (vm.source, vm.ref, vm.kind, vm.name, vm.detail, vm.online, vm.link) == (
        "Proxmox",
        "qemu/100",
        Kind.COMPUTER,
        "vm-1.example.com",
        "qemu on pve-1.example.com",
        True,
        BASE,
    )
    assert (
        vm.updates_other,
        vm.updates_critical,
        vm.vulns_critical,
        vm.vulns_other,
        vm.reboot_required,
    ) == (None, None, None, None, None)


def test_it_collects_an_lxc_container():
    [ct] = collector(api(resources=[lxc_resource()])).collect()
    assert ct.ref == "lxc/200"
    assert ct.kind is Kind.COMPUTER
    assert ct.name == "ct-1.example.com"
    assert ct.detail == "lxc on pve-1.example.com"
    assert ct.online is False
    assert ct.updates_other is None
    assert ct.link == BASE


def test_it_ignores_unsupported_resource_types():
    fetch = api(
        resources=[
            {"id": "storage/pve-1.example.com/local", "type": "storage", "status": "available"},
            qemu_resource(),
        ]
    )
    [vm] = collector(fetch).collect()
    assert vm.ref == "qemu/100"


def test_online_node_with_zero_pending_updates_reports_zero():
    fetch = api(resources=[node_resource()], apt_updates={"pve-1.example.com": []})
    [node] = collector(fetch).collect()
    assert node.updates_other == 0
    assert node.updates_critical is None


def test_unrecognized_status_stays_unknown():
    fetch = api(resources=[qemu_resource(status="paused")])
    [vm] = collector(fetch).collect()
    assert vm.online is None


def test_it_forwards_auth_headers_trust_pem_and_quotes_node_name():
    fetch = api(
        resources=[node_resource(id="node/pve 1", node="pve 1")],
        apt_updates={"pve%201": [{"Package": "pkg-a"}]},
    )
    [node] = collector(fetch, cert_pem="TEST-CERT-PEM").collect()
    assert node.updates_other == 1
    assert len(fetch.calls) == 2
    for _, headers, pem, limits in fetch.calls:
        assert headers == {
            "Authorization": f"PVEAPIToken={TOKEN}",
            "Accept": "application/json",
        }
        assert pem == "TEST-CERT-PEM"
        assert limits is not None
        assert limits.connect_timeout == CONNECT_TIMEOUT
        assert limits.total_timeout == TOTAL_TIMEOUT
    assert fetch.calls[1][0] == f"{BASE}/api2/json/nodes/pve%201/apt/update"


@pytest.mark.parametrize("reason", ["timed out", "auth refused (HTTP 401)", "connection failed"])
def test_a_transport_or_auth_failure_propagates(reason):
    def down(*_, **__):
        raise SourceError(reason)

    with pytest.raises(SourceError):
        collector(down).collect()


@pytest.mark.parametrize("document", [None, [], {}, {"data": "x"}, {"data": ["x"]}])
def test_a_malformed_resources_payload_fails_the_source(document):
    with pytest.raises(SourceError):
        collector(lambda *_, **__: document).collect()


@pytest.mark.parametrize("document", [None, [], {}, {"data": "x"}, {"data": ["x"]}])
def test_a_malformed_apt_updates_payload_fails_the_source(document):
    def fetch(url, headers=None, trust_pem=None, limits=None):
        if url.endswith("/cluster/resources"):
            return {"data": [node_resource()]}
        return document

    with pytest.raises(SourceError):
        collector(fetch).collect()


@pytest.mark.parametrize(
    "item",
    [
        {"id": "node/pve-1.example.com", "node": "pve-1.example.com"},
        {"type": "node", "node": "pve-1.example.com"},
        {"id": "node/pve-1.example.com", "type": "node", "status": "online"},
        {"id": "qemu/100", "type": "qemu", "node": "pve-1.example.com", "status": "running"},
        {"id": "lxc/200", "type": "lxc", "node": "pve-1.example.com", "status": "stopped"},
    ],
)
def test_a_bad_resource_item_fails_the_source(item):
    with pytest.raises(SourceError):
        collector(api(resources=[item])).collect()


def test_duplicate_resource_ids_fail_the_source():
    fetch = api(resources=[qemu_resource(id="qemu/100"), qemu_resource(id="qemu/100")])
    with pytest.raises(SourceError):
        collector(fetch).collect()


def test_repr_redacts_api_token():
    rendered = repr(collector(api()))
    assert TOKEN not in rendered
    assert "<redacted>" in rendered


def test_too_many_resources_fails_the_source(monkeypatch):
    monkeypatch.setattr(proxmox, "MAX_RESOURCES", 2)
    fetch = api(
        resources=[
            qemu_resource(id="qemu/100", name="vm-1.example.com"),
            qemu_resource(id="qemu/101", name="vm-2.example.com"),
            qemu_resource(id="qemu/102", name="vm-3.example.com"),
        ]
    )
    with pytest.raises(SourceError, match="too many resources"):
        collector(fetch).collect()


def test_too_many_online_nodes_fails_the_source(monkeypatch):
    monkeypatch.setattr(proxmox, "MAX_NODES", 1)
    fetch = api(
        resources=[
            node_resource(id="node/pve-1.example.com", node="pve-1.example.com"),
            node_resource(id="node/pve-2.example.com", node="pve-2.example.com"),
        ]
    )
    with pytest.raises(SourceError, match="too many nodes"):
        collector(fetch).collect()


def test_multiple_online_nodes_fetch_apt_updates_concurrently():
    barrier = threading.Barrier(2, timeout=2.0)

    def fetch(url, headers=None, trust_pem=None, limits=None):
        if url.endswith("/api2/json/cluster/resources"):
            return {
                "data": [
                    node_resource(id="node/pve-1.example.com", node="pve-1.example.com"),
                    node_resource(id="node/pve-2.example.com", node="pve-2.example.com"),
                ]
            }
        if url.endswith("/nodes/pve-1.example.com/apt/update"):
            barrier.wait()
            return {"data": [{"Package": "pkg-a"}]}
        if url.endswith("/nodes/pve-2.example.com/apt/update"):
            barrier.wait()
            return {"data": [{"Package": "pkg-b"}, {"Package": "pkg-c"}]}
        raise AssertionError(f"unexpected URL: {url}")

    observations = collector(fetch).collect()
    assert [(obs.ref, obs.updates_other) for obs in observations] == [
        ("node/pve-1.example.com", 1),
        ("node/pve-2.example.com", 2),
    ]
    assert len({obs.observed_at for obs in observations}) == 1


def test_multiple_online_nodes_preserve_resource_order_and_timestamp():
    later_done = threading.Event()

    def fetch(url, headers=None, trust_pem=None, limits=None):
        if url.endswith("/api2/json/cluster/resources"):
            return {
                "data": [
                    node_resource(id="node/pve-1.example.com", node="pve-1.example.com"),
                    qemu_resource(id="qemu/100", name="vm-1.example.com"),
                    node_resource(
                        id="node/pve-offline.example.com",
                        node="pve-offline.example.com",
                        status="offline",
                    ),
                    node_resource(id="node/pve-2.example.com", node="pve-2.example.com"),
                    lxc_resource(id="lxc/200", name="ct-1.example.com"),
                    node_resource(id="node/pve-3.example.com", node="pve-3.example.com"),
                ]
            }
        if url.endswith("/nodes/pve-1.example.com/apt/update"):
            assert later_done.wait(timeout=2.0)
            return {"data": [{"Package": "pkg-a"}]}
        if url.endswith("/nodes/pve-2.example.com/apt/update"):
            return {"data": [{"Package": "pkg-b"}, {"Package": "pkg-c"}]}
        if url.endswith("/nodes/pve-3.example.com/apt/update"):
            later_done.set()
            return {"data": []}
        raise AssertionError(f"unexpected URL: {url}")

    observations = collector(fetch).collect()
    assert [(obs.ref, obs.updates_other) for obs in observations] == [
        ("node/pve-1.example.com", 1),
        ("qemu/100", None),
        ("node/pve-offline.example.com", None),
        ("node/pve-2.example.com", 2),
        ("lxc/200", None),
        ("node/pve-3.example.com", 0),
    ]
    assert len({obs.observed_at for obs in observations}) == 1


@pytest.mark.parametrize("failing_node", ["pve-1.example.com", "pve-2.example.com"])
@pytest.mark.parametrize(
    ("error", "match"),
    [
        (SourceError("timed out"), "timed out"),
        (RuntimeError("unexpected boom"), "unexpected boom"),
    ],
)
def test_partial_node_apt_failure_fails_closed(failing_node, error, match):
    def fetch(url, headers=None, trust_pem=None, limits=None):
        if url.endswith("/api2/json/cluster/resources"):
            return {
                "data": [
                    node_resource(id="node/pve-1.example.com", node="pve-1.example.com"),
                    node_resource(id="node/pve-2.example.com", node="pve-2.example.com"),
                ]
            }
        if url.endswith(f"/nodes/{failing_node}/apt/update"):
            raise error
        if url.endswith("/apt/update"):
            return {"data": [{"Package": "pkg-a"}]}
        raise AssertionError(f"unexpected URL: {url}")

    with pytest.raises(type(error), match=match):
        collector(fetch).collect()


def test_malformed_resource_fails_before_fetching_apt_updates():
    seen_urls = []

    def fetch(url, headers=None, trust_pem=None, limits=None):
        seen_urls.append(url)
        if url.endswith("/api2/json/cluster/resources"):
            return {
                "data": [
                    node_resource(id="node/pve-1.example.com", node="pve-1.example.com"),
                    {"id": "qemu/100", "type": "qemu", "status": "running"},
                ]
            }
        raise AssertionError(f"unexpected URL: {url}")

    with pytest.raises(SourceError, match="malformed payload: name"):
        collector(fetch).collect()
    assert not any("/apt/update" in url for url in seen_urls)


def test_a_guest_traces_to_its_node_as_parent():
    vm, ct = collector(api(resources=[qemu_resource(), lxc_resource()])).collect()
    for guest in (vm, ct):
        assert guest.parent_name == "pve-1.example.com"
        assert guest.parent_ref == "nodes/pve-1.example.com"


def test_a_node_has_no_parent():
    [entry] = collector(api(resources=[node_resource()])).collect()
    assert entry.parent_ref is None
    assert entry.parent_name is None
