import pytest

from keep.collectors.proxmox import ProxmoxCollector
from keep.model import Kind, SourceError

BASE = "https://192.0.2.2:8006"
TOKEN = "TEST-USER@pve!TEST-TOKEN=TEST-UUID-0001"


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
    updates_by_node = apt_updates if apt_updates is not None else {}

    def fetch(url, headers=None, trust_pem=None):
        calls.append((url, headers, trust_pem))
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
    assert node.source == "Proxmox"
    assert node.ref == "node/pve-1.example.com"
    assert node.kind is Kind.COMPUTER
    assert node.name == "pve-1.example.com"
    assert node.detail == "node"
    assert node.online is True
    assert node.updates_other == 2
    assert node.updates_critical is None
    assert node.vulns_critical is None
    assert node.vulns_other is None
    assert node.reboot_required is None
    assert node.link == BASE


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
    assert vm.source == "Proxmox"
    assert vm.ref == "qemu/100"
    assert vm.kind is Kind.COMPUTER
    assert vm.name == "vm-1.example.com"
    assert vm.detail == "qemu on pve-1.example.com"
    assert vm.online is True
    assert vm.updates_other is None
    assert vm.updates_critical is None
    assert vm.vulns_critical is None
    assert vm.vulns_other is None
    assert vm.reboot_required is None
    assert vm.link == BASE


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
    for _, headers, pem in fetch.calls:
        assert headers == {
            "Authorization": f"PVEAPIToken={TOKEN}",
            "Accept": "application/json",
        }
        assert pem == "TEST-CERT-PEM"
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
    def fetch(url, headers=None, trust_pem=None):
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
