"""Proxmox VE: cluster nodes with pending APT updates, QEMU VMs, and LXC containers."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

from keep.collectors import Fetch
from keep.collectors.parse import required, text
from keep.model import Kind, Observation, SourceError
from keep.net import CONNECT_TIMEOUT, TOTAL_TIMEOUT, Limits, fetch_json

MAX_RESOURCES = 5000
MAX_NODES = 100
MAX_NODE_WORKERS = 4
_LIMITS = Limits(connect_timeout=CONNECT_TIMEOUT, total_timeout=TOTAL_TIMEOUT)
_RESOURCE_TYPES = frozenset({"node", "qemu", "lxc"})
_STATUS_ONLINE = {
    "online": True,
    "running": True,
    "offline": False,
    "stopped": False,
}


@dataclass(frozen=True)
class _ParsedResource:
    ref: str
    name: str
    detail: str
    online: bool | None
    apt_node: str | None
    parent_ref: str | None
    parent_name: str | None


def _data(document: Any, what: str) -> list[dict[str, Any]]:
    if not isinstance(document, dict):
        raise SourceError(f"malformed payload: {what}")
    data = document.get("data")
    if not isinstance(data, list) or not all(isinstance(item, dict) for item in data):
        raise SourceError(f"malformed payload: {what}")
    return data


def _online(value: Any) -> bool | None:
    return _STATUS_ONLINE.get((text(value) or "").lower())


def _guest_detail(resource_type: str, node: str | None) -> str:
    return f"{resource_type} on {node}" if node else resource_type


class ProxmoxCollector:
    name = "Proxmox"

    def __init__(
        self,
        base_url: str | None,
        api_token: str | None,
        cert_pem: str | None = None,
        fetch: Fetch = fetch_json,
    ):
        self.base_url = (base_url or "").rstrip("/")
        self._api_token = api_token
        self.cert_pem = cert_pem or None
        self.fetch = fetch

    def __repr__(self) -> str:
        token = "<redacted>" if self._api_token else None
        return f"ProxmoxCollector(base_url={self.base_url!r}, api_token={token!r})"

    def missing(self) -> list[str]:
        needed = {
            "KEEP_PROXMOX_BASE_URL": self.base_url,
            "KEEP_PROXMOX_API_TOKEN": self._api_token,
        }
        return [key for key, value in needed.items() if not value]

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"PVEAPIToken={self._api_token}",
            "Accept": "application/json",
        }

    def _get(self, path: str, what: str) -> list[dict[str, Any]]:
        return _data(
            self.fetch(
                f"{self.base_url}/api2/json/{path}",
                headers=self._headers(),
                trust_pem=self.cert_pem,
                limits=_LIMITS,
            ),
            what,
        )

    def _apt_updates(self, node: str) -> int:
        encoded = quote(node, safe="")
        updates = self._get(f"nodes/{encoded}/apt/update", "apt updates")
        return len(updates)

    def _fetch_apt_updates(self, nodes: list[str]) -> list[int]:
        if len(nodes) <= 1:
            return [self._apt_updates(node) for node in nodes]
        with ThreadPoolExecutor(
            max_workers=min(MAX_NODE_WORKERS, len(nodes)),
            thread_name_prefix="keep-proxmox",
        ) as pool:
            futures = [pool.submit(self._apt_updates, node) for node in nodes]
            try:
                return [future.result() for future in futures]
            except BaseException:
                for future in futures:
                    future.cancel()
                raise

    def _parse_resource(
        self, item: dict[str, Any], resource_type: str, ref: str, online: bool | None
    ) -> _ParsedResource:
        if resource_type == "node":
            node = required(item, "node")
            name = text(item.get("name")) or node
            detail = "node"
            apt_node = node if online is True else None
            parent_ref, parent_name = None, None
        else:
            node = text(item.get("node"))
            name = required(item, "name")
            detail = _guest_detail(resource_type, node)
            apt_node = None
            # A guest's parent is the node that runs it.
            parent_ref = f"nodes/{node}" if node else None
            parent_name = node
        return _ParsedResource(
            ref=ref,
            name=name,
            detail=detail,
            online=online,
            apt_node=apt_node,
            parent_ref=parent_ref,
            parent_name=parent_name,
        )

    def _observation(
        self, resource: _ParsedResource, updates_other: int | None, now: datetime
    ) -> Observation:
        return Observation(
            source=self.name,
            ref=resource.ref,
            observed_at=now,
            kind=Kind.COMPUTER,
            name=resource.name,
            detail=resource.detail,
            online=resource.online,
            updates_other=updates_other,
            parent_ref=resource.parent_ref,
            parent_name=resource.parent_name,
            link=self.base_url,
        )

    def collect(self) -> list[Observation]:
        now = datetime.now(UTC)
        resources = self._get("cluster/resources", "resources")
        parsed: list[_ParsedResource] = []
        online_nodes: list[str] = []
        seen: set[str] = set()
        for item in resources:
            resource_type = required(item, "type")
            if resource_type not in _RESOURCE_TYPES:
                continue
            ref = required(item, "id")
            if ref in seen:
                raise SourceError("malformed payload: duplicate resource id")
            if len(seen) >= MAX_RESOURCES:
                raise SourceError(f"malformed payload: too many resources ({MAX_RESOURCES})")
            online = _online(item.get("status"))
            if resource_type == "node" and online is True and len(online_nodes) >= MAX_NODES:
                raise SourceError(f"malformed payload: too many nodes ({MAX_NODES})")
            seen.add(ref)
            entry = self._parse_resource(item, resource_type, ref, online)
            if entry.apt_node is not None:
                online_nodes.append(entry.apt_node)
            parsed.append(entry)
        updates = iter(self._fetch_apt_updates(online_nodes))
        return [
            self._observation(
                entry,
                next(updates) if entry.apt_node is not None else None,
                now,
            )
            for entry in parsed
        ]
