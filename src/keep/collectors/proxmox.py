"""Proxmox VE: cluster nodes with pending APT updates, QEMU VMs, and LXC containers."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

from keep.collectors import Fetch
from keep.collectors.parse import required, text
from keep.model import Kind, Observation, SourceError
from keep.net import fetch_json

_RESOURCE_TYPES = frozenset({"node", "qemu", "lxc"})
_STATUS_ONLINE = {
    "online": True,
    "running": True,
    "offline": False,
    "stopped": False,
}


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
        self.api_token = api_token
        self.cert_pem = cert_pem or None
        self.fetch = fetch

    def missing(self) -> list[str]:
        needed = {
            "KEEP_PROXMOX_BASE_URL": self.base_url,
            "KEEP_PROXMOX_API_TOKEN": self.api_token,
        }
        return [key for key, value in needed.items() if not value]

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"PVEAPIToken={self.api_token}",
            "Accept": "application/json",
        }

    def _get(self, path: str, what: str) -> list[dict[str, Any]]:
        return _data(
            self.fetch(
                f"{self.base_url}/api2/json/{path}",
                headers=self._headers(),
                trust_pem=self.cert_pem,
            ),
            what,
        )

    def _apt_updates(self, node: str) -> int:
        encoded = quote(node, safe="")
        updates = self._get(f"nodes/{encoded}/apt/update", "apt updates")
        return len(updates)

    def _observation(
        self, item: dict[str, Any], resource_type: str, ref: str, now: datetime
    ) -> Observation:
        online = _online(item.get("status"))
        if resource_type == "node":
            node = required(item, "node")
            name = text(item.get("name")) or node
            detail = "node"
            updates_other = self._apt_updates(node) if online is True else None
        else:
            name = required(item, "name")
            detail = _guest_detail(resource_type, text(item.get("node")))
            updates_other = None
        return Observation(
            source=self.name,
            ref=ref,
            observed_at=now,
            kind=Kind.COMPUTER,
            name=name,
            detail=detail,
            online=online,
            updates_other=updates_other,
            link=self.base_url,
        )

    def collect(self) -> list[Observation]:
        now = datetime.now(UTC)
        resources = self._get("cluster/resources", "resources")
        observations: list[Observation] = []
        seen: set[str] = set()
        for item in resources:
            resource_type = required(item, "type")
            if resource_type not in _RESOURCE_TYPES:
                continue
            ref = required(item, "id")
            if ref in seen:
                raise SourceError("malformed payload: duplicate resource id")
            seen.add(ref)
            observations.append(self._observation(item, resource_type, ref, now))
        return observations
