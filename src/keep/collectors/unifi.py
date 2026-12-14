"""UniFi Network: adopted network devices, active clients, and known offline clients."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

from keep.collectors import Fetch
from keep.collectors.parse import mac, mac_address, serial, text
from keep.model import Kind, Observation, SourceError
from keep.net import fetch_json

STATE_DISCONNECTED = 0
STATE_CONNECTED = 1


def _data(document: Any, what: str) -> list[dict[str, Any]]:
    if not isinstance(document, dict):
        raise SourceError(f"malformed payload: {what}")
    meta = document.get("meta")
    if not isinstance(meta, dict) or meta.get("rc") != "ok":
        raise SourceError(f"source reported an error: {what}")
    data = document.get("data")
    if not isinstance(data, list) or not all(isinstance(item, dict) for item in data):
        raise SourceError(f"malformed payload: {what}")
    return data


def _mac(item: dict[str, Any], what: str) -> str:
    address = mac_address(item.get("mac"))
    if address is None:
        raise SourceError(f"malformed payload: {what} mac")
    return address


def _join_macs(address: str) -> tuple[str, ...]:
    joinable = mac(address)
    return (joinable,) if joinable is not None else ()


def _epoch(value: Any) -> datetime | None:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        return None
    try:
        return datetime.fromtimestamp(value, UTC)
    except (ValueError, OverflowError, OSError):
        # Past what datetime holds, such as a stamp sent in milliseconds. It is
        # a display field, so it reads as unknown rather than failing the
        # whole source.
        return None


def _client_detail(item: dict[str, Any], *, default: str | None = None) -> str | None:
    is_wired = item.get("is_wired")
    if is_wired is True:
        return "wired"
    if is_wired is False:
        return "wireless"
    return default


class UnifiCollector:
    name = "UniFi"

    def __init__(
        self,
        base_url: str | None,
        api_key: str | None,
        cert_pem: str | None = None,
        site: str = "default",
        fetch: Fetch = fetch_json,
    ):
        self.base_url = (base_url or "").rstrip("/")
        self.api_key = api_key
        self.cert_pem = cert_pem or None
        self.site = site
        self.fetch = fetch

    def missing(self) -> list[str]:
        needed = {"KEEP_UNIFI_BASE_URL": self.base_url, "KEEP_UNIFI_API_KEY": self.api_key}
        return [key for key, value in needed.items() if not value]

    def _get(self, path: str, what: str) -> list[dict[str, Any]]:
        site = quote(self.site, safe="")
        return _data(
            self.fetch(
                f"{self.base_url}/proxy/network/api/s/{site}/{path}",
                headers={"X-API-KEY": self.api_key, "Accept": "application/json"},
                trust_pem=self.cert_pem,
            ),
            what,
        )

    def _device(self, item: dict[str, Any], now: datetime) -> Observation:
        address = _mac(item, "device")
        state = item.get("state")
        online = {STATE_CONNECTED: True, STATE_DISCONNECTED: False}.get(state)
        upgradable = item.get("upgradable")
        version = text(item.get("version"))
        model = text(item.get("model"))
        return Observation(
            source=self.name,
            ref=address,
            observed_at=now,
            kind=Kind.NETWORK_DEVICE,
            name=text(item.get("name")) or model or address,
            detail=" ".join(part for part in (model, version) if part) or None,
            serial=serial(item.get("serial")),
            macs=_join_macs(address),
            online=online,
            last_seen=_epoch(item.get("last_seen")),
            firmware_pending=upgradable if isinstance(upgradable, bool) else None,
            firmware_target=text(item.get("upgrade_to_firmware")),
            link=self.base_url,
        )

    def _client(self, item: dict[str, Any], now: datetime) -> Observation:
        address = _mac(item, "client")
        return Observation(
            source=self.name,
            ref=address,
            observed_at=now,
            kind=Kind.CLIENT,
            name=text(item.get("name")) or text(item.get("hostname")) or address,
            detail=_client_detail(item, default="wireless"),
            macs=_join_macs(address),
            online=True,
            last_seen=_epoch(item.get("last_seen")),
        )

    def _known_client(self, item: dict[str, Any], address: str, now: datetime) -> Observation:
        return Observation(
            source=self.name,
            ref=address,
            observed_at=now,
            kind=Kind.CLIENT,
            name=text(item.get("name")) or text(item.get("hostname")) or address,
            detail=_client_detail(item),
            macs=_join_macs(address),
            online=False,
            last_seen=_epoch(item.get("last_seen")),
        )

    def collect(self) -> list[Observation]:
        now = datetime.now(UTC)
        with ThreadPoolExecutor(max_workers=3, thread_name_prefix="keep-unifi") as pool:
            devices_future = pool.submit(self._get, "stat/device", "devices")
            clients_future = pool.submit(self._get, "stat/sta", "clients")
            known_future = pool.submit(self._get, "rest/user", "known clients")
            devices = devices_future.result()
            clients = clients_future.result()
            known_clients = known_future.result()

        device_observations = [self._device(item, now) for item in devices]
        seen_macs = {obs.ref for obs in device_observations}

        active_observations: list[Observation] = []
        for item in clients:
            obs = self._client(item, now)
            if obs.ref in seen_macs:
                continue
            seen_macs.add(obs.ref)
            active_observations.append(obs)

        known_observations: list[Observation] = []
        for item in known_clients:
            # parse.mac_address() validates MAC syntax and rejects all-zero, broadcast, and
            # multicast, while keeping locally administered client MACs visible as references.
            address = mac_address(item.get("mac"))
            if address is None or address in seen_macs:
                continue
            seen_macs.add(address)
            known_observations.append(self._known_client(item, address, now))
        known_observations.sort(key=lambda obs: obs.ref)

        return device_observations + active_observations + known_observations
