"""Tailscale: tailnet devices with online state, last seen, OS and posture serials."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

from keep.collectors import Fetch
from keep.collectors.parse import serial, text
from keep.model import Kind, Observation, SourceError
from keep.net import fetch_json

DEFAULT_BASE_URL = "https://api.tailscale.com"


def _devices(document: Any) -> list[dict[str, Any]]:
    devices = document.get("devices") if isinstance(document, dict) else None
    if not isinstance(devices, list) or not all(isinstance(item, dict) for item in devices):
        raise SourceError("malformed payload: devices")
    return devices


def _device_id(item: dict[str, Any]) -> str:
    ref = text(item.get("nodeId")) or text(item.get("id"))
    if ref is None:
        raise SourceError("malformed payload: device id")
    return ref


def _distro(value: Any) -> str | None:
    if isinstance(value, dict):
        parts = (text(value.get("name")), text(value.get("version")))
        return " ".join(part for part in parts if part) or None
    return text(value)


def _detail(item: dict[str, Any]) -> str | None:
    os_name = text(item.get("os"))
    distro = _distro(item.get("distro"))
    client_version = text(item.get("clientVersion"))
    parts: list[str] = []
    for part in (os_name, distro, client_version):
        if part and part.lower() not in {existing.lower() for existing in parts}:
            parts.append(part)
    return " / ".join(parts) or None


def _serial(item: dict[str, Any]) -> str | None:
    posture = item.get("postureIdentity")
    if not isinstance(posture, dict):
        return None
    serials = posture.get("serialNumbers")
    if not isinstance(serials, list):
        return None
    for entry in serials:
        found = serial(entry)
        if found is not None:
            return found
    return None


def _last_seen(value: Any) -> datetime | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise SourceError("malformed payload: lastSeen")
    raw = value.strip()
    if not raw:
        return None
    try:
        moment = datetime.fromisoformat(raw)
        if moment.year <= 1:
            return None
        return moment.replace(tzinfo=UTC) if moment.tzinfo is None else moment.astimezone(UTC)
    except (ValueError, OverflowError) as error:
        raise SourceError("malformed payload: lastSeen") from error


class TailscaleCollector:
    name = "Tailscale"

    def __init__(
        self,
        api_key: str | None,
        tailnet: str | None,
        base_url: str | None = None,
        fetch: Fetch = fetch_json,
    ):
        self.api_key = api_key
        self.tailnet = (tailnet or "").strip()
        self.base_url = (base_url or "").strip().rstrip("/") or DEFAULT_BASE_URL
        self.fetch = fetch

    def missing(self) -> list[str]:
        needed = {
            "KEEP_TAILSCALE_API_KEY": bool(self.api_key and self.api_key.strip()),
            "KEEP_TAILSCALE_TAILNET": bool(self.tailnet),
        }
        return [key for key, present in needed.items() if not present]

    def _observation(self, item: dict[str, Any], ref: str, now: datetime) -> Observation:
        connected = item.get("connectedToControl")
        return Observation(
            source=self.name,
            ref=ref,
            observed_at=now,
            kind=Kind.COMPUTER,
            name=text(item.get("hostname")) or text(item.get("name")) or ref,
            detail=_detail(item),
            serial=_serial(item),
            online=connected if isinstance(connected, bool) else None,
            last_seen=_last_seen(item.get("lastSeen")),
        )

    def collect(self) -> list[Observation]:
        tailnet = quote(self.tailnet, safe="")
        document = self.fetch(
            f"{self.base_url}/api/v2/tailnet/{tailnet}/devices?fields=all",
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Accept": "application/json",
            },
        )
        devices = _devices(document)
        now = datetime.now(UTC)
        seen: set[str] = set()
        observations: list[Observation] = []
        for item in devices:
            ref = _device_id(item)
            if ref in seen:
                raise SourceError("malformed payload: duplicate device id")
            seen.add(ref)
            observations.append(self._observation(item, ref, now))
        return observations
