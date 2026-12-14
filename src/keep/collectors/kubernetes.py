"""Kubernetes: cluster nodes and their readiness state."""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlencode, urlparse

from keep.collectors import Fetch
from keep.collectors.parse import required, text
from keep.model import Kind, Observation, SourceError
from keep.net import fetch_json

MAX_PAGES = 100
MAX_NODES = 10_000


def _validate_base_url(base_url: str) -> None:
    try:
        parsed = urlparse(base_url)
    except ValueError as exc:
        raise SourceError("invalid base URL") from exc
    if parsed.scheme not in {"https", "http"} or not parsed.hostname:
        raise SourceError("invalid base URL")


def _items(document: Any) -> list[dict[str, Any]]:
    items = document.get("items") if isinstance(document, dict) else None
    if not isinstance(items, list) or not all(isinstance(item, dict) for item in items):
        raise SourceError("malformed payload: nodes")
    return items


def _continue_token(document: dict[str, Any]) -> str | None:
    meta = document.get("metadata")
    if meta is None:
        return None
    if not isinstance(meta, dict):
        raise SourceError("malformed payload: metadata")
    token = meta.get("continue")
    if token is None or token == "":
        return None
    if not isinstance(token, str):
        raise SourceError("malformed payload: continue")
    cleaned = token.strip()
    if not cleaned:
        raise SourceError("malformed payload: continue")
    return cleaned


def _iso_datetime(value: Any) -> datetime | None:
    raw = text(value)
    if raw is None:
        return None
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _ready_condition(status: dict[str, Any]) -> dict[str, Any] | None:
    conditions = status.get("conditions")
    if conditions is None:
        return None
    if not isinstance(conditions, list) or not all(isinstance(c, dict) for c in conditions):
        raise SourceError("malformed payload: conditions")
    for condition in conditions:
        if condition.get("type") == "Ready":
            return condition
    return None


def _ready_state(status: dict[str, Any]) -> tuple[bool | None, datetime | None]:
    ready = _ready_condition(status)
    if ready is None:
        return None, None
    online = {"True": True, "False": False}.get(text(ready.get("status")) or "")
    return online, _iso_datetime(ready.get("lastHeartbeatTime"))


def _node_info(status: dict[str, Any]) -> tuple[str | None, str | None]:
    info = status.get("nodeInfo")
    if info is None:
        return None, None
    if not isinstance(info, dict):
        raise SourceError("malformed payload: nodeInfo")
    machine_id = text(info.get("machineID")) or text(info.get("systemUUID"))
    parts = [
        part
        for part in (
            text(info.get("osImage")),
            text(info.get("kernelVersion")),
            text(info.get("kubeletVersion")),
        )
        if part
    ]
    return machine_id, ", ".join(parts) or None


class KubernetesCollector:
    name = "Kubernetes"

    def __init__(
        self,
        base_url: str | None,
        token: str | None,
        cert_pem: str | None = None,
        fetch: Fetch = fetch_json,
    ):
        self.base_url = (base_url or "").rstrip("/")
        self.token = token
        self.cert_pem = cert_pem or None
        self.fetch = fetch

    def __repr__(self) -> str:
        token = "***" if self.token else None
        return f"KubernetesCollector(base_url={self.base_url!r}, token={token!r})"

    def missing(self) -> list[str]:
        needed = {
            "KEEP_KUBERNETES_BASE_URL": self.base_url,
            "KEEP_KUBERNETES_TOKEN": self.token,
        }
        return [key for key, value in needed.items() if not value]

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self.token}",
            "Accept": "application/json",
        }

    def _nodes(self) -> list[dict[str, Any]]:
        _validate_base_url(self.base_url)
        collected: list[dict[str, Any]] = []
        token: str | None = None
        for _ in range(MAX_PAGES):
            url = f"{self.base_url}/api/v1/nodes"
            if token is not None:
                try:
                    query = urlencode({"continue": token})
                except (TypeError, ValueError) as exc:
                    logging.getLogger(__name__).exception(
                        "Failed to encode Kubernetes continue token"
                    )
                    raise SourceError("malformed payload: continue") from exc
                url = f"{url}?{query}"
            document = self.fetch(url, headers=self._headers(), trust_pem=self.cert_pem)
            page_items = _items(document)
            if len(collected) + len(page_items) > MAX_NODES:
                raise SourceError("too many nodes")
            collected.extend(page_items)
            token = _continue_token(document)
            if token is None:
                return collected
        raise SourceError("too many pages")

    def _observation(self, item: dict[str, Any], now: datetime) -> Observation:
        metadata = item.get("metadata")
        if not isinstance(metadata, dict):
            raise SourceError("malformed payload: metadata")
        name = required(metadata, "name")
        ref = text(metadata.get("uid")) or name
        status = item.get("status")
        if status is None:
            status = {}
        elif not isinstance(status, dict):
            raise SourceError("malformed payload: status")
        machine_id, detail = _node_info(status)
        online, last_seen = _ready_state(status)
        return Observation(
            source=self.name,
            ref=ref,
            observed_at=now,
            kind=Kind.COMPUTER,
            name=name,
            detail=detail,
            machine_id=machine_id,
            online=online,
            last_seen=last_seen,
        )

    def collect(self) -> list[Observation]:
        now = datetime.now(UTC)
        observations: list[Observation] = []
        seen: set[str] = set()
        for item in self._nodes():
            observation = self._observation(item, now)
            if observation.name is None:
                raise SourceError("malformed payload: name")
            if observation.name in seen:
                raise SourceError("malformed payload: duplicate node")
            seen.add(observation.name)
            observations.append(observation)
        return observations
