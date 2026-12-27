"""Kubernetes: cluster nodes and their running workloads."""

from __future__ import annotations

import logging
import re
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlencode, urlparse

from keep.collectors import Fetch
from keep.collectors.parse import machine_id, required, text
from keep.model import Kind, Observation, SourceError
from keep.net import fetch_json

MAX_PAGES = 100
MAX_NODES = 10_000
MAX_PODS = 10_000
MAX_WORKLOADS = 20_000
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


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
    # Nodes report a heartbeat; pod readiness carries a transition time, so
    # either field counts as the last time the condition was true on the wire.
    seen = _iso_datetime(ready.get("lastHeartbeatTime")) or _iso_datetime(
        ready.get("lastTransitionTime")
    )
    return online, seen


def _node_info(status: dict[str, Any]) -> tuple[str | None, str | None]:
    info = status.get("nodeInfo")
    if info is None:
        return None, None
    if not isinstance(info, dict):
        raise SourceError("malformed payload: nodeInfo")
    # A placeholder is the same on every node that has one, so it names none.
    node_id = next(
        (
            text(info.get(field))
            for field in ("machineID", "systemUUID")
            if machine_id(info.get(field)) is not None
        ),
        None,
    )
    parts = [
        part
        for part in (
            text(info.get("osImage")),
            text(info.get("kernelVersion")),
            text(info.get("kubeletVersion")),
        )
        if part
    ]
    return node_id, ", ".join(parts) or None


def _image_digest(value: Any) -> str | None:
    """The sha256 digest inside an imageID string, or None when absent."""
    raw = text(value)
    if raw is None:
        return None
    found = _DIGEST.search(raw)
    return found.group(0) if found else None


def _dict_list(value: Any, what: str) -> list[dict[str, Any]]:
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise SourceError(f"malformed payload: {what}")
    return value


def _parent(metadata: dict[str, Any]) -> tuple[str | None, str | None]:
    """The controlling owner's reference, or None when the source names none."""
    owners = _dict_list(metadata.get("ownerReferences"), "ownerReferences")
    controller = next((owner for owner in owners if owner.get("controller") is True), None)
    chosen = controller or (owners[0] if owners else None)
    if chosen is None:
        return None, None
    return text(chosen.get("uid")) or None, text(chosen.get("name")) or None


def _pod_containers(pod: dict[str, Any], status: dict[str, Any]) -> list[tuple[str, str | None]]:
    """Container names and image digests. A container the runtime has not
    started yet carries no digest, which stays unknown, never zero."""
    statuses = _dict_list(status.get("containerStatuses"), "containerStatuses")
    if statuses:
        return [(required(item, "name"), _image_digest(item.get("imageID"))) for item in statuses]
    spec = pod.get("spec")
    if spec is None:
        spec = {}
    if not isinstance(spec, dict):
        raise SourceError("malformed payload: spec")
    declared = _dict_list(spec.get("containers"), "containers")
    return [(required(item, "name"), None) for item in declared]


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

    def _paged(self, path: str, *, cap: int, message: str) -> list[dict[str, Any]]:
        _validate_base_url(self.base_url)
        collected: list[dict[str, Any]] = []
        token: str | None = None
        for _ in range(MAX_PAGES):
            url = f"{self.base_url}{path}"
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
            if len(collected) + len(page_items) > cap:
                raise SourceError(message)
            collected.extend(page_items)
            token = _continue_token(document)
            if token is None:
                return collected
        raise SourceError("too many pages")

    def _nodes(self) -> list[dict[str, Any]]:
        return self._paged("/api/v1/nodes", cap=MAX_NODES, message="too many nodes")

    def _pods(self) -> list[dict[str, Any]]:
        return self._paged("/api/v1/pods", cap=MAX_PODS, message="too many pods")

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
        node_id, detail = _node_info(status)
        online, last_seen = _ready_state(status)
        return Observation(
            source=self.name,
            ref=ref,
            observed_at=now,
            kind=Kind.COMPUTER,
            name=name,
            detail=detail,
            machine_id=node_id,
            online=online,
            last_seen=last_seen,
        )

    def _node_observations(self, now: datetime) -> list[Observation]:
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

    def _workload_observations(
        self, pod: dict[str, Any], now: datetime, seen: set[str]
    ) -> list[Observation]:
        """One observation per container of one pod.

        The pod UID keeps a recreated instance with the same label separate,
        and no workload observation carries join keys, so replicas of one
        image never merge.
        """
        metadata = pod.get("metadata")
        if not isinstance(metadata, dict):
            raise SourceError("malformed payload: metadata")
        name = required(metadata, "name")
        namespace = required(metadata, "namespace")
        uid = text(metadata.get("uid"))
        identity = uid or f"{namespace}/{name}"
        if identity in seen:
            raise SourceError("malformed payload: duplicate pod")
        seen.add(identity)
        status = pod.get("status")
        if status is None:
            status = {}
        elif not isinstance(status, dict):
            raise SourceError("malformed payload: status")
        if status.get("phase") == "Succeeded":
            # A finished run is not a running workload: its containers ended
            # cleanly, readiness no longer applies, and completed Job pods
            # linger until the cluster garbage-collects them, so listing them
            # would surface every finished job as an unready finding.
            return []
        online, last_seen = _ready_state(status)
        parent_ref, parent_name = _parent(metadata)
        if parent_ref is None and parent_name is None:
            parent_ref, parent_name = uid, name
        detail = f"container {{}} in namespace {namespace}"
        observations: list[Observation] = []
        seen_containers: set[str] = set()
        for container_name, digest in _pod_containers(pod, status):
            if container_name in seen_containers:
                raise SourceError("malformed payload: duplicate container")
            seen_containers.add(container_name)
            observations.append(
                Observation(
                    source=self.name,
                    ref=f"{identity}:{container_name}",
                    observed_at=now,
                    kind=Kind.WORKLOAD,
                    name=name,
                    detail=detail.format(container_name),
                    online=online,
                    last_seen=last_seen,
                    image_digest=digest,
                    parent_ref=parent_ref,
                    parent_name=parent_name,
                )
            )
        return observations

    def _pod_observations(self, now: datetime) -> list[Observation]:
        observations: list[Observation] = []
        seen: set[str] = set()
        for pod in self._pods():
            observations.extend(self._workload_observations(pod, now, seen))
            if len(observations) > MAX_WORKLOADS:
                raise SourceError("too many workloads")
        return observations

    def collect(self) -> list[Observation]:
        now = datetime.now(UTC)
        return [*self._node_observations(now), *self._pod_observations(now)]
