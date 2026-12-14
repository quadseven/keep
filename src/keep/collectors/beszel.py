"""Beszel: monitored hosts from a Beszel hub via PocketBase REST API."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlencode, urlparse

from keep.collectors import Fetch
from keep.collectors.parse import required, text
from keep.model import Kind, Observation, SourceError
from keep.net import CONNECT_TIMEOUT, TOTAL_TIMEOUT, Limits, fetch_json

PER_PAGE = 500
MAX_PAGES = 100
MAX_SYSTEMS = 10_000
_LIMITS = Limits(connect_timeout=CONNECT_TIMEOUT, total_timeout=TOTAL_TIMEOUT)
_STATUS_ONLINE = {"up": True, "down": False}
_OS_NAMES = {
    0: "Linux",
    1: "macOS",
    2: "Windows",
    3: "FreeBSD",
}


def _validate_base_url(base_url: str) -> None:
    try:
        parsed = urlparse(base_url)
    except ValueError as exc:
        raise SourceError("invalid base URL") from exc
    if parsed.scheme not in {"https", "http"} or not parsed.hostname:
        raise SourceError("invalid base URL")


def _page_int(document: dict[str, Any], key: str, *, minimum: int) -> int:
    value = document.get(key)
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise SourceError(f"malformed payload: {key}")
    return value


def _parse_page(document: Any, expected_page: int) -> tuple[list[dict[str, Any]], int]:
    if not isinstance(document, dict):
        raise SourceError("malformed payload: systems")
    items = document.get("items")
    if not isinstance(items, list) or not all(isinstance(item, dict) for item in items):
        raise SourceError("malformed payload: systems")
    page = _page_int(document, "page", minimum=1)
    if page != expected_page:
        raise SourceError("malformed payload: page")
    total_pages = _page_int(document, "totalPages", minimum=0)
    if total_pages == 0 and items:
        raise SourceError("malformed payload: totalPages")
    return items, total_pages


def _online(value: Any) -> bool | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise SourceError("malformed payload: status")
    return _STATUS_ONLINE.get(value.strip().lower())


def _os_label(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, bool):
        raise SourceError("malformed payload: info")
    if isinstance(value, int):
        return _OS_NAMES.get(value)
    if isinstance(value, str):
        return text(value)
    raise SourceError("malformed payload: info")


def _detail(item: dict[str, Any]) -> str | None:
    info = item.get("info")
    if info is None:
        return None
    if not isinstance(info, dict):
        raise SourceError("malformed payload: info")
    parts = [
        part
        for part in (
            _os_label(info.get("os")),
            text(info.get("k")),
            text(info.get("v")),
            text(info.get("m")),
        )
        if part
    ]
    return ", ".join(parts) or None


def _last_seen(value: Any) -> datetime | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise SourceError("malformed payload: updated")
    raw = value.strip()
    if not raw:
        return None
    try:
        moment = datetime.fromisoformat(raw)
    except ValueError as exc:
        raise SourceError("malformed payload: updated") from exc
    if moment.tzinfo is None:
        return moment.replace(tzinfo=UTC)
    return moment.astimezone(UTC)


def _system_ref(item: dict[str, Any], name: str) -> str:
    raw_id = item.get("id")
    if raw_id is not None and not isinstance(raw_id, str):
        raise SourceError("malformed payload: id")
    return text(raw_id) or name


class BeszelCollector:
    name = "Beszel"

    def __init__(
        self,
        base_url: str | None,
        token: str | None,
        cert_pem: str | None = None,
        fetch: Fetch = fetch_json,
    ):
        self.base_url = (base_url or "").strip().rstrip("/")
        self._token = text(token)
        self.cert_pem = cert_pem or None
        self.fetch = fetch

    def __repr__(self) -> str:
        token = "***" if self._token else None
        return f"BeszelCollector(base_url={self.base_url!r}, token={token!r})"

    def missing(self) -> list[str]:
        needed = {
            "KEEP_BESZEL_BASE_URL": self.base_url,
            "KEEP_BESZEL_TOKEN": self._token,
        }
        return [key for key, value in needed.items() if not value]

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self._token}",
            "Accept": "application/json",
        }

    def _systems(self) -> list[dict[str, Any]]:
        _validate_base_url(self.base_url)
        collected: list[dict[str, Any]] = []
        for page in range(1, MAX_PAGES + 1):
            query = urlencode({"perPage": PER_PAGE, "page": page})
            url = f"{self.base_url}/api/collections/systems/records?{query}"
            document = self.fetch(
                url,
                headers=self._headers(),
                trust_pem=self.cert_pem,
                limits=_LIMITS,
            )
            page_items, total_pages = _parse_page(document, page)
            if total_pages > MAX_PAGES:
                raise SourceError("too many pages")
            if len(collected) + len(page_items) > MAX_SYSTEMS:
                raise SourceError("too many systems")
            collected.extend(page_items)
            if total_pages == 0 or page >= total_pages:
                return collected
        raise SourceError("too many pages")

    def _observation(self, item: dict[str, Any], now: datetime) -> Observation:
        name = required(item, "name")
        ref = _system_ref(item, name)
        return Observation(
            source=self.name,
            ref=ref,
            observed_at=now,
            kind=Kind.COMPUTER,
            name=name,
            detail=_detail(item),
            online=_online(item.get("status")),
            last_seen=_last_seen(item.get("updated")),
        )

    def collect(self) -> list[Observation]:
        now = datetime.now(UTC)
        observations: list[Observation] = []
        seen_refs: set[str] = set()
        seen_names: set[str] = set()
        for item in self._systems():
            observation = self._observation(item, now)
            if observation.name is None:
                raise SourceError("malformed payload: name")
            if observation.ref in seen_refs or observation.name in seen_names:
                raise SourceError("malformed payload: duplicate system")
            seen_refs.add(observation.ref)
            seen_names.add(observation.name)
            observations.append(observation)
        return observations
