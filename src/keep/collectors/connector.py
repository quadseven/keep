"""Read-only collector for installed connector builds from the management inventory.

One paginated HTTPS JSON feed. Every page must agree with the feed's own
item total, next-page links must stay on the feed's origin, and duplicated
connector ids or enrollment references fail the whole reading: a partial or
ambiguous batch is never published.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from keep.collectors import Fetch
from keep.collectors.parse import mac, machine_id, required, serial, text
from keep.model import ConnectorBuildReport, Kind, Observation, SourceError
from keep.net import CONNECT_TIMEOUT, TOTAL_TIMEOUT, Limits, fetch_json

MAX_PAGES = 50
MAX_CONNECTORS = 5000
_MAC_SPLIT = re.compile(r"[,;\s]+")
_LIMITS = Limits(connect_timeout=CONNECT_TIMEOUT, total_timeout=TOTAL_TIMEOUT)


def _origin(url: str) -> tuple[str, str, int | None]:
    parts = urlsplit(url)
    return parts.scheme.lower(), (parts.hostname or "").lower(), parts.port


def _macs(value: Any) -> tuple[str, ...]:
    if isinstance(value, str):
        candidates: Any = _MAC_SPLIT.split(value)
    elif isinstance(value, list | tuple):
        candidates = value
    else:
        return ()
    return tuple(dict.fromkeys(addr for part in candidates if (addr := mac(part)) is not None))


def _items(document: Any) -> list[dict[str, Any]]:
    items = document.get("items") if isinstance(document, dict) else None
    if not isinstance(items, list) or not all(isinstance(item, dict) for item in items):
        raise SourceError("malformed payload: connectors")
    return items


def _parse_reported_at(value: Any) -> datetime | None:
    if value is None:
        return None
    raw = text(value)
    if raw is None:
        return None
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError as error:
        raise SourceError("malformed payload: reported_at") from error
    if parsed.tzinfo is None:
        raise SourceError("malformed payload: reported_at")
    return parsed.astimezone(UTC)


def _opt_str(item: dict[str, Any], key: str) -> str | None:
    value = item.get(key)
    if value is None:
        return None
    if not isinstance(value, str):
        raise SourceError(f"malformed payload: {key}")
    return text(value)


def _opt_bool(item: dict[str, Any], key: str) -> bool | None:
    value = item.get(key)
    if value is None:
        return None
    if not isinstance(value, bool):
        raise SourceError(f"malformed payload: {key}")
    return value


def _duplicated(values: list[str]) -> bool:
    return len(set(values)) != len(values)


def _refuse_duplicates(items: list[dict[str, Any]]) -> None:
    """Ambiguous rows fail the whole reading: a feed cannot repeat an id or enrollment."""
    ids = [ref for item in items if (ref := text(item.get("id"))) is not None]
    if _duplicated(ids):
        raise SourceError("malformed payload: duplicate connector id")
    enrollments = [
        ref.casefold() for item in items if (ref := _opt_str(item, "enrollment_ref")) is not None
    ]
    if _duplicated(enrollments):
        raise SourceError("malformed payload: duplicate enrollment")


class ConnectorInventoryCollector:
    """Reads paginated installed connector build reports from a management inventory."""

    name = "ConnectorInventory"

    def __init__(
        self,
        inventory_url: str | None,
        token: str | None = None,
        cert_pem: str | None = None,
        fetch: Fetch = fetch_json,
    ):
        self.inventory_url = (inventory_url or "").strip()
        self._token = token or None
        self.cert_pem = cert_pem or None
        self.fetch = fetch

    def __repr__(self) -> str:
        token = "<redacted>" if self._token else None
        return f"ConnectorInventoryCollector(inventory_url={self.inventory_url!r}, token={token!r})"

    def missing(self) -> list[str]:
        return [] if self.inventory_url else ["KEEP_CONNECTOR_INVENTORY_URL"]

    def _headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        return headers

    def _paged(self) -> list[dict[str, Any]]:
        collected, total = self._collect_pages()
        if isinstance(total, bool) or not isinstance(total, int) or total < 0:
            raise SourceError("malformed payload: total_items")
        if len(collected) != total:
            raise SourceError("partial response")
        _refuse_duplicates(collected)
        return collected

    def _collect_pages(self) -> tuple[list[dict[str, Any]], Any]:
        """Follow origin-pinned next-page links up to the page and item caps."""
        collected: list[dict[str, Any]] = []
        next_url: str | None = self.inventory_url
        expected_origin = _origin(self.inventory_url)
        total: Any = None
        for _ in range(MAX_PAGES):
            document = self.fetch(
                next_url,
                headers=self._headers(),
                trust_pem=self.cert_pem,
                limits=_LIMITS,
            )
            page_items = _items(document)
            if len(collected) + len(page_items) > MAX_CONNECTORS:
                raise SourceError("too many connectors")
            collected.extend(page_items)
            total = document.get("total_items")
            next_url = text(document.get("next_page"))
            if next_url is None:
                break
            if _origin(next_url) != expected_origin:
                raise SourceError("malformed payload: next_page")
        else:
            raise SourceError("too many pages")
        return collected, total
        return collected

    def _observation(self, item: dict[str, Any], now: datetime) -> Observation:
        ref = required(item, "id")
        report = ConnectorBuildReport(
            product=_opt_str(item, "product") or "managed-connector",
            enrollment_ref=_opt_str(item, "enrollment_ref"),
            installed_build=_opt_str(item, "installed_build"),
            controller_release=_opt_str(item, "controller_release"),
            latest_downloadable_build=_opt_str(item, "latest_downloadable_build"),
            reported_at=_parse_reported_at(item.get("reported_at")),
        )
        return Observation(
            source=self.name,
            ref=ref,
            observed_at=now,
            kind=Kind.NETWORK_DEVICE,
            name=_opt_str(item, "name") or ref,
            detail=_opt_str(item, "detail"),
            serial=serial(item.get("serial")),
            machine_id=machine_id(item.get("machine_id")),
            macs=_macs(item.get("macs") if "macs" in item else item.get("mac")),
            online=_opt_bool(item, "online"),
            link=_opt_str(item, "link"),
            connector=report,
        )

    def collect(self) -> list[Observation]:
        now = datetime.now(UTC)
        return [self._observation(item, now) for item in self._paged()]
