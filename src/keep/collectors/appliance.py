"""Read-only collector for router firmware and storage appliance health reports."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from keep.appliances import VALID_POOL_STATES, VALID_ROLES
from keep.collectors import Fetch
from keep.collectors.parse import mac, machine_id, required, serial, text
from keep.model import (
    ApplianceReport,
    Kind,
    Observation,
    SourceError,
    StoragePoolReading,
)
from keep.net import CONNECT_TIMEOUT, TOTAL_TIMEOUT, Limits, fetch_json

MAX_PAGES = 20
MAX_APPLIANCES = 500
MAX_POOLS_PER_APPLIANCE = 128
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


def _parse_dt(value: Any, field: str) -> datetime | None:
    if value is None:
        return None
    raw = text(value)
    if raw is None:
        return None
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError as error:
        raise SourceError(f"malformed payload: {field}") from error
    if parsed.tzinfo is None:
        raise SourceError(f"malformed payload: {field}")
    return parsed.astimezone(UTC)


def _parse_pools(raw: Any) -> tuple[StoragePoolReading, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list) or len(raw) > MAX_POOLS_PER_APPLIANCE:
        raise SourceError("malformed payload: pools")
    parsed: list[StoragePoolReading] = []
    for entry in raw:
        if not isinstance(entry, dict):
            raise SourceError("malformed payload: pools")
        pool_name = required(entry, "name")
        raw_state = (_opt_str(entry, "state") or "unknown").lower()
        state = raw_state if raw_state in VALID_POOL_STATES else "unknown"
        parsed.append(
            StoragePoolReading(name=pool_name, state=state, detail=_opt_str(entry, "detail"))
        )
    return tuple(parsed)


def _items(document: Any) -> list[dict[str, Any]]:
    if not isinstance(document, dict):
        raise SourceError("malformed payload: appliances")
    complete = document.get("complete")
    if complete is False:
        raise SourceError("truncated report")
    if complete is not None and not isinstance(complete, bool):
        raise SourceError("malformed payload: complete")
    items = document.get("items")
    if not isinstance(items, list) or not all(isinstance(item, dict) for item in items):
        raise SourceError("malformed payload: appliances")
    return items


class ApplianceReportCollector:
    """Reads bounded read-only router firmware and storage health reports over HTTPS."""

    name = "ApplianceReport"

    def __init__(
        self,
        report_url: str | None,
        token: str | None = None,
        cert_pem: str | None = None,
        fetch: Fetch = fetch_json,
    ):
        self.report_url = (report_url or "").strip()
        self._token = token or None
        self.cert_pem = cert_pem or None
        self.fetch = fetch

    def __repr__(self) -> str:
        token = "<redacted>" if self._token else None
        return f"ApplianceReportCollector(report_url={self.report_url!r}, token={token!r})"

    def missing(self) -> list[str]:
        return [] if self.report_url else ["KEEP_APPLIANCE_REPORT_URL"]

    def _headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        return headers

    def _paged(self) -> list[dict[str, Any]]:
        collected: list[dict[str, Any]] = []
        next_url: str | None = self.report_url
        expected_origin = _origin(self.report_url)
        total: Any = None
        for _ in range(MAX_PAGES):
            document = self.fetch(
                next_url,
                headers=self._headers(),
                trust_pem=self.cert_pem,
                limits=_LIMITS,
            )
            page_items = _items(document)
            if len(collected) + len(page_items) > MAX_APPLIANCES:
                raise SourceError("too many appliances")
            collected.extend(page_items)
            total = document.get("total_items")
            next_url = text(document.get("next_page"))
            if next_url is None:
                break
            if _origin(next_url) != expected_origin:
                raise SourceError("malformed payload: next_page")
        else:
            raise SourceError("too many pages")
        if isinstance(total, bool) or not isinstance(total, int) or total < 0:
            raise SourceError("malformed payload: total_items")
        if len(collected) != total:
            raise SourceError("truncated report")
        refs = [ref for ref in (text(item.get("id")) for item in collected) if ref]
        if len(set(refs)) != len(refs):
            raise SourceError("truncated report")
        return collected

    def _observation(self, item: dict[str, Any], now: datetime) -> Observation:
        ref = required(item, "id")
        role = required(item, "role").lower()
        if role not in VALID_ROLES:
            raise SourceError("malformed payload: role")
        firmware_current = _opt_str(item, "firmware_current")
        firmware_target = _opt_str(item, "firmware_target")
        report = ApplianceReport(
            role=role,
            reported_at=_parse_dt(item.get("reported_at"), "reported_at"),
            expires_at=_parse_dt(item.get("expires_at"), "expires_at"),
            firmware_current=firmware_current,
            firmware_target=firmware_target,
            pools=_parse_pools(item.get("pools")),
        )
        detail = _opt_str(item, "detail") or firmware_current
        return Observation(
            source=self.name,
            ref=ref,
            observed_at=now,
            kind=Kind.NETWORK_DEVICE,
            name=_opt_str(item, "name") or ref,
            detail=detail,
            serial=serial(item.get("serial")),
            machine_id=machine_id(item.get("machine_id")),
            macs=_macs(item.get("macs") if "macs" in item else item.get("mac")),
            online=_opt_bool(item, "online"),
            firmware_target=firmware_target,
            link=_opt_str(item, "link"),
            appliance=report,
        )

    def collect(self) -> list[Observation]:
        now = datetime.now(UTC)
        return [self._observation(item, now) for item in self._paged()]
