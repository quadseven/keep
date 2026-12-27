"""Explicit, read-only local endpoint protection report collector."""

from __future__ import annotations

import re
import time
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from keep.collectors import Fetch
from keep.collectors.parse import mac, machine_id, required, serial, text
from keep.model import Kind, Observation, SourceError
from keep.net import TOTAL_TIMEOUT, Limits, fetch_json
from keep.protection import normalize_os_family, parse_protection_dict, parse_support_dict

MAX_PAGES = 20
MAX_ITEMS = 5000
_MAC_SPLIT = re.compile(r"[,;\s]+")


def _origin(url: str) -> tuple[str, str, int | None]:
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as error:
        raise SourceError("malformed payload: next_page") from error
    if (
        parts.scheme != "https"
        or not parts.hostname
        or parts.username is not None
        or parts.fragment
    ):
        raise SourceError("malformed payload: next_page")
    return parts.scheme, parts.hostname, port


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
        raise SourceError("malformed payload: protection reports")
    return items


class LocalProtectionCollector:
    """Reads a bounded, read-only JSON feed of local endpoint protection reports."""

    name = "LocalProtection"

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
        return "LocalProtectionCollector(<redacted>)"

    def missing(self) -> list[str]:
        return [] if self.report_url else ["KEEP_PROTECTION_REPORT_URL"]

    def _headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        return headers

    def _paged(self) -> list[dict[str, Any]]:
        collected: list[dict[str, Any]] = []
        next_url: str | None = self.report_url
        expected_origin = _origin(self.report_url)
        total: int | None = None
        deadline = time.monotonic() + TOTAL_TIMEOUT
        for _ in range(MAX_PAGES):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise SourceError("timed out")
            document = self.fetch(
                next_url,
                headers=self._headers(),
                trust_pem=self.cert_pem,
                limits=Limits(total_timeout=remaining),
            )
            page_items = _items(document)
            if len(collected) + len(page_items) > MAX_ITEMS:
                raise SourceError("too many protection reports")
            collected.extend(page_items)
            count = document.get("total_items")
            if type(count) is not int or count < 0 or count > MAX_ITEMS:
                raise SourceError("malformed payload: total_items")
            if total is not None and total != count:
                raise SourceError("partial response")
            total = count
            if document.get("next_page") is None:
                break
            next_url = required(document, "next_page")
            if _origin(next_url) != expected_origin:
                raise SourceError("malformed payload: next_page")
        else:
            raise SourceError("too many pages")
        if len(collected) != total:
            raise SourceError("partial response")
        refs = [required(item, "id") for item in collected]
        if len(set(refs)) != len(refs):
            raise SourceError("partial response")
        return collected

    def _observation(self, item: dict[str, Any], now: datetime) -> Observation:
        ref = required(item, "id")
        raw_protection = item.get("protection")
        if raw_protection is None:
            raw_protection = item.get("antivirus")
        protection = parse_protection_dict(raw_protection, source_kind="local", field="protection")
        support = parse_support_dict(item.get("os_support"), field="os_support")
        os_family = normalize_os_family(
            item.get("os_family") or item.get("os") or item.get("os_edition")
        )
        return Observation(
            source=self.name,
            ref=ref,
            observed_at=now,
            kind=Kind.COMPUTER,
            name=text(item.get("name")) or ref,
            detail=text(item.get("os")) or text(item.get("detail")),
            serial=serial(item.get("serial")),
            machine_id=machine_id(item.get("machine_id")),
            macs=_macs(item.get("macs") if "macs" in item else item.get("mac")),
            os_family=os_family,
            os_edition=text(item.get("os_edition")),
            os_release=text(item.get("os_release")),
            protection=protection,
            support=support,
        )

    def collect(self) -> list[Observation]:
        now = datetime.now(UTC)
        return [self._observation(item, now) for item in self._paged()]
