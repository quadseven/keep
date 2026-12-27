"""Action1: managed endpoints with update, vulnerability and reboot state."""

from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote, urlencode

from keep.collectors import Fetch
from keep.collectors.parse import count, mac, machine_id, required, serial, text
from keep.model import Kind, Observation, SourceError
from keep.net import fetch_json
from keep.protection import normalize_os_family, parse_protection_dict, parse_support_dict

PAGE_SIZE = 100
MAX_PAGES = 100
MAX_ORG_WORKERS = 4
LAST_SEEN_FORMAT = "%Y-%m-%d_%H-%M-%S"
_MAC_SPLIT = re.compile(r"[,;\s]+")
_MACHINE_ID_FIELDS = (
    "machine_id",
    "system_uuid",
    "bios_uuid",
    "uuid",
    "UUID",
    "OS_id",
)


def _machine_id(item: dict[str, Any]) -> str | None:
    for field in _MACHINE_ID_FIELDS:
        found = machine_id(item.get(field))
        if found is not None:
            return found
    return None


def _macs(value: Any) -> tuple[str, ...]:
    if isinstance(value, str):
        candidates: Any = _MAC_SPLIT.split(value)
    elif isinstance(value, list | tuple):
        candidates = value
    else:
        return ()
    return tuple(dict.fromkeys(addr for part in candidates if (addr := mac(part)) is not None))


def _items(document: Any, what: str) -> list[dict[str, Any]]:
    items = document.get("items") if isinstance(document, dict) else None
    if not isinstance(items, list) or not all(isinstance(item, dict) for item in items):
        raise SourceError(f"malformed payload: {what}")
    return items


def _yes_no(value: Any) -> bool | None:
    return {"yes": True, "no": False}.get((text(value) or "").lower())


def _online(value: Any) -> bool | None:
    return {"connected": True, "disconnected": False}.get((text(value) or "").lower())


def _last_seen(value: Any) -> datetime | None:
    raw = text(value)
    if raw is None:
        return None
    try:
        return datetime.strptime(raw, LAST_SEEN_FORMAT).replace(tzinfo=UTC)
    except ValueError:
        return None


def _pair(value: Any, field: str) -> tuple[int | None, int | None]:
    if value is None:
        return None, None
    if not isinstance(value, dict):
        raise SourceError(f"malformed payload: {field}")
    return count(value.get("critical"), field), count(value.get("other"), field)


class Action1Collector:
    name = "Action1"

    def __init__(
        self,
        base_url: str | None,
        client_id: str | None,
        client_secret: str | None,
        fetch: Fetch = fetch_json,
    ):
        self.base_url = (base_url or "").rstrip("/")
        self.client_id = client_id
        self.client_secret = client_secret
        self.fetch = fetch

    def missing(self) -> list[str]:
        needed = {
            "KEEP_ACTION1_BASE_URL": self.base_url,
            "KEEP_ACTION1_CLIENT_ID": self.client_id,
            "KEEP_ACTION1_CLIENT_SECRET": self.client_secret,
        }
        return [key for key, value in needed.items() if not value]

    def _token(self) -> str:
        document = self.fetch(
            f"{self.base_url}/oauth2/token",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            body=urlencode(
                {"client_id": self.client_id, "client_secret": self.client_secret}
            ).encode(),
        )
        token = text(document.get("access_token")) if isinstance(document, dict) else None
        if token is None:
            raise SourceError("malformed payload: token")
        return token

    def _paged(self, url: str, headers: dict[str, str], what: str) -> list[dict[str, Any]]:
        """Every item of a paged list, or SourceError: a short list would hide devices."""
        collected: list[dict[str, Any]] = []
        next_url: str | None = url
        total = None
        for _ in range(MAX_PAGES):
            document = self.fetch(next_url, headers=headers)
            collected.extend(_items(document, what))
            total = document.get("total_items")
            next_url = text(document.get("next_page"))
            if next_url is None:
                break
            if not next_url.startswith(f"{self.base_url}/"):
                # The bearer token only ever goes back to the configured API.
                raise SourceError("malformed payload: next_page")
        else:
            raise SourceError("too many pages")
        try:
            expected = int(total)
        except (TypeError, ValueError) as error:
            raise SourceError("malformed payload: total_items") from error
        if len(collected) != expected:
            raise SourceError("partial response")
        # Pages are read by offset, so an item added or removed between two
        # reads shifts the list: one item comes back twice and another is
        # never returned, while the count still matches total_items.
        # A missing id is left for the caller's read to report as malformed.
        ids = [ref for ref in (text(item.get("id")) for item in collected) if ref]
        if len(set(ids)) != len(ids):
            raise SourceError("partial response")
        return collected

    def _endpoints(self, organization: str, headers: dict[str, str]) -> list[dict[str, Any]]:
        return self._paged(
            f"{self.base_url}/endpoints/managed/{quote(organization, safe='')}"
            f"?fields=*&limit={PAGE_SIZE}",
            headers,
            "endpoints",
        )

    def _observation(self, item: dict[str, Any], now: datetime) -> Observation:
        updates = _pair(item.get("missing_updates"), "missing_updates")
        vulns = _pair(item.get("vulnerabilities"), "vulnerabilities")
        detail = text(item.get("OS")) or text(item.get("platform"))
        raw_av = item.get("antivirus")
        if raw_av is None:
            raw_av = item.get("endpoint_protection")
        protection = parse_protection_dict(raw_av, source_kind="managed", field="antivirus")
        support = parse_support_dict(item.get("os_support"), field="os_support")
        os_family = normalize_os_family(
            item.get("os_family") or item.get("OS") or item.get("platform")
        )
        os_edition = text(item.get("os_edition")) or text(item.get("OS_edition"))
        os_release = (
            text(item.get("os_release"))
            or text(item.get("OS_release"))
            or text(item.get("OS_version"))
        )
        return Observation(
            source=self.name,
            ref=required(item, "id"),
            observed_at=now,
            kind=Kind.COMPUTER,
            name=text(item.get("name")) or text(item.get("device_name")) or required(item, "id"),
            detail=detail,
            serial=serial(item.get("serial")),
            machine_id=_machine_id(item),
            macs=_macs(item.get("MAC")),
            online=_online(item.get("status")),
            last_seen=_last_seen(item.get("last_seen")),
            updates_critical=updates[0],
            updates_other=updates[1],
            vulns_critical=vulns[0],
            vulns_other=vulns[1],
            reboot_required=_yes_no(item.get("reboot_required")),
            link=self.base_url.split("/api/", 1)[0],
            os_family=os_family,
            os_edition=os_edition,
            os_release=os_release,
            protection=protection,
            support=support,
        )

    def collect(self) -> list[Observation]:
        headers = {"Authorization": f"Bearer {self._token()}"}
        now = datetime.now(UTC)
        # The organization list pages like the endpoint list. Reading only its
        # first page would drop every endpoint of the organizations after it.
        organizations = self._paged(f"{self.base_url}/organizations", headers, "organizations")
        org_ids = [required(organization, "id") for organization in organizations]
        if len(org_ids) <= 1:
            endpoint_lists = [self._endpoints(org_id, headers) for org_id in org_ids]
        else:
            with ThreadPoolExecutor(
                max_workers=min(MAX_ORG_WORKERS, len(org_ids)),
                thread_name_prefix="keep-action1",
            ) as pool:
                futures = [pool.submit(self._endpoints, org_id, headers) for org_id in org_ids]
                try:
                    endpoint_lists = [future.result() for future in futures]
                except BaseException:
                    for future in futures:
                        future.cancel()
                    raise
        observations: list[Observation] = []
        for endpoints in endpoint_lists:
            observations.extend(self._observation(item, now) for item in endpoints)
        return observations
