"""Collect complete source readings and retain the last good batch on failure."""

from __future__ import annotations

import contextlib
import json
import logging
import math
import os
import tempfile
import threading
from collections import deque
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from copy import copy
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any

import psycopg

from keep.collectors import Collector
from keep.episodes import advance
from keep.model import (
    ApplianceReport,
    ConnectorBuildReport,
    ImageScanReport,
    Kind,
    Observation,
    ProtectionReport,
    SourceError,
    SourceFailure,
    SourceRecord,
    SourceState,
    StoragePoolReading,
    SupportReport,
    VulnerabilityMatch,
)
from keep.protection import parse_iso_date

if TYPE_CHECKING:
    from keep.storage import ReadingStore

log = logging.getLogger("keep.runner")
FAILURES_KEPT = 200
# Each pass takes a fresh token and reads every source in full, so a shorter
# interval only adds load on the vendors' APIs.
MIN_INTERVAL_SECONDS = 60.0
_CACHE_VERSION = 1
_CACHED_REASON = "cached reading; awaiting live poll"


def _format_dt(moment: datetime | None) -> str | None:
    return moment.isoformat() if moment is not None else None


def _parse_dt(value: Any, *, required: bool) -> datetime | None:
    if value is None:
        if required:
            raise ValueError("missing required timestamp")
        return None
    if not isinstance(value, str):
        raise ValueError("timestamp must be a string")
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        raise ValueError("timestamp must include timezone offset")
    return parsed


def _req_str(data: dict[str, Any], key: str) -> str:
    value = data.get(key)
    if not isinstance(value, str):
        raise ValueError(f"{key} must be a string")
    return value


def _opt_str(data: dict[str, Any], key: str) -> str | None:
    value = data.get(key)
    if value is not None and not isinstance(value, str):
        raise ValueError(f"{key} must be a string or null")
    return value


def _opt_bool(data: dict[str, Any], key: str) -> bool | None:
    value = data.get(key)
    if value is not None and not isinstance(value, bool):
        raise ValueError(f"{key} must be a boolean or null")
    return value


def _opt_int(data: dict[str, Any], key: str) -> int | None:
    value = data.get(key)
    if value is not None and (isinstance(value, bool) or not isinstance(value, int)):
        raise ValueError(f"{key} must be an integer or null")
    return value


def _parse_macs(value: Any) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValueError("macs must be a list of strings")
    return tuple(value)


def _serialize_connector(report: ConnectorBuildReport | None) -> dict[str, Any] | None:
    if report is None:
        return None
    return {
        "product": report.product,
        "enrollment_ref": report.enrollment_ref,
        "installed_build": report.installed_build,
        "controller_release": report.controller_release,
        "latest_downloadable_build": report.latest_downloadable_build,
        "reported_at": _format_dt(report.reported_at),
    }


def _deserialize_connector(raw: Any) -> ConnectorBuildReport | None:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ValueError("connector must be an object or null")
    return ConnectorBuildReport(
        product=_req_str(raw, "product"),
        enrollment_ref=_opt_str(raw, "enrollment_ref"),
        installed_build=_opt_str(raw, "installed_build"),
        controller_release=_opt_str(raw, "controller_release"),
        latest_downloadable_build=_opt_str(raw, "latest_downloadable_build"),
        reported_at=_parse_dt(raw.get("reported_at"), required=False),
    )


def _deserialize_protection(raw: Any) -> ProtectionReport | None:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ValueError("protection must be an object or null")
    source_kind = _req_str(raw, "source_kind")
    if source_kind not in {"managed", "local"}:
        raise ValueError("protection source_kind must be managed or local")
    scan_mode = _opt_str(raw, "scan_mode")
    if scan_mode is not None and scan_mode not in {"realtime", "scheduled"}:
        raise ValueError("protection scan_mode must be realtime or scheduled")
    return ProtectionReport(
        source_kind=source_kind,
        provider=_opt_str(raw, "provider"),
        realtime_enabled=_opt_bool(raw, "realtime_enabled"),
        definitions_current=_opt_bool(raw, "definitions_current"),
        assessed_at=_parse_dt(raw.get("assessed_at"), required=False),
        last_scan_at=_parse_dt(raw.get("last_scan_at"), required=False),
        scan_mode=scan_mode,
        installed=_opt_bool(raw, "installed"),
    )


def _deserialize_support(raw: Any) -> SupportReport | None:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ValueError("support must be an object or null")
    return SupportReport(
        edition=_opt_str(raw, "edition"),
        release=_opt_str(raw, "release"),
        end_of_support_on=parse_iso_date(
            _opt_str(raw, "end_of_support_on"), field="end_of_support_on"
        ),
        published_on=parse_iso_date(_opt_str(raw, "published_on"), field="published_on"),
        source=_opt_str(raw, "source"),
        link=_opt_str(raw, "link"),
    )


def _serialize_appliance(report: ApplianceReport | None) -> dict[str, Any] | None:
    if report is None:
        return None
    return {
        "role": report.role,
        "reported_at": _format_dt(report.reported_at),
        "expires_at": _format_dt(report.expires_at),
        "firmware_current": report.firmware_current,
        "firmware_target": report.firmware_target,
        "pools": [
            {"name": pool.name, "state": pool.state, "detail": pool.detail} for pool in report.pools
        ],
    }


def _deserialize_pools(raw: Any) -> tuple[StoragePoolReading, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise ValueError("appliance pools must be a list")
    pools: list[StoragePoolReading] = []
    for item in raw:
        if not isinstance(item, dict):
            raise ValueError("storage pool must be an object")
        pools.append(
            StoragePoolReading(
                name=_req_str(item, "name"),
                state=_req_str(item, "state"),
                detail=_opt_str(item, "detail"),
            )
        )
    return tuple(pools)


def _deserialize_appliance(raw: Any) -> ApplianceReport | None:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ValueError("appliance must be an object or null")
    return ApplianceReport(
        role=_req_str(raw, "role"),
        reported_at=_parse_dt(raw.get("reported_at"), required=False),
        expires_at=_parse_dt(raw.get("expires_at"), required=False),
        firmware_current=_opt_str(raw, "firmware_current"),
        firmware_target=_opt_str(raw, "firmware_target"),
        pools=_deserialize_pools(raw.get("pools")),
    )


def _serialize_image_scan(report: ImageScanReport) -> dict[str, Any]:
    return {
        **asdict(report),
        "scanned_at": _format_dt(report.scanned_at),
        "feed_updated_at": _format_dt(report.feed_updated_at),
        "matches": [asdict(m) for m in report.matches],
    }


def _deserialize_image_scan(raw: Any) -> ImageScanReport | None:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ValueError("image_scan must be an object or null")
    raw_matches = raw.get("matches", [])
    if not isinstance(raw_matches, list) or not all(isinstance(m, dict) for m in raw_matches):
        raise ValueError("image_scan matches must be a list of objects")
    matches = tuple(
        VulnerabilityMatch(
            advisory=_req_str(m, "advisory"),
            package=_req_str(m, "package"),
            installed=_req_str(m, "installed"),
            severity=_req_str(m, "severity"),
            fixed_version=_opt_str(m, "fixed_version"),
            link=_opt_str(m, "link"),
        )
        for m in raw_matches
    )
    raw_digests = raw.get("digests", [])
    if not isinstance(raw_digests, list) or not all(isinstance(d, str) for d in raw_digests):
        raise ValueError("image_scan digests must be a list of strings")
    return ImageScanReport(
        digest=_opt_str(raw, "digest"),
        status=_req_str(raw, "status"),
        scanned_at=_parse_dt(raw.get("scanned_at"), required=False),
        feed_updated_at=_parse_dt(raw.get("feed_updated_at"), required=False),
        scanner=_opt_str(raw, "scanner"),
        matches=matches,
        reason=_opt_str(raw, "reason"),
        digests=tuple(raw_digests),
    )


def _serialize_observation(obs: Observation) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "source": obs.source,
        "ref": obs.ref,
        "observed_at": obs.observed_at.isoformat(),
        "kind": obs.kind.value,
        "name": obs.name,
        "detail": obs.detail,
        "serial": obs.serial,
        "machine_id": obs.machine_id,
        "macs": list(obs.macs),
        "online": obs.online,
        "last_seen": _format_dt(obs.last_seen),
        "updates_critical": obs.updates_critical,
        "updates_other": obs.updates_other,
        "vulns_critical": obs.vulns_critical,
        "vulns_other": obs.vulns_other,
        "reboot_required": obs.reboot_required,
        "firmware_pending": obs.firmware_pending,
        "firmware_target": obs.firmware_target,
        "image_digest": obs.image_digest,
        "parent_ref": obs.parent_ref,
        "parent_name": obs.parent_name,
        "link": obs.link,
    }
    if obs.os_family is not None:
        payload["os_family"] = obs.os_family
    if obs.os_edition is not None:
        payload["os_edition"] = obs.os_edition
    if obs.os_release is not None:
        payload["os_release"] = obs.os_release
    if obs.protection is not None:
        payload["protection"] = {
            **asdict(obs.protection),
            "assessed_at": _format_dt(obs.protection.assessed_at),
            "last_scan_at": _format_dt(obs.protection.last_scan_at),
        }
    if obs.support is not None:
        payload["support"] = asdict(obs.support)
    if obs.connector is not None:
        payload["connector"] = _serialize_connector(obs.connector)
    if obs.appliance is not None:
        payload["appliance"] = _serialize_appliance(obs.appliance)
    if obs.image_scan is not None:
        payload["image_scan"] = _serialize_image_scan(obs.image_scan)
    return payload


def _deserialize_observation(raw: Any, expected_source: str) -> Observation:
    if not isinstance(raw, dict):
        raise ValueError("observation must be an object")
    source = _req_str(raw, "source")
    if source != expected_source:
        raise ValueError("observation source does not match enclosing source")
    observed_at = _parse_dt(raw.get("observed_at"), required=True)
    if observed_at is None:
        raise ValueError("observed_at is required")
    kind = Kind(_req_str(raw, "kind"))
    return Observation(
        source=source,
        ref=_req_str(raw, "ref"),
        observed_at=observed_at,
        kind=kind,
        name=_req_str(raw, "name"),
        detail=_opt_str(raw, "detail"),
        serial=_opt_str(raw, "serial"),
        machine_id=_opt_str(raw, "machine_id"),
        macs=_parse_macs(raw.get("macs", [])),
        online=_opt_bool(raw, "online"),
        last_seen=_parse_dt(raw.get("last_seen"), required=False),
        updates_critical=_opt_int(raw, "updates_critical"),
        updates_other=_opt_int(raw, "updates_other"),
        vulns_critical=_opt_int(raw, "vulns_critical"),
        vulns_other=_opt_int(raw, "vulns_other"),
        reboot_required=_opt_bool(raw, "reboot_required"),
        firmware_pending=_opt_bool(raw, "firmware_pending"),
        firmware_target=_opt_str(raw, "firmware_target"),
        image_digest=_opt_str(raw, "image_digest"),
        parent_ref=_opt_str(raw, "parent_ref"),
        parent_name=_opt_str(raw, "parent_name"),
        link=_opt_str(raw, "link"),
        os_family=_opt_str(raw, "os_family"),
        os_edition=_opt_str(raw, "os_edition"),
        os_release=_opt_str(raw, "os_release"),
        protection=_deserialize_protection(raw.get("protection")),
        support=_deserialize_support(raw.get("support")),
        connector=_deserialize_connector(raw.get("connector")),
        appliance=_deserialize_appliance(raw.get("appliance")),
        image_scan=_deserialize_image_scan(raw.get("image_scan")),
    )


def _serialize_snapshot(records: dict[str, SourceRecord]) -> dict[str, Any]:
    sources: dict[str, Any] = {}
    for name, record in records.items():
        if record.last_success is None and not record.observations:
            continue
        sources[name] = {
            "last_success": _format_dt(record.last_success),
            "observations": [_serialize_observation(obs) for obs in record.observations],
        }
    return {"version": _CACHE_VERSION, "sources": sources}


def _deserialize_source(
    source_name: str, raw_entry: Any
) -> tuple[datetime | None, list[Observation]]:
    if not isinstance(raw_entry, dict):
        raise ValueError("source entry must be an object")
    last_success = _parse_dt(raw_entry.get("last_success"), required=False)
    raw_observations = raw_entry.get("observations")
    if not isinstance(raw_observations, list):
        raise ValueError("observations must be a list")
    observations = [_deserialize_observation(item, source_name) for item in raw_observations]
    return last_success, observations


def _deserialize_snapshot(raw: Any) -> dict[str, tuple[datetime | None, list[Observation]]]:
    if not isinstance(raw, dict):
        raise ValueError("snapshot root must be an object")
    version = raw.get("version")
    if type(version) is not int or version != _CACHE_VERSION:
        raise ValueError("unsupported snapshot version")
    sources = raw.get("sources")
    if not isinstance(sources, dict):
        raise ValueError("snapshot sources must be an object")
    restored: dict[str, tuple[datetime | None, list[Observation]]] = {}
    for name, entry in sources.items():
        if not isinstance(name, str):
            raise ValueError("source name must be a string")
        restored[name] = _deserialize_source(name, entry)
    return restored


def _write_snapshot_atomic(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = handle.name
            json.dump(payload, handle, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
        tmp_path = None
    finally:
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                os.unlink(tmp_path)


class Runner:
    def __init__(
        self,
        collectors: Sequence[Collector],
        interval_seconds: float,
        cache_path: Path | None = None,
        *,
        store: ReadingStore | None = None,
        read_sources: Sequence[str] | None = None,
    ):
        # Zero, negative and nan make Event.wait return at once, so the loop
        # would call every source back to back; inf makes wait raise and stops
        # collection after one pass. Refuse both at startup.
        if not math.isfinite(interval_seconds) or interval_seconds < MIN_INTERVAL_SECONDS:
            raise ValueError(
                "KEEP_COLLECT_INTERVAL_SECONDS must be a finite number of seconds, "
                f"at least {MIN_INTERVAL_SECONDS:g}"
            )
        if store is not None and cache_path is not None:
            raise ValueError("choose one inventory store")
        self.reader = read_sources is not None
        if self.reader and (store is None or collectors):
            raise ValueError("shared readers need storage and no collectors")
        self.storage_available = False
        self.store = store
        self._unpublished: dict[str, SourceFailure] = {}
        self.collectors = list(collectors)
        self.interval = interval_seconds
        self.cache_path = Path(cache_path) if cache_path is not None else None
        self.lock = threading.Lock()
        self._cache_lock = threading.Lock()
        names = read_sources if read_sources is not None else [c.name for c in self.collectors]
        self.records = {name: SourceRecord(name) for name in names}
        self.failures: deque[SourceFailure] = deque(maxlen=FAILURES_KEPT)
        self.generation = 0
        self.stop = threading.Event()
        if self.cache_path is not None:
            self._load_cache()
        self.thread = threading.Thread(target=self._loop, name="keep-runner", daemon=True)

    def _load_cache(self) -> None:
        if self.cache_path is None:
            return
        try:
            raw = json.loads(self.cache_path.read_text(encoding="utf-8"))
            restored = _deserialize_snapshot(raw)
        except (OSError, ValueError, TypeError) as error:
            log.warning("cache_load_failed path=%s error=%s", self.cache_path, type(error).__name__)
            return
        for name, (last_success, observations) in restored.items():
            record = self.records.get(name)
            if record is None or (last_success is None and not observations):
                continue
            record.state = SourceState.PENDING
            record.reason = _CACHED_REASON
            record.last_success = last_success
            record.observations = observations

    def _save_cache(self) -> None:
        if self.cache_path is None:
            return
        with self._cache_lock:
            with self.lock:
                payload = _serialize_snapshot(self.records)
            try:
                _write_snapshot_atomic(self.cache_path, payload)
            except OSError as error:
                log.warning(
                    "cache_save_failed path=%s error=%s", self.cache_path, type(error).__name__
                )

    def _mark_overdue(self, records: dict[str, SourceRecord]) -> None:
        threshold = datetime.now(UTC) - timedelta(seconds=2 * self.interval)
        for record in records.values():
            if (
                record.state is SourceState.OK
                and record.last_attempt is not None
                and record.last_attempt < threshold
            ):
                record.state = SourceState.FAILED
                record.reason = "collection overdue"

    def _refresh(self) -> None:
        if self.store is None:
            return
        try:
            records, failures = self.store.read(self.records)
        except (psycopg.Error, ValueError, TypeError):
            self.storage_available = False
            log.warning("inventory_read_failed")
            for record in self.records.values():
                if record.reason != "storage unavailable":
                    record.state = SourceState.FAILED
                    record.reason = "storage unavailable"
                    self.generation += 1
            return
        self.storage_available = True
        if self.reader:
            self._mark_overdue(records)
        # A rejected transaction cannot record its own failure. Keep that gap
        # visible in this process until a newer attempt reaches storage.
        for name, failure in list(self._unpublished.items()):
            record = records[name]
            if record.last_attempt is not None and record.last_attempt >= failure.at:
                del self._unpublished[name]
                continue
            record.state = SourceState.FAILED
            record.last_attempt = failure.at
            record.reason = failure.reason
            failures.append(failure)
        if self._unpublished:
            failures = sorted(failures, key=lambda failure: failure.at)[-FAILURES_KEPT:]
        if records != self.records or failures != list(self.failures):
            self.records = records
            self.failures = deque(failures, maxlen=FAILURES_KEPT)
            self.generation += 1

    def snapshot(self) -> tuple[list[SourceRecord], list[SourceFailure]]:
        records, failures, _ = self.snapshot_with_generation()
        return records, failures

    def snapshot_with_generation(self) -> tuple[list[SourceRecord], list[SourceFailure], int]:
        with self.lock:
            self._refresh()
            return (
                [copy(record) for record in self.records.values()],
                list(self.failures),
                self.generation,
            )

    def _publish(self, attempt: SourceRecord) -> None:
        now = attempt.last_attempt
        if now is None:
            raise ValueError("poll requires a start time")
        if self.store is not None:
            try:
                self.store.publish(attempt)
            except (psycopg.Error, ValueError, TypeError):
                log.warning("inventory_write_failed source=%s", attempt.name)
                with self.lock:
                    previous = self._unpublished.get(attempt.name)
                    if previous is None or previous.at < now:
                        self._unpublished[attempt.name] = SourceFailure(
                            attempt.name, now, "storage unavailable"
                        )
            return
        with self.lock:
            previous = self.records[attempt.name]
            if previous.last_attempt is not None and previous.last_attempt >= now:
                return
            if attempt.state is not SourceState.OK:
                attempt.last_success = previous.last_success
                attempt.observations = previous.observations
                attempt.episodes = previous.episodes
            else:
                attempt.episodes = advance(
                    previous.episodes, previous.last_attempt, now, attempt.observations
                )
            if attempt.state is SourceState.FAILED and attempt.reason:
                self.failures.append(SourceFailure(attempt.name, now, attempt.reason))
            self.records[attempt.name] = attempt
            self.generation += 1
        if attempt.state is SourceState.OK:
            self._save_cache()

    @staticmethod
    def _read_one(collector: Collector, now: datetime) -> SourceRecord:
        missing = collector.missing()
        if missing:
            return SourceRecord(
                collector.name, SourceState.NOT_CONFIGURED, "missing " + ", ".join(missing), now
            )
        try:
            observations = collector.collect()
        except SourceError as error:
            reason = error.reason
        except Exception as error:  # noqa: BLE001 - one source must not stop the others
            reason = f"collector error: {type(error).__name__}"
        else:
            return SourceRecord(
                collector.name,
                SourceState.OK,
                last_attempt=now,
                last_success=now,
                observations=observations,
            )
        log.warning("source_failed source=%s reason=%s", collector.name, reason)
        return SourceRecord(collector.name, SourceState.FAILED, reason, now)

    def _collect_one(self, collector: Collector) -> None:
        self._publish(self._read_one(collector, datetime.now(UTC)))

    def publish_once(self) -> bool | None:
        """Run a scheduled pass only if this process wins the current interval."""
        if self.store is None or not self.collectors:
            raise ValueError("scheduled publication requires shared storage and collectors")
        claim = self.store.claim(self.interval)
        if claim is None:
            return None
        with ThreadPoolExecutor(max_workers=len(self.collectors)) as pool:
            futures = [pool.submit(self._read_one, c, claim.started_at) for c in self.collectors]
            attempts = [future.result() for future in futures]
        published = self.store.commit_batch(claim, attempts)
        if published and claim.cleanup_due:
            self._prune(claim.started_at)
        return published

    def _prune(self, now: datetime) -> bool:
        """The readings are stored by now, so a failed clean-up is no failed
        pass. It stays due and the next pass tries it again."""
        try:
            self.store.prune(now)
        except psycopg.Error as error:
            log.warning("inventory_cleanup_failed error=%s", type(error).__name__)
            return False
        return True

    def collect_once(self) -> None:
        if len(self.collectors) <= 1:
            for collector in self.collectors:
                self._collect_one(collector)
            return
        with ThreadPoolExecutor(
            max_workers=len(self.collectors), thread_name_prefix="keep-collect"
        ) as pool:
            futures = [pool.submit(self._collect_one, collector) for collector in self.collectors]
            for future in futures:
                future.result()

    def _loop(self) -> None:
        cleaned = None
        while not self.stop.is_set():
            self.collect_once()
            now = datetime.now(UTC)
            if self.store is not None and cleaned != now.date() and self._prune(now):
                cleaned = now.date()
            self.stop.wait(self.interval)

    def start(self) -> None:
        self.thread.start()
