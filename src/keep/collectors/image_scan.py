"""Read-only collector for image vulnerability scan reports.

The feed wraps one JSON document: ``{"scans": [ ... ]}``, each entry a scan
report exactly as the scanner writes it (schema read from the scanner's own
repository). The scanner's data is the distribution's own verdict - nothing
is judged here, only read.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from keep.collectors import Fetch
from keep.model import ImageScanReport, Kind, Observation, SourceError, VulnerabilityMatch
from keep.net import CONNECT_TIMEOUT, TOTAL_TIMEOUT, Limits, fetch_json

MAX_SCANS = 500
_LIMITS = Limits(connect_timeout=CONNECT_TIMEOUT, total_timeout=TOTAL_TIMEOUT)


def _no_read(entry: Any) -> bool:
    return not isinstance(entry, dict) or not isinstance(entry.get("matches"), list)


def _entry_digest(entry: dict[str, Any]) -> str | None:
    source = entry.get("source")
    target = source.get("target") if isinstance(source, dict) else None
    if not isinstance(target, dict):
        return None
    for key in ("manifestDigest", "imageID"):
        value = target.get(key)
        if isinstance(value, str) and value.startswith("sha256:"):
            return value
    return None


def _entry_db_time(entry: dict[str, Any]) -> datetime | None:
    # The vulnerability database's own build time: the feed time every row
    # of the scan stands on.
    descriptor = entry.get("descriptor")
    if not isinstance(descriptor, dict):
        return None
    database = descriptor.get("db")
    if not isinstance(database, dict):
        return None
    for key in ("Built", "built"):
        value = database.get(key)
        if not isinstance(value, str) or not value:
            continue
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    return None


def _entry_scanned_at(entry: dict[str, Any], now: datetime) -> datetime:
    descriptor = entry.get("descriptor")
    timestamp = descriptor.get("timestamp") if isinstance(descriptor, dict) else None
    if isinstance(timestamp, str) and timestamp:
        try:
            return datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        except ValueError:
            pass
    return now


def _word(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


def _first_fix(vulnerability: dict[str, Any]) -> str | None:
    fix = vulnerability.get("fix")
    versions = fix.get("versions") if isinstance(fix, dict) else None
    if isinstance(versions, list) and versions:
        return _word(versions[0])
    return None


def _row(row: Any) -> VulnerabilityMatch | None:
    """One match row as the matcher reads it, or None when the row does not
    read: for it the whole scan stays unknown."""
    if not isinstance(row, dict):
        return None
    vulnerability = row.get("vulnerability")
    artifact = row.get("artifact")
    if not isinstance(vulnerability, dict) or not isinstance(artifact, dict):
        return None
    advisory = _word(vulnerability.get("id"))
    package = _word(artifact.get("name"))
    installed = _word(artifact.get("version"))
    if not (advisory and package and installed):
        return None
    return VulnerabilityMatch(
        advisory=advisory,
        package=package,
        installed=installed,
        severity=_word(vulnerability.get("severity")) or "unknown",
        fixed_version=_first_fix(vulnerability),
        link=_word(vulnerability.get("dataSource")),
    )


def _entry_matches(entry: dict[str, Any]) -> tuple[VulnerabilityMatch, ...] | None:
    rows = [_row(row) for row in entry["matches"]]
    return None if any(row is None for row in rows) else tuple(rows)


def _report(entry: Any, now: datetime) -> ImageScanReport:
    """One entry as the report the matcher reads: a report that does not
    read, has no digest, or no database time stays unknown, with the reason."""
    if _no_read(entry):
        return ImageScanReport(digest=None, status="unknown", reason="scan does not read")
    digest = _entry_digest(entry)
    if digest is None:
        return ImageScanReport(digest=None, status="unknown", reason="scan has no image digest")
    db_time = _entry_db_time(entry)
    if db_time is None:
        return ImageScanReport(digest=digest, status="unknown", reason="scan has no database time")
    matches = _entry_matches(entry)
    if matches is None:
        return ImageScanReport(digest=digest, status="unknown", reason="scan does not read")
    descriptor = entry.get("descriptor")
    scanner = descriptor.get("name") if isinstance(descriptor, dict) else None
    return ImageScanReport(
        digest=digest,
        status="ok",
        scanned_at=_entry_scanned_at(entry, now),
        feed_updated_at=db_time,
        scanner=scanner if isinstance(scanner, str) and scanner else None,
        matches=matches,
    )


class ImageScanCollector:
    """Reads a bounded, read-only JSON feed of image vulnerability scan reports."""

    name = "ImageScan"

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
        return "ImageScanCollector(<redacted>)"

    def missing(self) -> list[str]:
        return [] if self.report_url else ["KEEP_IMAGE_SCAN_REPORT_URL"]

    def _headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        return headers

    def collect(self) -> list[Observation]:
        now = datetime.now(UTC)
        document = self.fetch(
            self.report_url, headers=self._headers(), trust_pem=self.cert_pem, limits=_LIMITS
        )
        scans = document.get("scans") if isinstance(document, dict) else None
        if (
            not isinstance(scans, list)
            or len(scans) > MAX_SCANS
            or not all(isinstance(entry, dict) for entry in scans)
        ):
            raise SourceError("malformed payload: scans")
        observations: list[Observation] = []
        for entry in scans:
            report = _report(entry, now)
            digest = report.digest
            observations.append(
                Observation(
                    source=self.name,
                    ref=digest or f"scan-{len(observations)}",
                    observed_at=now,
                    kind=Kind.WORKLOAD,
                    name=digest or "unnamed image",
                    image_digest=digest,
                    image_scan=report,
                )
            )
        return observations
