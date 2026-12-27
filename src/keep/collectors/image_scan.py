"""Read-only collector for image vulnerability scan reports.

The feed wraps one JSON document: ``{"scans": [ ... ]}``, each entry a scan
report exactly as the scanner writes it (schema read from the scanner's own
repository). The scanner's data is the distribution's own verdict - nothing
is judged here, only read.
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any

from keep.collectors import Fetch
from keep.model import ImageScanReport, Kind, Observation, SourceError, VulnerabilityMatch
from keep.net import CONNECT_TIMEOUT, TOTAL_TIMEOUT, Limits, fetch_json

MAX_SCANS = 500
_LIMITS = Limits(connect_timeout=CONNECT_TIMEOUT, total_timeout=TOTAL_TIMEOUT)


def _no_read(entry: Any) -> bool:
    return not isinstance(entry, dict) or not isinstance(entry.get("matches"), list)


def _digest_word(value: Any) -> str | None:
    if not isinstance(value, str) or not value.startswith("sha256:"):
        return None
    return value


def _push_digest(digests: list[str], candidate: Any) -> None:
    word = _digest_word(candidate)
    if word is not None and word not in digests:
        digests.append(word)


def _entry_digests(entry: dict[str, Any]) -> tuple[str, ...]:
    """Every digest the report carries: the platform's manifest, the image
    config, and the repository digest behind each repoDigests entry - the
    cluster names the repository digest, so the scan speaks for all of them."""
    digests: list[str] = []
    source = entry.get("source")
    target = source.get("target") if isinstance(source, dict) else None
    if not isinstance(target, dict):
        return ()
    for key in ("manifestDigest", "imageID"):
        _push_digest(digests, target.get(key))
    for candidate in target.get("repoDigests") or ():
        if isinstance(candidate, str) and "@" in candidate:
            candidate = candidate.rpartition("@")[2]
        _push_digest(digests, candidate)
    return tuple(digests)


def _entry_db_time(entry: dict[str, Any]) -> tuple[datetime | None, str | None]:
    """The database's build time - the feed time every row stands on - from
    descriptor.db.status.built, or flat under descriptor.db on older reports.
    A database marked invalid or reporting an error stands under no row."""
    descriptor = entry.get("descriptor")
    if not isinstance(descriptor, dict):
        return None, None
    database = descriptor.get("db")
    if not isinstance(database, dict):
        return None, None
    status = database.get("status")
    if isinstance(status, dict):
        if status.get("valid") is False:
            return None, "vulnerability database is marked invalid"
        if status.get("valid") is not True:
            return None, "vulnerability database does not prove itself valid"
        if _word(status.get("error")):
            return None, "vulnerability database reports an error"
        built = _word(status.get("built"))
    else:
        built = None
    return _read_time(built or _word(database.get("built"))), None


def _read_time(stamp: Any) -> datetime | None:
    # Every time a report carries reads here: no zone, blank or broken is no time.
    if not isinstance(stamp, str) or not stamp:
        return None
    try:
        moment = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    except ValueError:
        return None
    return moment if moment.tzinfo is not None else None


def _word(value: Any) -> str | None:
    # A word is non-blank text; blanks alone are no word at all.
    return value.strip() if isinstance(value, str) and value.strip() else None


def _fix_words(words: Iterable[Any]) -> str | None:
    """Every fixed branch named once, in a fixed order."""
    named = {word for word in (_word(w) for w in words) if word}
    return " or ".join(sorted(named)) if named else None


def _suggested_fixes(row: dict[str, Any]) -> str | None:
    # The scanner's own suggested fix; several details, several branches.
    details = row.get("matchDetails")
    if not isinstance(details, list):
        return None
    return _fix_words(
        detail.get("fix", {}).get("suggestedVersion")
        for detail in details
        if isinstance(detail, dict) and isinstance(detail.get("fix"), dict)
    )


def _joined_fixes(vulnerability: dict[str, Any]) -> str | None:
    # Without a suggested version, every fixed branch the feed published.
    fix = vulnerability.get("fix")
    versions = fix.get("versions") if isinstance(fix, dict) else None
    if not isinstance(versions, list):
        return None
    return _fix_words(versions)


def _row(row: Any) -> VulnerabilityMatch | None:
    """One match row as the matcher reads it, or None when the row does not read."""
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
        fixed_version=_suggested_fixes(row) or _joined_fixes(vulnerability),
        link=_word(vulnerability.get("dataSource")),
    )


def _entry_matches(entry: dict[str, Any]) -> tuple[VulnerabilityMatch, ...] | None:
    rows = [_row(row) for row in entry["matches"]]
    return None if any(row is None for row in rows) else tuple(rows)


def _entry_scanner(entry: dict[str, Any]) -> str | None:
    descriptor = entry.get("descriptor")
    return _word(descriptor.get("name")) if isinstance(descriptor, dict) else None


def _report(entry: Any) -> ImageScanReport:
    """One entry as the report the matcher reads; a report that does not
    read, has no digest, no readable time or no database time stays
    unknown. The digests and the scan's own time are read first and every
    report carries both - an unreadable scan still lands under the digests
    it names, and a newer broken scan still is its manifest's newest."""
    readable = entry if isinstance(entry, dict) else {}
    digests = _entry_digests(readable)
    digest = digests[0] if digests else None
    descriptor = readable.get("descriptor")
    scanned_at = _read_time(descriptor.get("timestamp") if isinstance(descriptor, dict) else None)
    carried = {"digest": digest, "scanned_at": scanned_at, "digests": digests}

    def unknown(reason: str) -> ImageScanReport:
        return ImageScanReport(status="unknown", reason=reason, **carried)

    if _no_read(entry):
        return unknown("scan does not read")
    if digest is None:
        return unknown("scan has no image digest")
    if scanned_at is None:
        return unknown("scan has no readable time")
    db_time, db_issue = _entry_db_time(entry)
    if db_issue is not None:
        return unknown(db_issue)
    if db_time is None:
        return unknown("scan has no database time")
    matches = _entry_matches(entry)
    if matches is None:
        return unknown("scan does not read")
    return ImageScanReport(
        digest=digest,
        status="ok",
        scanned_at=scanned_at,
        feed_updated_at=db_time,
        scanner=_entry_scanner(entry),
        matches=matches,
        digests=digests,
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
            or not all(map(lambda entry: isinstance(entry, dict), scans))
        ):
            raise SourceError("malformed payload: scans")
        observations: list[Observation] = []
        for entry in scans:
            report = _report(entry)
            # One scan, one observation per digest it carries - the same report
            # object stands behind each; a digest-less scan gets its own observation.
            for digest in report.digests or (None,):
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
