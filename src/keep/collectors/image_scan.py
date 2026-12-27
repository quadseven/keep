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


def _digest_word(value: Any) -> str | None:
    if not isinstance(value, str) or not value.startswith("sha256:"):
        return None
    return value


def _push_digest(digests: list[str], candidate: Any) -> None:
    word = _digest_word(candidate)
    if word is not None and word not in digests:
        digests.append(word)


def _entry_digests(entry: dict[str, Any]) -> tuple[str, ...]:
    """Every digest the report carries: the scanned platform's manifest, the
    image config, and the repository digest behind each repoDigests entry.
    The cluster names the repository digest for a multi-platform image and
    the config digest on some runtimes, so the scan must speak for all of
    them - one scan, every digest it carries."""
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
    """The vulnerability database's own build time - the feed time every
    row of the scan stands on - read from the status the scanner writes
    today (descriptor.db.status.built), or flat under descriptor.db on
    older reports. A database marked invalid, or one that reports an
    error, cannot stand under any row: that is returned as the reason."""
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
    built = built or _word(database.get("built"))
    if built is None:
        return None, None
    try:
        return datetime.fromisoformat(built.replace("Z", "+00:00")), None
    except ValueError:
        return None, None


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
    # A word is non-blank text: the blanks around it are stripped before it
    # is read, and blanks alone are no word at all.
    return value.strip() if isinstance(value, str) and value.strip() else None


def _suggested_fixes(row: dict[str, Any]) -> str | None:
    # The scanner's own choice of fix for the installed package:
    # fix.versions is every branch's oldest fix, the suggested ones are the
    # fixes that apply to what is installed. Several details may suggest
    # several branches; every branch is named once, in a fixed order.
    details = row.get("matchDetails")
    if not isinstance(details, list):
        return None
    words: set[str] = set()
    for detail in details:
        fix = detail.get("fix") if isinstance(detail, dict) else None
        if isinstance(fix, dict):
            word = _word(fix.get("suggestedVersion"))
            if word:
                words.add(word)
    if not words:
        return None
    return " or ".join(sorted(words))


def _joined_fixes(vulnerability: dict[str, Any]) -> str | None:
    # Without a suggested version, every fixed branch the feed published is
    # named - one was dropped for hiding the other branches. Fixed order,
    # each named once.
    fix = vulnerability.get("fix")
    versions = fix.get("versions") if isinstance(fix, dict) else None
    if not isinstance(versions, list):
        return None
    words = {word for word in (_word(v) for v in versions) if word}
    if not words:
        return None
    return " or ".join(sorted(words))


def _fix_word(row: dict[str, Any], vulnerability: dict[str, Any]) -> str | None:
    return _suggested_fixes(row) or _joined_fixes(vulnerability)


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
        fixed_version=_fix_word(row, vulnerability),
        link=_word(vulnerability.get("dataSource")),
    )


def _entry_matches(entry: dict[str, Any]) -> tuple[VulnerabilityMatch, ...] | None:
    rows = [_row(row) for row in entry["matches"]]
    return None if any(row is None for row in rows) else tuple(rows)


def _report(entry: Any, now: datetime) -> ImageScanReport:
    """One entry as the report the matcher reads: a report that does not
    read, has no digest, or no database time stays unknown, with the
    reason. The digest is the first the report carries - the manifest it
    scanned; every digest of the report gets an observation of its own."""
    if _no_read(entry):
        return ImageScanReport(digest=None, status="unknown", reason="scan does not read")
    digests = _entry_digests(entry)
    digest = digests[0] if digests else None
    if digest is None:
        return ImageScanReport(digest=None, status="unknown", reason="scan has no image digest")
    db_time, db_issue = _entry_db_time(entry)
    if db_issue is not None:
        return ImageScanReport(digest=digest, status="unknown", reason=db_issue, digests=digests)
    if db_time is None:
        return ImageScanReport(
            digest=digest, status="unknown", reason="scan has no database time", digests=digests
        )
    matches = _entry_matches(entry)
    if matches is None:
        return ImageScanReport(
            digest=digest, status="unknown", reason="scan does not read", digests=digests
        )
    descriptor = entry.get("descriptor")
    scanner = descriptor.get("name") if isinstance(descriptor, dict) else None
    return ImageScanReport(
        digest=digest,
        status="ok",
        scanned_at=_entry_scanned_at(entry, now),
        feed_updated_at=db_time,
        scanner=scanner if isinstance(scanner, str) and scanner else None,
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
            or not all(isinstance(entry, dict) for entry in scans)
        ):
            raise SourceError("malformed payload: scans")
        observations: list[Observation] = []
        for entry in scans:
            report = _report(entry, now)
            if report.digest is None:
                observations.append(
                    Observation(
                        source=self.name,
                        ref=f"scan-{len(observations)}",
                        observed_at=now,
                        kind=Kind.WORKLOAD,
                        name="unnamed image",
                        image_scan=report,
                    )
                )
                continue
            # One scan, one observation per digest it carries: the same
            # report object stands behind each digest.
            for digest in report.digests:
                observations.append(
                    Observation(
                        source=self.name,
                        ref=digest,
                        observed_at=now,
                        kind=Kind.WORKLOAD,
                        name=digest,
                        image_digest=digest,
                        image_scan=report,
                    )
                )
        return observations
