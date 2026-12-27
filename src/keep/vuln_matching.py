from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta

from keep.model import (
    ImageScanReport,
    Kind,
    Observation,
    SourceRecord,
    SourceState,
    VulnerabilityMatch,
)
from keep.protection import ProtectionAssessment

DEFAULT_SCAN_MAX_AGE = timedelta(hours=24)
# The scanner's vulnerability database comes out once a day.
DEFAULT_FEED_MAX_AGE = timedelta(hours=48)
SCAN_SOURCE_NAME = "ImageScan"
# Same bound the daily digest uses for one line of finding text.
REASON_LINE_LENGTH = 200
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
# The scanner's own word for a risk nobody acts on; any other word the four
# ranks do not cover is read as high, and the finding text names the word.
_SEVERITY_ALIASES = {"negligible": "low"}
_STATUS_WORST = {"clean": 0, "unknown": 1, "stale": 2, "affected": 3}
_NO_DIGEST = "image scan has no digest"
_OTHER_DIGEST = "image scan is stored on another digest than it names"
_EPOCH = datetime.min.replace(tzinfo=UTC)


@dataclass(frozen=True)
class WorkloadScanAssessment:
    status: str  # "clean", "affected", "stale", "unknown"
    digest: str | None = None
    scanner: str | None = None
    source: str | None = None
    scanned_at: datetime | None = None
    feed_updated_at: datetime | None = None
    stale: bool = False
    reason: str | None = None
    matches: tuple[VulnerabilityMatch, ...] = ()


_Entries = list[tuple[ImageScanReport, SourceRecord]]
_Scans = dict[str, _Entries]
_Findings = list[tuple[str, str, str, str | None]]
_Evaluation = tuple[WorkloadScanAssessment, _Findings, list[str]]


def _norm_digest(value: str | None) -> str | None:
    cleaned = value.strip().lower() if value else ""
    if _DIGEST_RE.fullmatch(cleaned):
        return cleaned
    # What follows the last @ of a repo-prefixed digest is the digest itself.
    _, _, tail = cleaned.rpartition("@")
    return tail if _DIGEST_RE.fullmatch(tail) else None


def _uniform_severity(severity: str) -> str:
    """One word per risk level, wherever the scanner's own word is read."""
    word = severity.strip().lower()
    return word if word in _SEVERITY_RANK else _SEVERITY_ALIASES.get(word, "high")


def _rank(severity: str) -> int:
    return _SEVERITY_RANK[_uniform_severity(severity)]


def _one_line(text: str) -> str:
    return " ".join(text.split())[:REASON_LINE_LENGTH].rstrip()


def _match_key(match: VulnerabilityMatch) -> tuple[str, str, str]:
    return (match.advisory.strip().casefold(), match.package.strip().casefold(), match.installed)


def _worst_rows(matches: tuple[VulnerabilityMatch, ...]) -> tuple[VulnerabilityMatch, ...]:
    """One row per advisory, package and installed version: the worst word
    stands, and every fixed branch and the first link in sorted order with it."""
    best: dict[tuple[str, str, str], VulnerabilityMatch] = {}
    fixes: dict[tuple[str, str, str], set[str]] = {}
    links: dict[tuple[str, str, str], set[str]] = {}

    def carry(key: tuple[str, str, str], match: VulnerabilityMatch) -> None:
        if match.fixed_version:
            fixes.setdefault(key, set()).update(w for w in match.fixed_version.split(" or ") if w)
        if match.link:
            links.setdefault(key, set()).add(match.link)

    for match in matches:
        key = _match_key(match)
        seen = best.get(key)
        rank = _rank(match.severity)
        if (
            seen is None
            or rank > _rank(seen.severity)
            or (rank == _rank(seen.severity) and match.severity < seen.severity)
        ):
            best[key] = match
        carry(key, match)
    rows = []
    for match in sorted(
        best.values(),
        key=lambda m: (-_rank(m.severity), m.advisory.casefold(), m.package.casefold()),
    ):
        key = _match_key(match)
        words = fixes.get(key)
        if words:
            match = replace(match, fixed_version=" or ".join(sorted(words)))
        named = links.get(key)
        if named:
            match = replace(match, link=sorted(named)[0])
        rows.append(match)
    return tuple(rows)


def _index_observation(
    obs: Observation, record: SourceRecord, by_digest: _Scans, rejected: dict[str, str]
) -> None:
    """Land the scan under the digest it names, or reject it on disagreement."""
    report = obs.image_scan
    if report is None:
        return
    named = _norm_digest(report.digest)
    stored = _norm_digest(obs.image_digest)
    carried = {_norm_digest(d) for d in report.digests}
    carried.discard(None)
    if named is None or stored is None or (named != stored and stored not in carried):
        reason = _NO_DIGEST if named is None else _OTHER_DIGEST
        rejected |= {d: reason for d in (named, stored) if d is not None}
        return
    by_digest.setdefault(stored, []).append((report, record))


def index_image_scans(records: Iterable[SourceRecord]) -> tuple[_Scans, dict[str, str], bool]:
    by_digest: _Scans = {}
    rejected: dict[str, str] = {}
    has_scan_source = False
    for record in records:
        has_scan_source = has_scan_source or record.name == SCAN_SOURCE_NAME
        for obs in record.observations:
            has_scan_source = has_scan_source or obs.image_scan is not None
            _index_observation(obs, record, by_digest, rejected)
    rejected = {d: r for d, r in rejected.items() if d not in by_digest}
    return by_digest, rejected, has_scan_source


def _format_finding(match: VulnerabilityMatch, when: datetime | None) -> str:
    when_label = when.astimezone(UTC).date().isoformat() if when else "date unknown"
    fix = f"fix {match.fixed_version}" if match.fixed_version else "no fix known"
    return f"{match.advisory}: {match.package} {match.installed}; {fix}; feed {when_label}"


def _timestamp_issue(report: ImageScanReport, now: datetime) -> tuple[str, bool, str] | None:
    """Verdict from the report's own times: present, zoned, not future, young enough."""
    for label, moment, max_age in (
        ("image scan", report.scanned_at, DEFAULT_SCAN_MAX_AGE),
        ("vulnerability feed", report.feed_updated_at, DEFAULT_FEED_MAX_AGE),
    ):
        if moment is None:
            return "unknown", False, f"missing {label} timestamp"
        if moment.tzinfo is None:
            # That one scan is unknown for it; the build itself stands.
            return "unknown", False, f"{label} timestamp has no zone"
        if moment > now:
            return "unknown", False, f"{label} timestamp is in the future"
        if now - moment > max_age:
            return "stale", True, f"{label} expired"
    return None


def _freshness_issue(
    report: ImageScanReport, record: SourceRecord, now: datetime
) -> tuple[str, bool, str] | None:
    if record.state is not SourceState.OK:
        return "stale", True, f"{record.name} scan source is stale: {record.reason or 'not read'}"
    if report.status != "ok":
        reason = _one_line(report.reason) if report.reason else "image scan is not ok"
        return "unknown", False, reason
    return _timestamp_issue(report, now)


def _aware(moment: datetime | None) -> datetime:
    """An aware datetime, for ordering only: a zone-less time reads as UTC
    here so two clocks never meet; the freshness check refuses it."""
    if moment is None:
        return _EPOCH
    return moment.replace(tzinfo=UTC) if moment.tzinfo is None else moment


def _rows_to_findings(matches: tuple[VulnerabilityMatch, ...], when: datetime | None) -> _Findings:
    """Findings made once from the rows; a word the four ranks miss is named."""
    findings = []
    for match in matches:
        raw = match.severity.strip().lower()
        text = _format_finding(match, when)
        if raw not in _SEVERITY_RANK:
            suffix = f" (severity {raw})"
            text = _one_line(text)[: REASON_LINE_LENGTH - len(suffix)].rstrip() + suffix
        findings.append((_uniform_severity(raw), "vulnerability", text, match.link))
    return findings


def _evaluate_report(
    digest: str, report: ImageScanReport, record: SourceRecord, now: datetime
) -> _Evaluation:
    """One scan's own verdict: the newest stored copy for its manifest speaks."""
    base = {
        "digest": digest,
        "scanner": report.scanner,
        "source": record.name,
        "scanned_at": report.scanned_at,
        "feed_updated_at": report.feed_updated_at,
    }
    issue = _freshness_issue(report, record, now)
    if issue is not None:
        status, stale, reason = issue
        scan = WorkloadScanAssessment(status=status, stale=stale, reason=reason, **base)
        return scan, [], [reason]

    rows = _worst_rows(report.matches)
    when = report.feed_updated_at or report.scanned_at
    findings = _rows_to_findings(rows, when)
    reason = f"{len(rows)} vulnerability match(es)" if rows else None
    status = "affected" if rows else "clean"
    scan = WorkloadScanAssessment(status=status, reason=reason, matches=rows, **base)
    return scan, findings, []


def _placed(report: ImageScanReport, now: datetime) -> bool:
    # Both own times usable: present, zoned, not future; a missing feed is judged, not placed out.
    moment, feed = report.scanned_at, report.feed_updated_at
    return (
        moment is not None
        and moment.tzinfo is not None
        and moment <= now
        and (feed is None or (feed.tzinfo is not None and feed <= now))
    )


def _newest_of(group: _Entries) -> _Entries:
    # Every scan of one manifest standing at its newest own time.
    newest = max(report.scanned_at for report, _record in group)
    return [pair for pair in group if pair[0].scanned_at == newest]


def _evaluate_digest(digest: str, entries: _Entries, now: datetime) -> _Evaluation:
    """Nothing is chosen before it is judged: the newest own-time ties per
    manifest and every scan that cannot be placed are all judged and handed
    to the same merge several images go through; an older scan is nothing."""
    buckets: dict[str, _Entries] = {}
    unplaced: _Entries = []
    for report, record in entries:
        first = _norm_digest(report.digests[0] if report.digests else report.digest)
        if first is None or not _placed(report, now):
            unplaced.append((report, record))
        else:
            buckets.setdefault(first, []).append((report, record))
    parts = []
    for group in buckets.values():
        newest = _newest_of(group)
        parts.extend(_evaluate_report(digest, report, record, now) for report, record in newest)
    parts.extend(_evaluate_report(digest, report, record, now) for report, record in unplaced)
    return _merge(parts)


def _workload_protection(
    scan: WorkloadScanAssessment, observations: list[Observation]
) -> ProtectionAssessment:
    workload_obs = [o for o in observations if o.kind is Kind.WORKLOAD]
    ready = bool(workload_obs) and all(o.online is True for o in workload_obs)
    if scan.status in {"stale", "unknown"}:
        status, reason = scan.status, scan.reason or f"{scan.status} image scan"
    elif scan.status == "affected":
        worst = scan.matches[0].severity if scan.matches else "vulnerability"
        status, reason = "unprotected", f"{worst} vulnerability match"
    elif not ready:
        status, reason = "unprotected", "workload instance is not ready"
    else:
        status, reason = "protected", "clean current image scan and ready instance"
    return ProtectionAssessment(
        status=status,
        source=scan.source,
        source_kind="image_scan",
        provider=scan.scanner,
        assessed_at=scan.scanned_at,
        last_scan_at=scan.scanned_at,
        stale=scan.stale,
        reason=reason,
    )


def _affected_rows(parts: list[_Evaluation]) -> tuple[VulnerabilityMatch, ...]:
    """Every affected part's rows, one row per advisory, package and version -
    one scan under several digests is still ONE scan, said once."""
    return _worst_rows(
        tuple(
            m for scan, _findings, _gaps in parts if scan.status == "affected" for m in scan.matches
        )
    )


def _merge(parts: list[_Evaluation]) -> _Evaluation:
    """Every verdict at once: the parts are sorted first, by one total key
    that holds the reason, and the worst, the gaps and the rows all read
    the sorted parts. A lone verdict is its own merge, findings as made."""
    if len(parts) == 1:
        return parts[0]

    def part_key(part: _Evaluation) -> tuple:
        scan = part[0]
        return (
            _STATUS_WORST.get(scan.status, 1),
            _rank(scan.matches[0].severity) if scan.matches else 0,
            _aware(scan.scanned_at),
            _aware(scan.feed_updated_at),
            scan.scanner or "",
            scan.source or "",
            scan.digest or "",
            scan.reason or "",
        )

    parts = sorted(parts, key=part_key)
    worst = parts[-1][0]
    gaps = [gap for _scan, _findings, part_gaps in parts for gap in part_gaps]
    if worst.status != "affected":
        return worst, [], gaps
    rows = _affected_rows(parts)
    whens = [
        _aware(scan.feed_updated_at or scan.scanned_at)
        for scan, _findings, _gaps in parts
        if scan.status == "affected"
    ]
    when = min(whens)
    findings = _rows_to_findings(rows, when)
    merged = replace(
        worst,
        matches=rows,
        reason=f"{len(rows)} vulnerability match(es)",
        feed_updated_at=when,
    )
    return merged, findings, gaps


def _workload_digests(observations: list[Observation]) -> tuple[list[str], bool]:
    """The distinct digests a workload's images carry, and whether any names none."""
    digests: list[str] = []
    missing = False
    for observation in observations:
        if observation.kind is not Kind.WORKLOAD:
            continue
        digest = _norm_digest(observation.image_digest)
        if digest is None:
            missing = True
        elif digest not in digests:
            digests.append(digest)
    return digests, missing


def _evaluation_for(
    digest: str,
    scans_by_digest: _Scans,
    rejected: dict[str, str],
    cache: dict[str, _Evaluation],
    now: datetime,
) -> _Evaluation:
    cached = cache.get(digest)
    if cached is None:
        entries = scans_by_digest.get(digest)
        if entries:
            cached = _evaluate_digest(digest, entries, now)
        else:
            reason = rejected.get(digest) or f"no image scan for digest {digest}"
            scan = WorkloadScanAssessment(status="unknown", digest=digest, reason=reason)
            cached = scan, [], [reason]
        cache[digest] = cached
    return cached


def _uniform_rows(scan: WorkloadScanAssessment) -> WorkloadScanAssessment:
    """One word per risk level on the rows, made once, as the assessment is handed out."""
    if not scan.matches:
        return scan
    uniform = tuple(replace(m, severity=_uniform_severity(m.severity)) for m in scan.matches)
    return replace(scan, matches=uniform)


def assess_workload_vulnerability(
    observations: list[Observation],
    kinds: set[Kind],
    scans_by_digest: _Scans,
    rejected_digests: dict[str, str],
    has_scan_source: bool,
    now: datetime,
    digest_cache: dict[str, _Evaluation],
) -> tuple[WorkloadScanAssessment | None, ProtectionAssessment | None, _Findings, list[str]]:
    if Kind.WORKLOAD not in kinds:
        return None, None, [], []
    if not has_scan_source and not any(o.image_scan is not None for o in observations):
        return None, None, [], []

    digests, missing = _workload_digests(observations)
    if not digests or missing:
        # An image that names no digest has no scan evidence at all.
        reason = "workload is missing an immutable image digest"
        scan = WorkloadScanAssessment(status="unknown", reason=reason)
        return scan, _workload_protection(scan, observations), [], [reason]

    parts = [
        _evaluation_for(d, scans_by_digest, rejected_digests, digest_cache, now) for d in digests
    ]
    scan, findings, gaps = _merge(parts)
    scan = _uniform_rows(scan)
    return scan, _workload_protection(scan, observations), list(findings), list(gaps)


def vulnerability_valid_until(records: Iterable[SourceRecord], now: datetime) -> datetime | None:
    """When the stored evidence runs out: each report's own scan day and feed day."""
    deadlines: list[datetime] = []
    for record in records:
        for obs in record.observations:
            report = obs.image_scan
            if report is None:
                continue
            for moment, max_age in (
                (report.scanned_at, DEFAULT_SCAN_MAX_AGE),
                (report.feed_updated_at, DEFAULT_FEED_MAX_AGE),
            ):
                if moment is not None and moment.tzinfo is not None:
                    deadlines.extend(t for t in (moment, moment + max_age) if t > now)
    return min(deadlines, default=None)
