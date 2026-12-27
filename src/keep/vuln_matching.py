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
# The scanner's vulnerability database comes out once a day; a tighter
# limit would call every image stale for a while each day.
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


_Scans = dict[str, list[tuple[ImageScanReport, SourceRecord]]]
_Findings = list[tuple[str, str, str, str | None]]
_Evaluation = tuple[WorkloadScanAssessment, _Findings, list[str]]


def _norm_digest(value: str | None) -> str | None:
    cleaned = value.strip().lower() if value else ""
    if _DIGEST_RE.fullmatch(cleaned):
        return cleaned
    # A digest may arrive with its repository in front; what follows the
    # last @ is the digest itself.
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
    """One row per advisory, package and installed version. The scanner can
    report the same affected pair once per matcher that agrees on it; the
    worst severity word stands, and every fixed branch named for the pair
    stands with it, each named once in a fixed order - an older scan's fix
    is not lost to a newer one. No row is invented here and none is
    forgiven: the scan already is the distribution's verdict."""
    best: dict[tuple[str, str, str], VulnerabilityMatch] = {}
    fixes: dict[tuple[str, str, str], set[str]] = {}
    for match in matches:
        key = _match_key(match)
        seen = best.get(key)
        if seen is None or _rank(match.severity) > _rank(seen.severity):
            best[key] = match
        if match.fixed_version:
            fixes.setdefault(key, set()).update(w for w in match.fixed_version.split(" or ") if w)
    rows = []
    for match in sorted(
        best.values(),
        key=lambda m: (-_rank(m.severity), m.advisory.casefold(), m.package.casefold()),
    ):
        words = fixes.get(_match_key(match))
        if words:
            match = replace(match, fixed_version=" or ".join(sorted(words)))
        rows.append(match)
    return tuple(rows)


def _index_observation(
    obs: Observation, record: SourceRecord, by_digest: _Scans, rejected: dict[str, str]
) -> None:
    """One scan observation lands under the digest it names, or is rejected
    with a fixed reason when the report and the storage disagree. The
    disagreement follows the same set the report carries: a digest among
    those the report speaks for is not a different digest."""
    report = obs.image_scan
    if report is None:
        return
    named = _norm_digest(report.digest)
    stored = _norm_digest(obs.image_digest)
    carried = {_norm_digest(d) for d in report.digests}
    carried.discard(None)
    if named is None or stored is None or (named != stored and stored not in carried):
        reason = _NO_DIGEST if named is None else _OTHER_DIGEST
        for digest in (named, stored):
            if digest is not None:
                rejected.setdefault(digest, reason)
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
    for digest in by_digest:
        rejected.pop(digest, None)
    return by_digest, rejected, has_scan_source


def _format_finding(match: VulnerabilityMatch, when: datetime | None) -> str:
    when_label = when.astimezone(UTC).date().isoformat() if when else "date unknown"
    fix = f"fix {match.fixed_version}" if match.fixed_version else "no fix known"
    return f"{match.advisory}: {match.package} {match.installed}; {fix}; feed {when_label}"


def _timestamp_issue(report: ImageScanReport, now: datetime) -> tuple[str, bool, str] | None:
    """The freshness verdict from the report's own times: each must be
    present, zone-aware, not from the future, and young enough."""
    for label, moment, max_age in (
        ("image scan", report.scanned_at, DEFAULT_SCAN_MAX_AGE),
        ("vulnerability feed", report.feed_updated_at, DEFAULT_FEED_MAX_AGE),
    ):
        if moment is None:
            return "unknown", False, f"missing {label} timestamp"
        if moment.tzinfo is None:
            # A time with no zone cannot be compared with the day. That one
            # scan is unknown for it; the build itself stands.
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
    """The moment as an aware datetime, for ordering only: a time with no
    zone is read as UTC here so two clocks never meet in a comparison; its
    truth is judged separately, by the freshness check, which refuses it."""
    if moment is None:
        return _EPOCH
    return moment.replace(tzinfo=UTC) if moment.tzinfo is None else moment


def _when_key(report: ImageScanReport) -> tuple[datetime, datetime]:
    return (_aware(report.scanned_at), _aware(report.feed_updated_at))


def _rows_to_findings(
    matches: tuple[VulnerabilityMatch, ...], when: datetime | None
) -> tuple[_Findings, tuple[VulnerabilityMatch, ...]]:
    """Findings and uniform rows made from the merged rows, once: the
    severity word is made uniform here, where the rows are final, so the
    page, the read API and the digest all say the same word; a word the
    four names do not cover is carried by the finding text itself."""
    findings = []
    for match in matches:
        raw = match.severity.strip().lower()
        text = _format_finding(match, when)
        if raw not in _SEVERITY_RANK:
            suffix = f" (severity {raw})"
            text = _one_line(text)[: REASON_LINE_LENGTH - len(suffix)].rstrip() + suffix
        findings.append((_uniform_severity(raw), "vulnerability", text, match.link))
    uniform = tuple(replace(m, severity=_uniform_severity(m.severity)) for m in matches)
    return findings, uniform


def _evaluate_report(
    digest: str, report: ImageScanReport, record: SourceRecord, now: datetime
) -> _Evaluation:
    """One scan's own verdict: the newest copy stored for its manifest is
    the one that speaks; an older copy never takes anything away from it,
    and never adds to it."""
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
    findings, matches = _rows_to_findings(rows, when)
    reason = f"{len(matches)} vulnerability match(es)" if matches else None
    status = "affected" if matches else "clean"
    scan = WorkloadScanAssessment(status=status, reason=reason, matches=matches, **base)
    return scan, findings, []


def _evaluate_digest(
    digest: str, entries: list[tuple[ImageScanReport, SourceRecord]], now: datetime
) -> _Evaluation:
    """Several platforms of one image share the index digest, so several
    scans may be stored under one digest. The newest scan per manifest the
    report names speaks for that manifest, and the worst of those verdicts
    is the digest's - the same merge several images go through. An older
    scan of the same manifest still counts for nothing."""
    newest: dict[str, tuple[ImageScanReport, SourceRecord]] = {}
    for report, record in entries:
        first = report.digests[0] if report.digests else report.digest
        seen = newest.get(first)
        if seen is None or _when_key(report) > _when_key(seen[0]):
            newest[first] = report, record
    parts = [_evaluate_report(digest, report, record, now) for report, record in newest.values()]
    return parts[0] if len(parts) == 1 else _merge(parts, [])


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
    """Every affected part's rows, collapsed to one row per advisory,
    package and installed version: one scan stored under several digests is
    still ONE scan, so a workload naming two of its digests reads the
    advisory once and counts the match once - and two containers running
    the same affected build say it once too."""
    return _worst_rows(
        tuple(
            m for scan, _findings, _gaps in parts if scan.status == "affected" for m in scan.matches
        )
    )


def _merge(parts: list[_Evaluation], observations: list[Observation]) -> _Evaluation:
    """Several images, each with its own verdict: the worst verdict speaks,
    and the findings are made once from the merged rows - so the page, the
    read API and the digest cannot count differently."""
    worst = max(
        (part[0] for part in parts),
        key=lambda scan: (
            _STATUS_WORST.get(scan.status, 1),
            _rank(scan.matches[0].severity) if scan.matches else 0,
        ),
    )
    gaps = [gap for _scan, _findings, part_gaps in parts for gap in part_gaps]
    if worst.status != "affected":
        return worst, [], gaps
    when = worst.feed_updated_at or worst.scanned_at
    findings, matches = _rows_to_findings(_affected_rows(parts), when)
    merged = replace(worst, matches=matches, reason=f"{len(matches)} vulnerability match(es)")
    return merged, findings, gaps


def _workload_digests(observations: list[Observation]) -> tuple[list[str], bool]:
    """The distinct digests a workload's images carry, and whether any image
    of it names none - one unnamed image has no scan evidence at all."""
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
    """The one digest's verdict, from the cache or made now and kept there."""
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
        # A workload image that names no digest has no scan evidence; the
        # image that did name one cannot speak for it.
        reason = "workload is missing an immutable image digest"
        scan = WorkloadScanAssessment(status="unknown", reason=reason)
        return scan, _workload_protection(scan, observations), [], [reason]

    parts = [
        _evaluation_for(d, scans_by_digest, rejected_digests, digest_cache, now) for d in digests
    ]
    scan, findings, gaps = parts[0] if len(parts) == 1 else _merge(parts, observations)
    return scan, _workload_protection(scan, observations), list(findings), list(gaps)


def _report_deadlines(report: ImageScanReport, now: datetime) -> list[datetime]:
    """When this report's own evidence runs out. A time with no zone sets no
    deadline - the freshness check already refuses it outright."""
    deadlines: list[datetime] = []
    for moment, max_age in (
        (report.scanned_at, DEFAULT_SCAN_MAX_AGE),
        (report.feed_updated_at, DEFAULT_FEED_MAX_AGE),
    ):
        if moment is not None and moment.tzinfo is not None:
            deadlines.extend(t for t in (moment, moment + max_age) if t > now)
    return deadlines


def vulnerability_valid_until(records: Iterable[SourceRecord], now: datetime) -> datetime | None:
    deadlines: list[datetime] = []
    for record in records:
        for obs in record.observations:
            if obs.image_scan is not None:
                deadlines.extend(_report_deadlines(obs.image_scan, now))
    return min(deadlines, default=None)
