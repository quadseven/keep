"""Endpoint protection and operating system support assessments.

Fail closed: missing, incomplete, expired or conflicting evidence never becomes
protected or supported. Managed endpoint reports take precedence where they
cover a system; explicit read-only local reports cover systems elsewhere.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, replace
from datetime import UTC, date, datetime, time, timedelta
from pathlib import Path
from typing import Any

from keep.collectors.parse import text
from keep.model import (
    Kind,
    Observation,
    ProtectionReport,
    SourceError,
    SourceRecord,
    SourceState,
    SupportReport,
)

PROTECTION_MAX_AGE = timedelta(hours=24)
MAX_LIFECYCLE_FILE_BYTES = 2 * 1024 * 1024
DESKTOP_OS_FAMILIES = frozenset({"windows", "macos", "linux"})
_VALID_SOURCE_KINDS = frozenset({"managed", "local"})
_VALID_SCAN_MODES = frozenset({"realtime", "scheduled"})
_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

_FAMILIES = {
    "windows": {"windows", "win32", "win64", "win10", "win11"},
    "macos": {"macos", "osx", "darwin"},
    "linux": {"linux", "ubuntu", "debian", "fedora", "rhel", "suse", "alpine"},
}


def normalize_os_family(value: object) -> str | None:
    raw = (text(value) or "").casefold().replace("mac os", "macos").replace("os x", "osx")
    words = set(re.findall(r"[a-z0-9]+", raw))
    matches = [family for family, tokens in _FAMILIES.items() if tokens & words]
    return matches[0] if len(matches) == 1 else None


def parse_iso_date(value: Any, *, field: str = "date") -> str | None:
    """Validate an optional YYYY-MM-DD date string strictly."""
    if value is None:
        return None
    raw = text(value)
    if raw is None:
        return None
    if not _ISO_DATE_RE.fullmatch(raw):
        raise ValueError(f"invalid {field}: expected YYYY-MM-DD")
    try:
        date.fromisoformat(raw)
    except ValueError as error:
        raise ValueError(f"invalid {field}: {raw}") from error
    return raw


def _parse_iso_datetime(value: Any, *, field: str) -> datetime | None:
    if value is None:
        return None
    raw = text(value)
    if raw is None:
        return None
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError:
        try:
            parsed = datetime.strptime(raw, "%Y-%m-%d_%H-%M-%S").replace(tzinfo=UTC)
        except ValueError as error:
            raise SourceError(f"malformed payload: {field}") from error
    if parsed.tzinfo is None:
        raise SourceError(f"malformed payload: {field}")
    return parsed.astimezone(UTC)


def _parse_opt_bool(value: Any, *, field: str) -> bool | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    raise SourceError(f"malformed payload: {field}")


def parse_protection_dict(
    raw: Any, *, source_kind: str, field: str = "protection"
) -> ProtectionReport | None:
    """Parse an optional endpoint protection object from a source payload."""
    if raw is None:
        return None
    if source_kind not in _VALID_SOURCE_KINDS:
        raise ValueError(f"invalid protection source_kind: {source_kind}")
    if not isinstance(raw, dict):
        raise SourceError(f"malformed payload: {field}")
    # Never promote installation or a generic status string to engine activity.
    provider = text(raw.get("provider"))
    realtime_enabled = _parse_opt_bool(raw.get("realtime_enabled"), field=field)
    definitions_current = _parse_opt_bool(raw.get("definitions_current"), field=field)
    assessed_at = _parse_iso_datetime(raw.get("assessed_at"), field=field)
    last_scan_at = _parse_iso_datetime(raw.get("last_scan_at"), field=field)
    scan_mode = text(raw.get("scan_mode"))
    if scan_mode is not None:
        scan_mode = scan_mode.lower()
        if scan_mode not in _VALID_SCAN_MODES:
            raise SourceError(f"malformed payload: {field}")
    installed = _parse_opt_bool(raw.get("installed"), field=field)
    return ProtectionReport(
        source_kind=source_kind,
        provider=provider,
        realtime_enabled=realtime_enabled,
        definitions_current=definitions_current,
        assessed_at=assessed_at,
        last_scan_at=last_scan_at,
        scan_mode=scan_mode,
        installed=installed,
    )


def parse_support_dict(raw: Any, *, field: str = "os_support") -> SupportReport | None:
    """Parse an optional OS support lifecycle object from a source payload."""
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise SourceError(f"malformed payload: {field}")
    try:
        eos = parse_iso_date(raw.get("end_of_support_on"), field=f"{field}.end_of_support_on")
        published = parse_iso_date(raw.get("published_on"), field=f"{field}.published_on")
    except ValueError as error:
        raise SourceError(f"malformed payload: {field}") from error
    return SupportReport(
        edition=text(raw.get("edition")),
        release=text(raw.get("release")),
        end_of_support_on=eos,
        published_on=published,
        source=text(raw.get("source")),
        link=text(raw.get("link")),
    )


@dataclass(frozen=True)
class LifecycleEntry:
    """One dated publisher lifecycle entry for an exact OS edition and release."""

    edition: str
    release: str
    end_of_support_on: str | None = None
    published_on: str | None = None
    source: str | None = None
    link: str | None = None

    def __post_init__(self) -> None:
        if not self.edition or not self.edition.strip():
            raise ValueError("lifecycle entry requires edition")
        if not self.release or not self.release.strip():
            raise ValueError("lifecycle entry requires release")
        parse_iso_date(self.end_of_support_on, field="end_of_support_on")
        parse_iso_date(self.published_on, field="published_on")


class OsLifecycleCatalog:
    """Read-only lookup table keyed by exact (edition, release)."""

    def __init__(self, entries: Iterable[LifecycleEntry] = ()):
        self._entries: dict[tuple[str, str], LifecycleEntry] = {}
        for entry in entries:
            key = (entry.edition.strip().casefold(), entry.release.strip().casefold())
            if key in self._entries:
                raise ValueError("duplicate lifecycle entry")
            self._entries[key] = entry

    def lookup(self, edition: str | None, release: str | None) -> LifecycleEntry | None:
        clean_edition = text(edition)
        clean_release = text(release)
        if clean_edition is None or clean_release is None:
            return None
        return self._entries.get((clean_edition.casefold(), clean_release.casefold()))

    @classmethod
    def from_json_file(cls, path: Path) -> OsLifecycleCatalog:
        with path.open("rb") as file:
            raw_bytes = file.read(MAX_LIFECYCLE_FILE_BYTES + 1)
        if len(raw_bytes) > MAX_LIFECYCLE_FILE_BYTES:
            raise ValueError("lifecycle catalog exceeds size limit")
        document = json.loads(raw_bytes.decode("utf-8"))
        if not isinstance(document, dict) or not isinstance(document.get("entries"), list):
            raise ValueError("lifecycle catalog must contain an entries list")
        entries: list[LifecycleEntry] = []
        for item in document["entries"]:
            if not isinstance(item, dict):
                raise ValueError("lifecycle entry must be an object")
            edition = text(item.get("edition"))
            release = text(item.get("release"))
            if edition is None or release is None:
                raise ValueError("lifecycle entry requires edition and release")
            entries.append(
                LifecycleEntry(
                    edition=edition,
                    release=release,
                    end_of_support_on=parse_iso_date(
                        item.get("end_of_support_on"), field="end_of_support_on"
                    ),
                    published_on=parse_iso_date(item.get("published_on"), field="published_on"),
                    source=text(item.get("source")),
                    link=text(item.get("link")),
                )
            )
        return cls(entries)


@dataclass(frozen=True)
class ProtectionAssessment:
    """Evaluated endpoint protection posture for a device."""

    status: str
    source: str | None = None
    source_kind: str | None = None
    os_family: str | None = None
    provider: str | None = None
    assessed_at: datetime | None = None
    last_scan_at: datetime | None = None
    stale: bool = False
    reason: str | None = None


@dataclass(frozen=True)
class SupportAssessment:
    """Evaluated operating system support posture for a device."""

    status: str
    edition: str | None = None
    release: str | None = None
    end_of_support_on: str | None = None
    published_on: str | None = None
    source: str | None = None
    stale: bool = False
    reason: str | None = None
    link: str | None = None


def _device_os_family(observations: list[Observation]) -> str | None:
    for obs in observations:
        if obs.os_family in DESKTOP_OS_FAMILIES:
            return obs.os_family
    return None


def _reports_conflict(candidates: list[tuple[Observation, ProtectionReport, SourceRecord]]) -> bool:
    if len(candidates) < 2:
        return False
    signatures = {
        (
            report.provider,
            report.realtime_enabled,
            report.definitions_current,
            report.scan_mode,
            report.installed,
            report.last_scan_at,
        )
        for _, report, _ in candidates
    }
    return len(signatures) > 1


def _select_latest(
    candidates: list[tuple[Observation, ProtectionReport, SourceRecord]], now: datetime
) -> tuple[Observation, ProtectionReport, SourceRecord]:
    """The newest report that can be true. One dated after now ranks last, so a
    wrong clock on one source never hides what another one reports."""

    def rank(pair: tuple[Observation, ProtectionReport, SourceRecord]) -> tuple[int, datetime]:
        when = pair[1].assessed_at
        if when is None or when.tzinfo is None:
            return 1, datetime.min.replace(tzinfo=UTC)
        return (0 if when > now else 2), when

    return max(candidates, key=rank)


def _protection_label(report: ProtectionReport) -> str:
    parts: list[str] = []
    if report.provider:
        parts.append(report.provider)
    if report.assessed_at is not None:
        parts.append(f"assessed {report.assessed_at.astimezone(UTC).date().isoformat()}")
    return ", ".join(parts) if parts else "reported"


def _protection_findings(
    obs: Observation, report: ProtectionReport
) -> list[tuple[str, str, str, str | None]]:
    label = _protection_label(report)
    findings: list[tuple[str, str, str, str | None]] = []
    if report.realtime_enabled is False:
        findings.append(("high", "protection", f"Endpoint protection disabled ({label})", obs.link))
    if report.definitions_current is False:
        findings.append(
            (
                "medium",
                "protection",
                f"Endpoint protection definitions outdated ({label})",
                obs.link,
            )
        )
    return findings


def _reading_age(when: datetime | None, now: datetime) -> str | None:
    if when is None or when.tzinfo is None or when > now:
        return "unknown"
    if now - when > PROTECTION_MAX_AGE:
        return "stale"
    return None


def _engine_state(report: ProtectionReport, family: str | None, now: datetime) -> str:
    if report.realtime_enabled is False:
        return "disabled"
    if report.definitions_current is False:
        return "outdated"
    if not report.provider or report.installed is False or report.definitions_current is not True:
        return "unknown"
    if report.realtime_enabled:
        return "protected"
    if family == "linux" and report.scan_mode == "scheduled":
        return _reading_age(report.last_scan_at, now) or "protected"
    return "unknown"


def _evaluate_selected_protection(
    obs: Observation,
    report: ProtectionReport,
    record: SourceRecord,
    os_family: str | None,
    now: datetime,
) -> tuple[ProtectionAssessment, list[tuple[str, str, str, str | None]], list[str]]:
    state = _reading_age(report.assessed_at, now)
    if record.state is not SourceState.OK:
        state = "stale"
    status = state or _engine_state(report, os_family, now)
    reason = {
        "stale": record.reason or "expired protection evidence",
        "unknown": "missing or invalid protection evidence",
        "disabled": "real-time protection is disabled",
        "outdated": "protection definitions are outdated",
    }.get(status)
    assessment = ProtectionAssessment(
        status=status,
        source=obs.source,
        source_kind=report.source_kind,
        os_family=os_family,
        provider=report.provider,
        assessed_at=report.assessed_at,
        last_scan_at=report.last_scan_at,
        stale=status == "stale",
        reason=reason,
    )
    gaps = []
    if status in {"unknown", "stale"}:
        gaps.append(f"{obs.source} protection reading is {status}: {reason}")
    return assessment, _protection_findings(obs, report), gaps


def assess_protection(
    observations: list[Observation],
    kinds: set[Kind],
    by_source: dict[str, SourceRecord],
    now: datetime,
) -> tuple[ProtectionAssessment, list[tuple[str, str, str, str | None]], list[str]]:
    """Evaluate endpoint protection across all observations for one device."""
    if Kind.COMPUTER not in kinds:
        reason = (
            "no endpoint antivirus requirement"
            if Kind.WORKLOAD in kinds
            else "antivirus not applicable"
        )
        return ProtectionAssessment(status="not required", reason=reason), [], []

    os_family = _device_os_family(observations)
    candidates = [
        (obs, obs.protection, by_source[obs.source])
        for obs in observations
        if obs.kind is Kind.COMPUTER and obs.protection is not None
    ]
    managed = [row for row in candidates if row[1].source_kind == "managed"]
    local = [row for row in candidates if row[1].source_kind == "local"]
    # Managed endpoint report takes precedence where it covers the system;
    # explicit read-only local protection report covers systems elsewhere.
    selected = managed or local
    if not selected:
        gaps = ["No endpoint protection report"] if os_family in DESKTOP_OS_FAMILIES else []
        return (
            ProtectionAssessment(
                status="unknown",
                os_family=os_family,
                reason="missing endpoint protection report",
            ),
            [],
            gaps,
        )

    # Compare only reports at the newest assessment time. An older reading
    # must not veto a newer fix or hide a recent disablement.
    obs, report, record = _select_latest(selected, now)
    newest = [row for row in selected if row[1].assessed_at == report.assessed_at]
    if _reports_conflict(newest):
        return (
            ProtectionAssessment(
                status="unknown",
                os_family=os_family,
                reason="conflicting endpoint protection reports",
            ),
            [],
            ["Conflicting endpoint protection reports"],
        )

    return _evaluate_selected_protection(obs, report, record, os_family, now)


def _support_for(obs: Observation, catalog: OsLifecycleCatalog | None) -> SupportReport:
    """Use one release's evidence as a unit. Never borrow a date from another release."""
    report = obs.support or SupportReport()
    edition = obs.os_edition or report.edition
    release = obs.os_release or report.release
    matched = catalog.lookup(edition, release) if catalog else None
    if matched:
        return SupportReport(
            edition,
            release,
            matched.end_of_support_on,
            matched.published_on,
            matched.source,
            matched.link,
        )
    if (report.edition and report.edition != edition) or (
        report.release and report.release != release
    ):
        return SupportReport(edition, release)
    return replace(report, edition=edition, release=release)


def _support_status(report: SupportReport, today: date) -> str:
    if not all(
        (
            report.edition,
            report.release,
            report.end_of_support_on,
            report.published_on,
            report.source,
        )
    ):
        return "unknown"
    if date.fromisoformat(report.published_on) > today:
        return "unknown"
    return "unsupported" if date.fromisoformat(report.end_of_support_on) < today else "supported"


def _choose_support(
    systems: list[Observation], lifecycle: OsLifecycleCatalog | None, today: date
) -> tuple[Observation, SupportReport] | None:
    """Use the newest complete evidence if the dated reports agree on identity and deadline."""
    reports = [(obs, _support_for(obs, lifecycle)) for obs in systems]
    verified = [pair for pair in reports if _support_status(pair[1], today) != "unknown"]
    identities = {
        (
            report.edition.strip().casefold(),
            report.release.strip().casefold(),
            report.end_of_support_on,
        )
        for _, report in verified
    }
    if len(identities) > 1:
        return None
    return max(verified or reports, key=lambda pair: pair[0].observed_at)


def assess_support(
    observations: list[Observation],
    kinds: set[Kind],
    by_source: dict[str, SourceRecord],
    now: datetime,
    lifecycle: OsLifecycleCatalog | None = None,
) -> tuple[SupportAssessment | None, list[tuple[str, str, str, str | None]], list[str]]:
    """Compare the exact OS identity against dated lifecycle evidence."""
    if Kind.COMPUTER not in kinds:
        return None, [], []
    systems = [
        o
        for o in observations
        if o.kind is Kind.COMPUTER and (o.support or o.os_edition or o.os_release)
    ]
    if not systems:
        return SupportAssessment(status="unknown", reason="no lifecycle evidence"), [], []
    today = now.astimezone(UTC).date()
    chosen = _choose_support(systems, lifecycle, today)
    if chosen is None:
        reason = "conflicting dated OS support reports"
        return SupportAssessment(status="unknown", reason=reason), [], [reason]
    obs, report = chosen
    record = by_source[obs.source]
    status = _support_status(report, today)
    stale = status != "unknown" and record.state is not SourceState.OK
    gaps = []
    findings = []
    reason = None
    if status == "unknown":
        reason = "missing or unverified lifecycle dates"
        gaps.append(f"{obs.source} OS support is unknown: {reason}")
    elif stale:
        reason = f"{obs.source} reading is stale: {record.reason or 'not read'}"
    if status == "unsupported":
        summary = (
            f"Operating system end of support ({report.end_of_support_on}): "
            f"{report.edition} {report.release}"
        )
        findings.append(("high", "os_support", summary, report.link))
    assessment = SupportAssessment(
        "stale" if stale else status,
        report.edition,
        report.release,
        report.end_of_support_on,
        report.published_on,
        report.source,
        stale,
        reason,
        report.link,
    )
    return assessment, findings, gaps


def protection_valid_until(
    records: Iterable[SourceRecord],
    now: datetime,
) -> datetime | None:
    """The next assessment, expiry or UTC lifecycle date change in this view."""
    today = now.astimezone(UTC).date()
    deadlines: list[datetime] = []
    for record in records:
        for item in record.observations:
            deadlines.extend(_observation_boundaries(item, now, today))
    return min(deadlines, default=None)


def _observation_boundaries(item: Observation, now: datetime, today: date) -> list[datetime]:
    deadlines = []
    if item.protection:
        for when in (item.protection.assessed_at, item.protection.last_scan_at):
            if when is not None:
                deadlines.extend(_report_boundaries(when, now))
    if (item.support or item.os_edition) and today < date.max:
        tomorrow = today + timedelta(days=1)
        deadlines.append(datetime.combine(tomorrow, time.min, tzinfo=UTC))
    return deadlines


def _report_boundaries(when: datetime, now: datetime) -> list[datetime]:
    if when > now:
        return [when]
    # A report is current through hour 24 inclusive.
    if when <= datetime.max.replace(tzinfo=UTC) - PROTECTION_MAX_AGE - timedelta.resolution:
        expires = when + PROTECTION_MAX_AGE + timedelta.resolution
        if expires > now:
            return [expires]
    return []
