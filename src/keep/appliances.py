"""Router firmware and storage appliance health assessments.

Fail closed: missing dates, expired readings, truncated or failed reports, and
unknown pool states yield unknown coverage and never become healthy.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from keep.model import (
    ApplianceReport,
    Observation,
    SourceRecord,
    SourceState,
    StoragePoolReading,
)

DEFAULT_APPLIANCE_MAX_AGE = timedelta(hours=24)
VALID_ROLES = frozenset({"router", "storage"})
VALID_POOL_STATES = frozenset({"healthy", "degraded", "faulted", "unknown"})


@dataclass(frozen=True)
class ApplianceAssessment:
    """Evaluated router firmware and/or storage health posture for a device."""

    role: str
    status: str  # "attention", "healthy", "stale", "unknown"
    firmware_current: str | None = None
    firmware_target: str | None = None
    pools: tuple[StoragePoolReading, ...] = ()
    reported_at: datetime | None = None
    expires_at: datetime | None = None
    source: str | None = None
    stale: bool = False
    reason: str | None = None


def _date_label(moment: datetime | None) -> str:
    if moment is None:
        return "date unknown"
    return f"reported {moment.astimezone(UTC).date().isoformat()}"


def _is_expired(report: ApplianceReport, now: datetime) -> bool:
    if report.expires_at is not None and now >= report.expires_at:
        return True
    if report.reported_at is not None and now - report.reported_at > DEFAULT_APPLIANCE_MAX_AGE:
        return True
    return False


def _evaluate_router_report(
    obs: Observation,
    report: ApplianceReport,
) -> tuple[list[tuple[str, str, str, str | None]], list[str]]:
    findings: list[tuple[str, str, str, str | None]] = []
    gaps: list[str] = []
    target = report.firmware_target or obs.firmware_target
    current = report.firmware_current
    if target and (current is None or target != current):
        current_label = current or "unknown"
        findings.append(
            (
                "medium",
                "firmware",
                f"Router firmware update available: {current_label} -> {target} "
                f"({_date_label(report.reported_at)})",
                obs.link,
            )
        )
    elif not target and current is None:
        gaps.append(f"{obs.source} did not report router firmware version")
    elif not target:
        # An installed build with no target says nothing about whether an
        # update exists; fail closed instead of reading healthy.
        gaps.append(f"{obs.source} did not report router firmware target")
    return findings, gaps


def _evaluate_storage_report(
    obs: Observation,
    report: ApplianceReport,
) -> tuple[list[tuple[str, str, str, str | None]], list[str]]:
    findings: list[tuple[str, str, str, str | None]] = []
    gaps: list[str] = []
    if not report.pools:
        gaps.append(f"{obs.source} did not report storage pool health")
        return findings, gaps
    when = _date_label(report.reported_at)
    for pool in report.pools:
        if pool.state in {"degraded", "faulted"}:
            severity = "critical" if pool.state == "faulted" else "high"
            extra = f": {pool.detail}" if pool.detail else ""
            findings.append(
                (
                    severity,
                    "storage",
                    f"Storage pool {pool.name} is {pool.state}{extra} ({when})",
                    obs.link,
                )
            )
        elif pool.state != "healthy":
            gaps.append(f"{obs.source} storage pool {pool.name} state is unknown")
    return findings, gaps


def _check_reading_conflicts(
    entries: list[tuple[Observation, ApplianceReport, SourceRecord]],
) -> list[str]:
    if len(entries) < 2:
        return []
    gaps: list[str] = []
    firmware_pairs = {
        (report.firmware_current, report.firmware_target)
        for _, report, _ in entries
        if report.role == "router"
    }
    if len(firmware_pairs) > 1:
        gaps.append("Conflicting router firmware readings across sources")
    pool_states: dict[str, set[str]] = {}
    for _, report, _ in entries:
        for pool in report.pools:
            pool_states.setdefault(pool.name.casefold(), set()).add(pool.state)
    for pool_name, states in sorted(pool_states.items()):
        if len(states) > 1:
            gaps.append(f"Conflicting storage pool readings for {pool_name}")
    return gaps


def _check_freshness(
    obs: Observation,
    report: ApplianceReport,
    record: SourceRecord,
    now: datetime,
) -> tuple[bool, str | None, list[str]]:
    if record.state is not SourceState.OK:
        return True, f"{obs.source} reading is stale: {record.reason or 'not read'}", []
    if report.reported_at is None:
        reason = "missing appliance report timestamp"
        return False, reason, [f"{obs.source} appliance reading is unknown: {reason}"]
    if report.reported_at > now:
        reason = "appliance report timestamp is in the future"
        return False, reason, [f"{obs.source} appliance reading is unknown: {reason}"]
    if _is_expired(report, now):
        reason = "appliance reading expired"
        return True, reason, [f"{obs.source} appliance reading is expired"]
    return False, None, []


@dataclass
class _ApplianceAccumulator:
    """Rolls per-report findings into the device-wide appliance state."""

    roles: list[str] = field(default_factory=list)
    pools: list[StoragePoolReading] = field(default_factory=list)
    firmware_current: str | None = None
    firmware_target: str | None = None

    def take(self, obs: Observation, report: ApplianceReport) -> tuple[list, list]:
        findings: list[tuple[str, str, str, str | None]] = []
        gaps: list[str] = []
        if report.role not in self.roles:
            self.roles.append(report.role)
        if report.role == "router":
            if self.firmware_current is None and report.firmware_current is not None:
                self.firmware_current = report.firmware_current
            if self.firmware_target is None and report.firmware_target is not None:
                self.firmware_target = report.firmware_target
            findings, gaps = _evaluate_router_report(obs, report)
        elif report.role == "storage":
            self.pools.extend(report.pools)
            findings, gaps = _evaluate_storage_report(obs, report)
        else:
            gaps.append(f"{obs.source} reported unrecognized appliance role")
        return findings, gaps


def _appliance_status(
    findings: list[tuple[str, str, str, str | None]], any_stale: bool, gaps: list[str]
) -> str:
    if findings:
        return "attention"
    if any_stale:
        return "stale"
    if gaps:
        return "unknown"
    return "healthy"


def assess_appliance(
    observations: list[Observation],
    by_source: dict[str, SourceRecord],
    now: datetime,
) -> tuple[ApplianceAssessment | None, list[tuple[str, str, str, str | None]], list[str]]:
    """Evaluate router firmware and storage pool health for one device."""
    entries = [
        (obs, obs.appliance, by_source[obs.source])
        for obs in observations
        if obs.appliance is not None
    ]
    if not entries:
        return None, [], []

    findings: list[tuple[str, str, str, str | None]] = []
    gaps: list[str] = []
    any_stale = False
    first_reason: str | None = None
    acc = _ApplianceAccumulator()

    for obs, report, record in entries:
        stale, reason, time_gaps = _check_freshness(obs, report, record, now)
        any_stale = any_stale or stale
        if reason is not None and first_reason is None:
            first_reason = reason
        gaps.extend(time_gaps)
        role_findings, role_gaps = acc.take(obs, report)
        findings.extend(role_findings)
        gaps.extend(role_gaps)

    gaps.extend(_check_reading_conflicts(entries))

    primary_obs, primary_report, _ = entries[0]
    assessment = ApplianceAssessment(
        role=", ".join(acc.roles),
        status=_appliance_status(findings, any_stale, gaps),
        firmware_current=acc.firmware_current,
        firmware_target=acc.firmware_target,
        pools=tuple(acc.pools),
        reported_at=primary_report.reported_at,
        expires_at=primary_report.expires_at,
        source=primary_obs.source,
        stale=any_stale,
        reason=first_reason,
    )
    return assessment, findings, gaps


def _report_deadlines(report: ApplianceReport, now: datetime) -> list[datetime]:
    """Instants at which this report's judgment can change on its own."""
    deadlines: list[datetime] = []
    if report.expires_at is not None and report.expires_at > now:
        deadlines.append(report.expires_at)
    if report.reported_at is not None:
        # A report dated ahead of now starts to speak at reported_at;
        # the cached view must rebuild exactly then.
        if report.reported_at > now:
            deadlines.append(report.reported_at)
        max_age_expiry = report.reported_at + DEFAULT_APPLIANCE_MAX_AGE
        if max_age_expiry > now:
            deadlines.append(max_age_expiry)
    return deadlines


def appliance_valid_until(
    records: Iterable[SourceRecord],
    now: datetime,
) -> datetime | None:
    """Earliest future instant when a fresh appliance report expires."""
    deadlines = [
        deadline
        for record in records
        for obs in record.observations
        if obs.appliance is not None
        for deadline in _report_deadlines(obs.appliance, now)
    ]
    return min(deadlines, default=None)
