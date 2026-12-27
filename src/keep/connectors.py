"""Managed connector installed builds judged against the reviewed notice store.

A connector product's release policy is its rows in the operator's reviewed
store (``products`` and ``product_notices``, see #106): each notice carries a
publisher reference, a minimum safe version, a severity, a concrete action,
and an optional HTTPS link. A report is judged only by its installed build —
never by the controller release or the latest downloadable build — and only
while the report is fresh and the device carries exactly one build row for an
enrolled connector. Anything less is unknown or stale, never compatible.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta

from keep.collectors.parse import text
from keep.model import ConnectorBuildReport, Observation, SourceRecord, SourceState
from keep.versions import NEWER, compare

# A build report older than this is stale: it can warn but cannot clear.
MAX_REPORT_AGE = timedelta(hours=24)
MAX_REPORT_AGE_HOURS = int(MAX_REPORT_AGE.total_seconds() // 3600)


@dataclass(frozen=True)
class ConnectorNotice:
    """One reviewed advisory row for a connector product."""

    publisher: str
    reference: str
    min_safe_version: str
    severity: str
    action: str
    link: str | None


@dataclass(frozen=True)
class ConnectorPolicy:
    """The reviewed release policy of one connector product."""

    product: str
    scheme: str
    notices: tuple[ConnectorNotice, ...]


class ConnectorPolicyCatalog:
    """Read-only lookup of reviewed connector policies keyed by product name."""

    def __init__(self, policies: Iterable[ConnectorPolicy] = ()):
        self._policies: dict[str, ConnectorPolicy] = {}
        for policy in policies:
            self._policies[policy.product.strip().casefold()] = policy

    def lookup(self, product: str | None) -> ConnectorPolicy | None:
        clean = text(product)
        if clean is None:
            return None
        return self._policies.get(clean.strip().casefold())


@dataclass(frozen=True)
class MatchedConnectorNotice:
    """One reviewed notice matched against a connector's installed build."""

    publisher: str
    reference: str
    min_safe_version: str
    severity: str
    action: str
    link: str | None


@dataclass(frozen=True)
class ConnectorAssessment:
    """Evaluated release-policy compliance for a managed connector.

    ``status`` is one of ``compatible``, ``outdated``, ``stale`` and
    ``unknown``. ``minimum_safe_build`` is the binding floor: the highest
    matched minimum safe version when outdated, the highest reviewed one when
    compatible. ``valid_until`` is the next instant at which the judgment can
    change on its own; None when nothing is pending.
    """

    status: str
    product: str
    enrollment_ref: str | None
    installed_build: str | None
    controller_release: str | None
    latest_downloadable_build: str | None
    minimum_safe_build: str | None
    report_source: str | None
    reported_at: datetime | None
    reason: str | None
    advisories: tuple[MatchedConnectorNotice, ...] = ()
    valid_until: datetime | None = None


def _https_link(value: str | None) -> str | None:
    """A reviewed link is shown only when it is a clean https:// URL."""
    raw = text(value)
    if raw is None or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        return None
    if not raw.lower().startswith("https://"):
        return None
    return raw


_SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def _highest_floor(scheme: str, floors: list[str]) -> str:
    highest = floors[0]
    for floor in floors[1:]:
        if compare(scheme, floor, highest) == NEWER:
            highest = floor
    return highest


def _metadata(entries: list[tuple[Observation, ConnectorBuildReport]]) -> tuple[str | None, ...]:
    """Enrollment, controller release and latest downloadable across the group."""
    values: list[str | None] = [None, None, None]
    for _, report in entries:
        for position, key in enumerate(
            ("enrollment_ref", "controller_release", "latest_downloadable_build")
        ):
            if values[position] is None and text(getattr(report, key)):
                values[position] = text(getattr(report, key))
    return tuple(values)


def _judgment(
    installed: str, policy: ConnectorPolicy
) -> tuple[str | None, str, tuple[MatchedConnectorNotice, ...]]:
    """Compare the installed build with every reviewed notice.

    Returns (floor, status, matched notices). floor is None when the build
    cannot be compared, so no verdict exists.
    """
    matched: list[MatchedConnectorNotice] = []
    floors: list[str] = []
    if not policy.notices:
        return None, "the reviewed release policy has no notices", ()
    for notice in policy.notices:
        order = compare(policy.scheme, installed, notice.min_safe_version)
        if order is None:
            identity = f"{notice.publisher} {notice.reference}"
            return (
                None,
                f"installed build {installed} does not compare with minimum safe version "
                f"{notice.min_safe_version} of {identity} under the {policy.scheme} scheme",
                (),
            )
        floors.append(notice.min_safe_version)
        if order < 0:
            matched.append(
                MatchedConnectorNotice(
                    publisher=notice.publisher,
                    reference=notice.reference,
                    min_safe_version=notice.min_safe_version,
                    severity=notice.severity,
                    action=notice.action,
                    link=_https_link(notice.link),
                )
            )
    if not matched:
        return _highest_floor(policy.scheme, floors), "compatible", ()
    return (
        _highest_floor(policy.scheme, [n.min_safe_version for n in matched]),
        "outdated",
        tuple(matched),
    )


def _finding_items(assessment: ConnectorAssessment) -> list[tuple[str, str, str, str | None]]:
    """One finding per matched notice. Stale evidence may warn but never clear."""
    if assessment.installed_build is None:
        return []
    return [
        (
            notice.severity if notice.severity in _SEVERITY_ORDER else "medium",
            "connector",
            f"Connector build {assessment.installed_build} does not meet reviewed minimum "
            f"{notice.min_safe_version} ({notice.publisher} {notice.reference}): {notice.action}",
            notice.link,
        )
        for notice in assessment.advisories
    ]


def _gap_items(assessment: ConnectorAssessment, source: str) -> list[str]:
    if assessment.status in {"compatible", "outdated"}:
        return []
    label = "reading is stale" if assessment.status == "stale" else "build is unknown"
    return [f"{source} connector {label}: {assessment.reason}"]


def assess_connector(
    observations: list[Observation],
    by_source: dict[str, SourceRecord],
    now: datetime,
    catalog: ConnectorPolicyCatalog | None = None,
) -> tuple[ConnectorAssessment | None, list[tuple[str, str, str, str | None]], list[str]]:
    """Judge a device's connector reports against the reviewed notice store.

    Returns the assessment (None when the device carries no connector report),
    its findings, and unknown-gap lines.
    """
    entries = [(obs, obs.connector) for obs in observations if obs.connector is not None]
    if not entries:
        return None, [], []
    product = entries[0][1].product
    enrollment_ref, controller_release, latest_downloadable = _metadata(entries)
    policy = catalog.lookup(product) if catalog is not None else None

    def assessment(
        status: str,
        report: ConnectorBuildReport | None = None,
        source: str | None = None,
        floor: str | None = None,
        reason: str | None = None,
        advisories: tuple[MatchedConnectorNotice, ...] = (),
        valid_until: datetime | None = None,
    ) -> ConnectorAssessment:
        return ConnectorAssessment(
            status=status,
            product=product,
            enrollment_ref=enrollment_ref,
            installed_build=report.installed_build if report is not None else None,
            controller_release=controller_release,
            latest_downloadable_build=latest_downloadable,
            minimum_safe_build=floor,
            report_source=source,
            reported_at=report.reported_at if report is not None else None,
            reason=reason,
            advisories=advisories,
            valid_until=valid_until,
        )

    build_entries = [
        entry
        for entry in entries
        if entry[1].installed_build is not None or entry[1].reported_at is not None
    ]
    if len(build_entries) != 1:
        reason = (
            "duplicate connector build rows"
            if len(build_entries) > 1
            else "missing installed connector build report"
        )
        return assessment("unknown", reason=reason), [], [f"Connector build is unknown: {reason}"]

    obs, report = build_entries[0]
    source = obs.source
    if text(report.enrollment_ref) is None:
        reason = "missing immutable enrollment reference"
        return (
            assessment("unknown", report, source, reason=reason),
            [],
            [f"{source} connector build is unknown: {reason}"],
        )
    if policy is None:
        reason = f"no reviewed release policy for {product}"
        return (
            assessment("unknown", report, source, reason=reason),
            [],
            [f"{source} connector build is unknown: {reason}"],
        )

    # A failed reading keeps its last good batch; it may warn but cannot clear.
    # The generic gap line already says the reading is stale, so the connector
    # adds no second gap for that case.
    record = by_source[source]
    stale_reason: str | None = None
    quiet_stale = False
    if record.state is not SourceState.OK:
        stale_reason = f"{record.reason or 'not read'}"
        quiet_stale = True
    elif report.reported_at is None:
        reason = "missing connector report timestamp"
        return (
            assessment("unknown", report, source, reason=reason),
            [],
            [f"{source} connector build is unknown: {reason}"],
        )
    elif report.reported_at > now:
        reason = "connector report timestamp is in the future"
        return (
            assessment("unknown", report, source, reason=reason, valid_until=report.reported_at),
            [],
            [f"{source} connector build is unknown: {reason}"],
        )
    elif now - report.reported_at > MAX_REPORT_AGE:
        stale_reason = f"connector report older than {MAX_REPORT_AGE_HOURS} hours"

    installed = text(report.installed_build)
    floor: str | None = None
    judged_status = "unknown"
    matched: tuple[MatchedConnectorNotice, ...] = ()
    judgment_reason: str | None = None
    if installed is None:
        judgment_reason = "unparseable installed connector build"
    elif compare(policy.scheme, installed, installed) is None:
        # The build text itself is not a release under the declared scheme.
        judgment_reason = f"unparseable installed connector build {installed}"
    else:
        floor, judged_status, matched = _judgment(installed, policy)
        if floor is None:
            judgment_reason = judged_status
            judged_status = "unknown"

    if stale_reason is not None:
        result = assessment(
            "stale",
            report,
            source,
            floor=floor,
            reason=stale_reason,
            advisories=matched,
        )
    elif judged_status != "compatible" and judged_status != "outdated":
        result = assessment("unknown", report, source, reason=judgment_reason)
    else:
        result = assessment(
            judged_status,
            report,
            source,
            floor=floor,
            advisories=matched,
            valid_until=report.reported_at + MAX_REPORT_AGE if report.reported_at else None,
        )

    gaps = [] if quiet_stale else _gap_items(result, source)
    return result, _finding_items(result), gaps
