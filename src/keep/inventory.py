"""Turns observations into devices and findings.

Records join by serial, then machine ID, then MAC. A hostname is only a label.
A device is healthy only when every signal it should have was read
successfully; anything less lands in the unknown bucket.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from enum import IntEnum

from keep.appliances import ApplianceAssessment, assess_appliance
from keep.collectors.parse import mac, mac_address
from keep.connectors import ConnectorAssessment, ConnectorPolicyCatalog, assess_connector
from keep.links import Destinations, safe_url
from keep.model import Kind, Observation, SourceRecord, SourceState
from keep.protection import (
    OsLifecycleCatalog,
    ProtectionAssessment,
    SupportAssessment,
    assess_protection,
    assess_support,
)
from keep.vuln_matching import (
    SCAN_SOURCE_NAME,
    WorkloadScanAssessment,
    assess_workload_vulnerability,
    index_image_scans,
)


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


@dataclass(frozen=True)
class Finding:
    severity: Severity
    kind: str
    summary: str
    link: str | None = None
    days_behind: int | None = None
    stale: bool = False
    action: str | None = None
    # The reading's own exact moment for offline findings, so the page never
    # has to re-pair a rendered row with its observation.
    last_seen: datetime | None = None
    # The source whose reading produced the finding, so recovery can be
    # proved by that source alone; derived findings carry none.
    source: str | None = None


@dataclass(frozen=True)
class JoinKey:
    """One normalized identity key that merged observations into a device."""

    kind: str
    value: str
    refs: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class JoinConflict:
    """A refused merge between two devices sharing a lower-precedence key."""

    key_kind: str
    key_value: str
    reason: str
    device_ids: tuple[str, str]
    device_names: tuple[str, str]
    values: tuple[str, ...]


@dataclass
class Device:
    """Aggregated device built from joined observations.

    ``findings`` is expected to be sorted descending by ``Finding.severity``
    (as produced by ``_device``), so ``worst`` reads ``findings[0]`` in O(1).
    ``id`` is a deterministic opaque identifier (``dev-<16 hex chars>``)
    derived from the highest-precedence normalized identity key.
    """

    name: str
    kinds: set[Kind]
    observations: list[Observation]
    findings: list[Finding] = field(default_factory=list)
    gaps: list[str] = field(default_factory=list)
    id: str = ""
    join_keys: tuple[JoinKey, ...] = ()
    join_conflicts: tuple[JoinConflict, ...] = ()
    protection: ProtectionAssessment | None = None
    support: SupportAssessment | None = None
    # Release-policy judgment of this device's connector build reports.
    connector: ConnectorAssessment | None = None
    appliance: ApplianceAssessment | None = None
    vulnerability_scan: WorkloadScanAssessment | None = None

    @property
    def worst(self) -> Severity:
        return self.findings[0].severity if self.findings else Severity.LOW

    @property
    def sources(self) -> list[str]:
        return sorted({observation.source for observation in self.observations})

    @property
    def detail(self) -> str | None:
        details = dict.fromkeys(
            text for o in self.observations if o.detail and (text := o.detail.strip())
        )
        return ", ".join(details) or None

    @property
    def sort_key(self) -> tuple[int, int, str]:
        if len(self.observations) == 1:
            vulns = self.observations[0].vulns_critical or 0
        else:
            vulns = 0
            for observation in self.observations:
                if observation.vulns_critical:
                    vulns += observation.vulns_critical
        return (-int(self.worst), -vulns, self.name.lower())


@dataclass
class View:
    attention: list[Device]
    unknown: list[Device]
    healthy: list[Device]
    clients: list[Device]
    conflicts: tuple[JoinConflict, ...] = ()


def _norm_key(value: str | None) -> str | None:
    if not value:
        return None
    normalized = value.strip().casefold()
    return normalized or None


type _MachineIds = str | set[str] | None


def _machine_id_conflicts(left: _MachineIds, right: _MachineIds) -> bool:
    if left is None or right is None:
        return False
    if isinstance(left, str):
        return left != right if isinstance(right, str) else left not in right
    if isinstance(right, str):
        return right not in left
    return left.isdisjoint(right)


def _merge_machine_ids(left: _MachineIds, right: _MachineIds) -> _MachineIds:
    if right is None:
        return left
    if left is None:
        return right
    if isinstance(left, str):
        if isinstance(right, str):
            return left if left == right else {left, right}
        right.add(left)
        return right
    if isinstance(right, str):
        left.add(right)
        return left
    left |= right
    return left


_KEY_KIND_ORDER = {"serial": 0, "machine_id": 1, "enrollment_ref": 2, "mac": 3}
type _AcceptedLink = tuple[str, str, int, int]
type _RawConflict = tuple[str, str, str, int, int]


def _machine_id_values(value: _MachineIds) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    return tuple(sorted(value))


def _conflict_reason(
    groups: _Groups, left: int, right: int, *, check_machine_id: bool
) -> str | None:
    sa, sb = groups.serials[left], groups.serials[right]
    if sa is not None and sb is not None and sa != sb:
        return "serial"
    if check_machine_id and _machine_id_conflicts(
        groups.machine_ids[left], groups.machine_ids[right]
    ):
        return "machine_id"
    return None


class _Groups:
    """Union-find enforcing join-key precedence: serial > machine_id > mac."""

    def __init__(self, serials: list[str | None], machine_ids: list[str | None]):
        self.parent = list(range(len(serials)))
        self.serials: list[str | None] = list(serials)
        self.machine_ids: list[_MachineIds] = list(machine_ids)
        self.accepted: list[_AcceptedLink] = []
        self.conflicts: list[_RawConflict] = []

    def find(self, index: int) -> int:
        while self.parent[index] != index:
            self.parent[index] = self.parent[self.parent[index]]
            index = self.parent[index]
        return index

    def forget_machine_ids(self, shared: frozenset[str]) -> None:
        """An id that different devices share says nothing in a later join."""
        if not shared:
            return
        for index, value in enumerate(self.machine_ids):
            kept = set(_machine_id_values(value)) - shared
            self.machine_ids[index] = kept or None

    def union(
        self,
        left: int,
        right: int,
        *,
        key_kind: str,
        key_value: str,
        check_machine_id: bool = True,
    ) -> None:
        a, b = self.find(left), self.find(right)
        if a == b:
            return
        reason = _conflict_reason(self, a, b, check_machine_id=check_machine_id)
        if reason is not None:
            self.conflicts.append((key_kind, key_value, reason, a, b))
            return
        self.parent[b] = a
        if self.serials[a] is None and self.serials[b] is not None:
            self.serials[a] = self.serials[b]
        self.machine_ids[a] = _merge_machine_ids(self.machine_ids[a], self.machine_ids[b])
        self.accepted.append((key_kind, key_value, left, right))


def _join_single_key(
    keys: list[str | None],
    groups: _Groups,
    *,
    key_kind: str,
    check_machine_id: bool,
) -> frozenset[str]:
    """Join on one key and return the values that different devices share."""
    members: dict[str, list[int]] = {}
    for index, key in enumerate(keys):
        if key is not None:
            members.setdefault(key, []).append(index)
    shared: set[str] = set()
    for key, indexes in members.items():
        if len(indexes) < 2:
            continue
        roots = sorted({groups.find(index) for index in indexes})
        pairs = [
            (left, right, reason)
            for position, left in enumerate(roots)
            for right in roots[position + 1 :]
            if (reason := _conflict_reason(groups, left, right, check_machine_id=check_machine_id))
        ]
        if pairs:
            # Two devices carry this key, so it cannot say which of them a
            # third one is. Nothing is joined on it.
            shared.add(key)
            groups.conflicts.extend(
                (key_kind, key, reason, left, right) for left, right, reason in pairs
            )
            continue
        for index in indexes[1:]:
            groups.union(
                indexes[0],
                index,
                key_kind=key_kind,
                key_value=key,
                check_machine_id=check_machine_id,
            )
    return frozenset(shared)


def _mac_conflicts(roots: set[int], groups: _Groups) -> bool:
    if len(roots) < 2:
        return False
    serial_roots = 0
    machine_roots = 0
    for root in roots:
        if groups.serials[root] is not None:
            serial_roots += 1
            if serial_roots >= 2:
                return True
        if groups.machine_ids[root] is not None:
            machine_roots += 1
            if machine_roots >= 2:
                return True
    return False


def _record_mac_conflict_root(
    roots_by_mac: dict[str, set[int]], key: str, prev: int, root: int
) -> None:
    roots = roots_by_mac.get(key)
    if roots is None:
        roots_by_mac[key] = {prev, root}
    else:
        roots.add(root)


def _record_quarantined_mac_conflicts(key: str, roots: set[int], groups: _Groups) -> None:
    ordered_roots = sorted(roots)
    for pos, left in enumerate(ordered_roots):
        for right in ordered_roots[pos + 1 :]:
            reason = _conflict_reason(groups, left, right, check_machine_id=True)
            if reason is not None:
                groups.conflicts.append(("mac", key, reason, left, right))


def _quarantined_macs(obs_macs: list[list[str]], groups: _Groups) -> frozenset[str]:
    first_root: dict[str, int] = {}
    roots_by_mac: dict[str, set[int]] = {}
    for index, macs in enumerate(obs_macs):
        if not macs:
            continue
        root = groups.find(index)
        for key in macs:
            prev = first_root.get(key)
            if prev is None:
                first_root[key] = root
            elif prev != root:
                _record_mac_conflict_root(roots_by_mac, key, prev, root)
    quarantined: set[str] = set()
    for key, roots in roots_by_mac.items():
        if _mac_conflicts(roots, groups):
            quarantined.add(key)
            _record_quarantined_mac_conflicts(key, roots, groups)
    return frozenset(quarantined)


def _join_macs(observations: list[Observation], groups: _Groups) -> frozenset[str]:
    obs_macs = [[k for raw in o.macs if (k := mac(raw))] for o in observations]
    quarantined = _quarantined_macs(obs_macs, groups)
    first_seen: dict[str, int] = {}
    for index, macs in enumerate(obs_macs):
        for key in macs:
            if key in quarantined:
                continue
            prev = first_seen.get(key)
            if prev is None:
                first_seen[key] = index
            else:
                groups.union(prev, index, key_kind="mac", key_value=key)
    return quarantined


@dataclass(frozen=True)
class _JoinResult:
    ordered: list[Observation]
    groups: _Groups
    buckets: dict[int, list[Observation]]
    join_keys_by_root: dict[int, tuple[JoinKey, ...]]
    quarantined_macs: frozenset[str]
    shared_machine_ids: frozenset[str]


def _collect_join_keys(
    ordered: list[Observation], groups: _Groups
) -> dict[int, tuple[JoinKey, ...]]:
    by_root: dict[int, dict[tuple[str, str], set[tuple[str, str]]]] = {}
    for key_kind, key_value, left, right in groups.accepted:
        root = groups.find(left)
        root_links = by_root.setdefault(root, {})
        refs = root_links.setdefault((key_kind, key_value), set())
        refs.add((ordered[left].source, str(ordered[left].ref)))
        refs.add((ordered[right].source, str(ordered[right].ref)))
    result: dict[int, tuple[JoinKey, ...]] = {}
    for root, links in by_root.items():
        items = [
            JoinKey(kind=kind, value=value, refs=tuple(sorted(refs)))
            for (kind, value), refs in links.items()
        ]
        items.sort(
            key=lambda item: (_KEY_KIND_ORDER.get(item.kind, len(_KEY_KIND_ORDER)), item.value)
        )
        result[root] = tuple(items)
    return result


def _join(observations: list[Observation]) -> _JoinResult:
    ordered = sorted(observations, key=_observation_key)
    serials = [_norm_key(o.serial) for o in ordered]
    machine_ids = [_norm_key(o.machine_id) for o in ordered]
    enrollments = [
        _norm_key(o.connector.enrollment_ref) if o.connector is not None else None for o in ordered
    ]
    groups = _Groups(serials, machine_ids)
    _join_single_key(serials, groups, key_kind="serial", check_machine_id=False)
    shared_ids = _join_single_key(machine_ids, groups, key_kind="machine_id", check_machine_id=True)
    groups.forget_machine_ids(shared_ids)
    _join_single_key(enrollments, groups, key_kind="enrollment_ref", check_machine_id=True)
    quarantined = _join_macs(ordered, groups)
    buckets: dict[int, list[Observation]] = {}
    for index, observation in enumerate(ordered):
        root = groups.find(index)
        bucket = buckets.get(root)
        if bucket is None:
            buckets[root] = [observation]
        else:
            bucket.append(observation)
    return _JoinResult(
        ordered=ordered,
        groups=groups,
        buckets=buckets,
        join_keys_by_root=_collect_join_keys(ordered, groups),
        quarantined_macs=quarantined,
        shared_machine_ids=shared_ids,
    )


def _unit(count: int, singular: str) -> str:
    return f"{count} {singular}{'s' if count != 1 else ''} ago"


def relative_age(moment: datetime, now: datetime) -> str:
    seconds = max(0, int((now - moment).total_seconds()))
    if seconds < 90:
        return "just now"
    if seconds < 5400:
        return _unit(seconds // 60, "minute")
    if seconds < 129600:
        return _unit(seconds // 3600, "hour")
    return _unit(seconds // 86400, "day")


def relative_age_valid_until(moment: datetime, now: datetime) -> datetime:
    seconds = max(0, int((now - moment).total_seconds()))
    if seconds < 90:
        next_seconds = 90
    elif seconds < 5400:
        next_seconds = (seconds // 60 + 1) * 60
    elif seconds < 129600:
        next_seconds = (seconds // 3600 + 1) * 3600
    else:
        next_seconds = (seconds // 86400 + 1) * 86400
    return moment + timedelta(seconds=next_seconds)


# What people switch off or let sleep. A server's own reporters, a server edition,
# Linux and a system nobody names are not in it: those count at once.
PERSONAL_OFF_AFTER = timedelta(days=7)
_ALWAYS_ON_SOURCES = frozenset({"Beszel", "Kubernetes", "Proxmox"})
_PERSONAL_SYSTEMS = frozenset(
    {"windows", "win10", "win11", "macos", "osx", "darwin", "ios", "ipados", "tvos", "android"}
)
_SERVER_SYSTEMS = frozenset({"server", "linux"})


def _is_personal(group: list[Observation]) -> bool:
    """True when every reading of this machine fits a desktop, a laptop or a phone.
    One that only the network knows as a client is taken for such a thing too."""
    words: set[str] = set()
    for o in group:
        if o.kind not in (Kind.COMPUTER, Kind.CLIENT) or o.source in _ALWAYS_ON_SOURCES:
            return False
        if o.kind is Kind.COMPUTER:
            told = " ".join(filter(None, (o.os_family, o.os_edition, o.detail))).casefold()
            words.update(re.findall(r"[a-z0-9]+", told))
    if all(o.kind is Kind.CLIENT for o in group):
        return True
    return bool(words & _PERSONAL_SYSTEMS) and not words & _SERVER_SYSTEMS


def _has_private_address(o: Observation) -> bool:
    """True for a client whose hardware address was made up, as phones and laptops
    do for each network. Few cameras or sensors do, so this is a guess: such a
    client is rated low, and stays in the list."""
    return o.kind is Kind.CLIENT and mac_address(o.ref) is not None and mac(o.ref) is None


def _nameless_client(o: Observation) -> str:
    """What can be said of a client the network has only an address for."""
    if o.kind is not Kind.CLIENT or o.name != o.ref:
        return ""
    return f" ({', '.join(filter(None, (o.detail, 'no name in the router')))})"


def _offline_severity(o: Observation, now: datetime, personal: bool) -> Severity:
    # Gone for good is what a visitor's phone does, so no age makes it count.
    if personal and _has_private_address(o):
        return Severity.LOW
    if personal and o.last_seen is not None and now - o.last_seen < PERSONAL_OFF_AFTER:
        return Severity.LOW
    return Severity.HIGH


def unavailable_label(kind: Kind) -> str:
    """A workload that fails its readiness is unready, not offline."""
    return "Unready" if kind is Kind.WORKLOAD else "Offline"


def _pending_update(
    record: SourceRecord, item: Observation, metric: str, severity: Severity, summary: str
) -> Finding:
    episode = record.episodes.get((item.ref, metric))
    days = int(episode.seconds // 86400) if episode else None
    kind = "firmware" if metric == "firmware_pending" else "updates"
    return Finding(
        severity,
        kind,
        summary,
        item.link,
        days,
        record.state is not SourceState.OK,
        source=item.source,
    )


def _findings(
    observation: Observation, record: SourceRecord, now: datetime, personal: bool = False
) -> list[Finding]:
    o = observation
    # Provenance travels on the finding itself: when this reading's source did
    # not read OK, every finding built from it is stale, whatever its kind.
    stale = record.state is not SourceState.OK
    found: list[Finding] = []
    if o.vulns_critical:
        found.append(
            Finding(
                Severity.CRITICAL,
                "vulnerability",
                f"{o.vulns_critical} critical vulnerabilities",
                o.link,
                stale=stale,
                source=o.source,
            )
        )
    if o.vulns_other:
        found.append(
            Finding(
                Severity.MEDIUM,
                "vulnerability",
                f"{o.vulns_other} other vulnerabilities",
                o.link,
                stale=stale,
                source=o.source,
            )
        )
    if o.online is False:
        when = f", last seen {relative_age(o.last_seen, now)}" if o.last_seen else ""
        found.append(
            Finding(
                _offline_severity(o, now, personal),
                "offline",
                f"{unavailable_label(o.kind)}{when}{_nameless_client(o)}",
                o.link,
                stale=stale,
                last_seen=o.last_seen,
                source=o.source,
            )
        )
    if o.updates_critical:
        found.append(
            _pending_update(
                record,
                o,
                "updates_critical",
                Severity.HIGH,
                f"{o.updates_critical} critical updates missing",
            )
        )
    if o.updates_other:
        found.append(
            _pending_update(
                record,
                o,
                "updates_other",
                Severity.MEDIUM,
                f"{o.updates_other} other updates missing",
            )
        )
    if o.firmware_pending and (o.appliance is None or o.appliance.role != "router"):
        target = f": {o.firmware_target}" if o.firmware_target else ""
        found.append(
            _pending_update(
                record, o, "firmware_pending", Severity.MEDIUM, f"Firmware update available{target}"
            )
        )
    if o.reboot_required:
        found.append(
            Finding(Severity.LOW, "reboot", "Reboot required", o.link, stale=stale, source=o.source)
        )
    return found


def _is_connector_inventory_only(observation: Observation) -> bool:
    """True when the observation carries only a connector build report.

    Such a reading has no update, vulnerability, online, or firmware signal,
    so the generic per-kind gap questions do not apply to it.
    """
    return (
        observation.connector is not None
        and observation.online is None
        and observation.firmware_pending is None
        and observation.updates_critical is None
        and observation.updates_other is None
        and observation.vulns_critical is None
        and observation.vulns_other is None
        and observation.reboot_required is None
    )


def _is_local_protection_only(observation: Observation) -> bool:
    return (
        observation.protection is not None
        and observation.protection.source_kind == "local"
        and observation.online is None
        and observation.updates_critical is None
        and observation.updates_other is None
        and observation.vulns_critical is None
        and observation.vulns_other is None
        and observation.reboot_required is None
    )


def _gaps(observation: Observation, record: SourceRecord) -> list[str]:
    o = observation
    gaps: list[str] = []
    if record.state is not SourceState.OK:
        gaps.append(f"{o.source} reading is stale: {record.reason or 'not read'}")
    if _is_connector_inventory_only(o) or _is_local_protection_only(o):
        return gaps
    if o.appliance is not None:
        return gaps
    if o.online is None:
        gaps.append(f"{o.source} did not report online state")
    if o.kind is Kind.COMPUTER:
        for label, value in (
            ("critical updates", o.updates_critical),
            ("other updates", o.updates_other),
            ("critical vulnerabilities", o.vulns_critical),
            ("other vulnerabilities", o.vulns_other),
            ("reboot state", o.reboot_required),
        ):
            if value is None:
                gaps.append(f"{o.source} did not report {label}")
    if o.kind is Kind.NETWORK_DEVICE and o.firmware_pending is None:
        gaps.append(f"{o.source} did not report firmware state")
    if o.kind is Kind.WORKLOAD:
        # A ready workload with no scan evidence is not a clean workload.
        if o.vulns_critical is None:
            gaps.append(f"{o.source} did not report critical vulnerabilities")
        if o.vulns_other is None:
            gaps.append(f"{o.source} did not report other vulnerabilities")
        if o.image_digest is None:
            gaps.append(f"{o.source} did not report the image digest")
    return gaps


def _workload_vulns(
    protection: ProtectionAssessment,
    ordered: list[Observation],
    kinds: set[Kind],
    scans_by_digest: dict[str, list[tuple]] | None,
    rejected_digests: dict[str, str] | None,
    has_scan_source: bool,
    digest_cache: dict[str, tuple] | None,
    now: datetime,
) -> tuple[WorkloadScanAssessment | None, ProtectionAssessment, list[Finding], list[str]]:
    """The workload vulnerability part of one device: the scan assessment, the
    protection a current clean scan stands in for, and the scan findings ready
    to carry the scan's own staleness."""
    vuln_scan, wl_protection, vuln_findings, vuln_gaps = assess_workload_vulnerability(
        ordered,
        kinds,
        scans_by_digest or {},
        rejected_digests or {},
        has_scan_source,
        now,
        digest_cache if digest_cache is not None else {},
    )
    if wl_protection is not None:
        protection = wl_protection
    ready = _to_findings(vuln_findings, stale=vuln_scan is not None and vuln_scan.stale)
    return vuln_scan, protection, ready, vuln_gaps


def _without_count_gaps(gaps: list[str], vuln_scan: WorkloadScanAssessment | None) -> list[str]:
    """The missing-count gaps a workload reading carries: a clean, current
    image scan is the vulnerability evidence, so beside it the two counts
    the collector never sends are no gap; without such a scan they stay."""
    if vuln_scan is None or vuln_scan.status != "clean":
        return gaps
    return [
        gap
        for gap in gaps
        if "did not report critical vulnerabilities" not in gap
        and "did not report other vulnerabilities" not in gap
    ]


_KIND_PRIORITY = {
    Kind.COMPUTER: 0,
    Kind.NETWORK_DEVICE: 1,
    Kind.WORKLOAD: 2,
    Kind.CLIENT: 3,
}

_SEVERITY_BY_NAME = {
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
}


def _observation_key(
    observation: Observation,
) -> tuple[
    bool,
    int,
    str,
    str,
    str,
    str,
    str,
    str,
    str,
    str,
    str,
    tuple[str, ...],
    tuple[str, ...],
]:
    name = observation.name.strip()
    detail = observation.detail or ""
    serial = _norm_key(observation.serial) or ""
    machine_id = _norm_key(observation.machine_id) or ""
    normalized_macs = tuple(sorted(k for m in observation.macs if (k := mac(m))))
    return (
        not name,
        _KIND_PRIORITY.get(observation.kind, len(_KIND_PRIORITY)),
        observation.source.casefold(),
        observation.source,
        name.casefold(),
        name,
        str(observation.ref),
        detail.casefold(),
        detail,
        serial,
        machine_id,
        normalized_macs,
        observation.macs,
    )


def _finding_key(finding: Finding) -> tuple[int, str, str, str, str]:
    return (
        -int(finding.severity),
        finding.kind,
        finding.summary,
        finding.link or "",
        finding.action or "",
    )


def _sorted_norm_values(observations: list[Observation], attr: str) -> list[str]:
    return sorted({k for o in observations if (k := _norm_key(getattr(o, attr)))})


def _sorted_joinable_macs(
    observations: list[Observation], quarantined_macs: frozenset[str]
) -> list[str]:
    found: set[str] = set()
    for observation in observations:
        for raw in observation.macs:
            normalized = mac(raw)
            if normalized and normalized not in quarantined_macs:
                found.add(normalized)
    return sorted(found)


def _device_canonical_key(
    observations: list[Observation],
    quarantined_macs: frozenset[str] = frozenset(),
    shared_machine_ids: frozenset[str] = frozenset(),
) -> str:
    serials = _sorted_norm_values(observations, "serial")
    if serials:
        return "serial:" + "\0".join(serials)
    machine_ids = [
        value
        for value in _sorted_norm_values(observations, "machine_id")
        if value not in shared_machine_ids
    ]
    if machine_ids:
        return "machine_id:" + "\0".join(machine_ids)
    macs = _sorted_joinable_macs(observations, quarantined_macs)
    if macs:
        return "mac:" + "\0".join(macs)
    refs = sorted({(o.source, str(o.ref)) for o in observations})
    return "ref:" + "\0".join(f"{source}\x1f{ref}" for source, ref in refs)


def _device_id(
    observations: list[Observation],
    quarantined_macs: frozenset[str] = frozenset(),
    shared_machine_ids: frozenset[str] = frozenset(),
) -> str:
    canonical = _device_canonical_key(observations, quarantined_macs, shared_machine_ids)
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]
    return f"dev-{digest}"


def _conflict_values(groups: _Groups, left: int, right: int, reason: str) -> tuple[str, ...]:
    if reason == "serial":
        values = [v for v in (groups.serials[left], groups.serials[right]) if v is not None]
        return tuple(sorted(set(values)))
    left_ids = _machine_id_values(groups.machine_ids[left])
    right_ids = _machine_id_values(groups.machine_ids[right])
    return tuple(sorted(set(left_ids) | set(right_ids)))


def _conflict_sort_key(
    conflict: JoinConflict,
) -> tuple[int, str, int, tuple[str, str], tuple[str, ...]]:
    return (
        _KEY_KIND_ORDER.get(conflict.key_kind, len(_KEY_KIND_ORDER)),
        conflict.key_value,
        _KEY_KIND_ORDER.get(conflict.reason, len(_KEY_KIND_ORDER)),
        conflict.device_ids,
        conflict.values,
    )


def _attach_conflicts(
    join_result: _JoinResult, devices_by_root: dict[int, Device]
) -> tuple[JoinConflict, ...]:
    if not join_result.groups.conflicts:
        return ()
    groups = join_result.groups
    all_conflicts: set[JoinConflict] = set()
    by_root: dict[int, set[JoinConflict]] = {}
    for key_kind, key_value, reason, left_idx, right_idx in groups.conflicts:
        left_root = groups.find(left_idx)
        right_root = groups.find(right_idx)
        if left_root == right_root:
            continue
        dev_a = devices_by_root[left_root]
        dev_b = devices_by_root[right_root]
        first, second = sorted((dev_a, dev_b), key=lambda d: (d.id, d.name))
        conflict = JoinConflict(
            key_kind=key_kind,
            key_value=key_value,
            reason=reason,
            device_ids=(first.id, second.id),
            device_names=(first.name, second.name),
            values=_conflict_values(groups, left_root, right_root, reason),
        )
        all_conflicts.add(conflict)
        by_root.setdefault(left_root, set()).add(conflict)
        by_root.setdefault(right_root, set()).add(conflict)
    for root, root_conflicts in by_root.items():
        devices_by_root[root].join_conflicts = tuple(sorted(root_conflicts, key=_conflict_sort_key))
    return tuple(sorted(all_conflicts, key=_conflict_sort_key))


def _apply_destinations(
    findings: list[Finding],
    observation: Observation,
    destinations: Destinations | None,
) -> list[Finding]:
    resolved: list[Finding] = []
    for finding in findings:
        if destinations is not None:
            action, link = destinations.resolve(finding.kind, observation)
        else:
            action, link = finding.action, safe_url(finding.link)
        if action != finding.action or link != finding.link:
            finding = replace(finding, link=link, action=action)
        resolved.append(finding)
    return resolved


def _filter_links(findings: list[Finding], destinations: Destinations | None) -> list[Finding]:
    """The one gate every link passes after the findings are gathered.

    Plain rule: when a reviewed-host list is set, no link of a finding
    leaves it - protection, OS support, and connector advisory links from
    the reviewed stores included.
    """
    allowed = destinations.allowed_hosts if destinations is not None else None
    gated: list[Finding] = []
    for finding in findings:
        link = safe_url(finding.link, allowed_hosts=allowed)
        action = finding.action if link is not None else None
        if link != finding.link or action != finding.action:
            finding = replace(finding, link=link, action=action)
        gated.append(finding)
    return gated


def _to_findings(
    raw: list[tuple[str, str, str, str | None]],
    *,
    stale: bool,
) -> list[Finding]:
    return [
        Finding(_SEVERITY_BY_NAME[severity], kind, summary, link, stale=stale)
        for severity, kind, summary, link in raw
    ]


def _device(
    group: list[Observation],
    by_source: dict[str, SourceRecord],
    now: datetime,
    *,
    join_keys: tuple[JoinKey, ...] = (),
    quarantined_macs: frozenset[str] = frozenset(),
    shared_machine_ids: frozenset[str] = frozenset(),
    lifecycle: OsLifecycleCatalog | None = None,
    catalog: ConnectorPolicyCatalog | None = None,
    destinations: Destinations | None = None,
    scans_by_digest: dict[str, list[tuple]] | None = None,
    rejected_digests: dict[str, str] | None = None,
    has_scan_source: bool = False,
    digest_cache: dict[str, tuple] | None = None,
) -> Device:
    ordered = group if len(group) == 1 else sorted(group, key=_observation_key)
    name = ordered[0].name.strip() or ordered[0].name
    personal = _is_personal(ordered)
    findings = []
    gaps = []
    for observation in ordered:
        record = by_source[observation.source]
        findings.extend(
            _apply_destinations(
                _findings(observation, record, now, personal),
                observation,
                destinations,
            )
        )
        gaps.extend(_gaps(observation, record))
    kinds = {o.kind for o in ordered}
    protection, alerts, missing = assess_protection(ordered, kinds, by_source, now)
    support, support_alerts, support_gaps = assess_support(
        ordered, kinds, by_source, now, lifecycle
    )
    findings.extend(_to_findings(alerts, stale=protection.stale))
    findings.extend(_to_findings(support_alerts, stale=support is not None and support.stale))
    gaps.extend(missing)
    gaps.extend(support_gaps)
    connector, connector_findings, connector_gaps = assess_connector(
        ordered, by_source, now, catalog
    )
    findings.extend(
        _to_findings(
            connector_findings,
            stale=connector is not None and connector.status == "stale",
        )
    )
    for gap in connector_gaps:
        if gap not in gaps:
            gaps.append(gap)
    appliance, app_findings, app_gaps = assess_appliance(ordered, by_source, now)
    findings.extend(_to_findings(app_findings, stale=appliance is not None and appliance.stale))
    vuln_scan, protection, vuln_findings, vuln_gaps = _workload_vulns(
        protection,
        ordered,
        kinds,
        scans_by_digest,
        rejected_digests,
        has_scan_source,
        digest_cache,
        now,
    )
    findings.extend(vuln_findings)
    findings = _filter_links(findings, destinations)
    for gap in app_gaps + vuln_gaps:
        if gap not in gaps:
            gaps.append(gap)
    gaps = _without_count_gaps(gaps, vuln_scan)
    if len(findings) > 1:
        findings.sort(key=_finding_key)
    return Device(
        name=name,
        kinds=kinds,
        observations=ordered,
        findings=findings,
        gaps=gaps,
        id=_device_id(ordered, quarantined_macs, shared_machine_ids),
        join_keys=join_keys,
        protection=protection,
        support=support,
        connector=connector,
        appliance=appliance,
        vulnerability_scan=vuln_scan,
    )


def device_status(device: Device) -> str:
    if len(device.kinds) == 1 and Kind.CLIENT in device.kinds:
        return "client"
    if device.findings:
        return "attention"
    return "unknown" if device.gaps else "healthy"


def _bucket(device: Device, view: View) -> list[Device]:
    status = device_status(device)
    if status == "client":
        return view.clients
    if status == "attention":
        return view.attention
    return view.unknown if status == "unknown" else view.healthy


def build(
    records: Iterable[SourceRecord],
    now: datetime,
    *,
    lifecycle: OsLifecycleCatalog | None = None,
    catalog: ConnectorPolicyCatalog | None = None,
    destinations: Destinations | None = None,
) -> View:
    records = list(records)
    by_source = {record.name: record for record in records}
    scans_by_digest, rejected_digests, has_scan_source = index_image_scans(records)
    digest_cache: dict[str, tuple] = {}
    observations = [
        o
        for record in records
        for o in record.observations
        if not (o.source == SCAN_SOURCE_NAME and o.image_scan is not None)
    ]
    view = View(attention=[], unknown=[], healthy=[], clients=[])
    join_result = _join(observations)
    devices_by_root: dict[int, Device] = {}
    for root, group in join_result.buckets.items():
        device = _device(
            group,
            by_source,
            now,
            join_keys=join_result.join_keys_by_root.get(root, ()),
            quarantined_macs=join_result.quarantined_macs,
            shared_machine_ids=join_result.shared_machine_ids,
            lifecycle=lifecycle,
            catalog=catalog,
            destinations=destinations,
            scans_by_digest=scans_by_digest,
            rejected_digests=rejected_digests,
            has_scan_source=has_scan_source,
            digest_cache=digest_cache,
        )
        devices_by_root[root] = device
        _bucket(device, view).append(device)
    view.conflicts = _attach_conflicts(join_result, devices_by_root)
    for bucket in (view.attention, view.unknown, view.healthy, view.clients):
        bucket.sort(key=lambda device: device.sort_key)
    return view
