"""Turns observations into devices and findings.

Records join by serial, then machine ID, then MAC. A hostname is only a label.
A device is healthy only when every signal it should have was read
successfully; anything less lands in the unknown bucket.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import IntEnum

from keep.collectors.parse import mac
from keep.model import Kind, Observation, SourceRecord, SourceState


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


@dataclass
class Device:
    """Aggregated device built from joined observations.

    ``findings`` is expected to be sorted descending by ``Finding.severity``
    (as produced by ``_device``), so ``worst`` reads ``findings[0]`` in O(1).
    """

    name: str
    kinds: set[Kind]
    observations: list[Observation]
    findings: list[Finding] = field(default_factory=list)
    gaps: list[str] = field(default_factory=list)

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


class _Groups:
    """Union-find enforcing join-key precedence: serial > machine_id > mac."""

    def __init__(self, serials: list[str | None], machine_ids: list[str | None]):
        self.parent = list(range(len(serials)))
        self.serials: list[str | None] = list(serials)
        self.machine_ids: list[_MachineIds] = list(machine_ids)

    def find(self, index: int) -> int:
        while self.parent[index] != index:
            self.parent[index] = self.parent[self.parent[index]]
            index = self.parent[index]
        return index

    def union(self, left: int, right: int, *, check_machine_id: bool = True) -> None:
        a, b = self.find(left), self.find(right)
        if a == b:
            return
        sa, sb = self.serials[a], self.serials[b]
        if sa is not None and sb is not None and sa != sb:
            return
        if check_machine_id and _machine_id_conflicts(self.machine_ids[a], self.machine_ids[b]):
            return
        self.parent[b] = a
        if sa is None and sb is not None:
            self.serials[a] = sb
        self.machine_ids[a] = _merge_machine_ids(self.machine_ids[a], self.machine_ids[b])


def _join_single_key(keys: list[str | None], groups: _Groups, *, check_machine_id: bool) -> None:
    first_seen: dict[str, int] = {}
    for index, key in enumerate(keys):
        if key is None:
            continue
        prev = first_seen.get(key)
        if prev is None:
            first_seen[key] = index
        else:
            groups.union(prev, index, check_machine_id=check_machine_id)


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


def _quarantined_macs(obs_macs: list[list[str]], groups: _Groups) -> set[str]:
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
    return {key for key, roots in roots_by_mac.items() if _mac_conflicts(roots, groups)}


def _join_macs(observations: list[Observation], groups: _Groups) -> None:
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
                groups.union(prev, index)


def _join(observations: list[Observation]) -> list[list[Observation]]:
    ordered = sorted(observations, key=_observation_key)
    serials = [_norm_key(o.serial) for o in ordered]
    machine_ids = [_norm_key(o.machine_id) for o in ordered]
    groups = _Groups(serials, machine_ids)
    _join_single_key(serials, groups, check_machine_id=False)
    _join_single_key(machine_ids, groups, check_machine_id=True)
    _join_macs(ordered, groups)
    joined: dict[int, list[Observation]] = {}
    for index, observation in enumerate(ordered):
        root = groups.find(index)
        bucket = joined.get(root)
        if bucket is None:
            joined[root] = [observation]
        else:
            bucket.append(observation)
    return list(joined.values())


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


def _findings(observation: Observation, now: datetime) -> list[Finding]:
    o = observation
    found: list[Finding] = []
    if o.vulns_critical:
        found.append(
            Finding(
                Severity.CRITICAL,
                "vulnerability",
                f"{o.vulns_critical} critical vulnerabilities",
                o.link,
            )
        )
    if o.vulns_other:
        found.append(
            Finding(
                Severity.MEDIUM, "vulnerability", f"{o.vulns_other} other vulnerabilities", o.link
            )
        )
    if o.online is False:
        when = f", last seen {relative_age(o.last_seen, now)}" if o.last_seen else ""
        found.append(Finding(Severity.HIGH, "offline", f"Offline{when}", o.link))
    if o.updates_critical:
        found.append(
            Finding(
                Severity.HIGH, "updates", f"{o.updates_critical} critical updates missing", o.link
            )
        )
    if o.updates_other:
        found.append(
            Finding(Severity.MEDIUM, "updates", f"{o.updates_other} other updates missing", o.link)
        )
    if o.firmware_pending:
        target = f": {o.firmware_target}" if o.firmware_target else ""
        found.append(
            Finding(Severity.MEDIUM, "firmware", f"Firmware update available{target}", o.link)
        )
    if o.reboot_required:
        found.append(Finding(Severity.LOW, "reboot", "Reboot required", o.link))
    return found


def _gaps(observation: Observation, record: SourceRecord) -> list[str]:
    o = observation
    gaps: list[str] = []
    if record.state is not SourceState.OK:
        gaps.append(f"{o.source} reading is stale: {record.reason or 'not read'}")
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
    return gaps


_KIND_PRIORITY = {
    Kind.COMPUTER: 0,
    Kind.NETWORK_DEVICE: 1,
    Kind.CLIENT: 2,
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


def _finding_key(finding: Finding) -> tuple[int, str, str, str]:
    return (-int(finding.severity), finding.kind, finding.summary, finding.link or "")


def _device(group: list[Observation], by_source: dict[str, SourceRecord], now: datetime) -> Device:
    if len(group) == 1:
        observation = group[0]
        findings = _findings(observation, now)
        if len(findings) > 1:
            findings.sort(key=_finding_key)
        return Device(
            name=observation.name.strip() or observation.name,
            kinds={observation.kind},
            observations=group,
            findings=findings,
            gaps=_gaps(observation, by_source[observation.source]),
        )
    ordered = sorted(group, key=_observation_key)
    name = ordered[0].name.strip() or ordered[0].name
    findings = []
    gaps: list[str] = []
    for observation in ordered:
        findings.extend(_findings(observation, now))
        gaps.extend(_gaps(observation, by_source[observation.source]))
    if len(findings) > 1:
        findings.sort(key=_finding_key)
    return Device(
        name=name,
        kinds={o.kind for o in ordered},
        observations=ordered,
        findings=findings,
        gaps=gaps,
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


def build(records: Iterable[SourceRecord], now: datetime) -> View:
    records = list(records)
    by_source = {record.name: record for record in records}
    observations = [o for record in records for o in record.observations]
    view = View(attention=[], unknown=[], healthy=[], clients=[])
    for group in _join(observations):
        device = _device(group, by_source, now)
        _bucket(device, view).append(device)
    for bucket in (view.attention, view.unknown, view.healthy, view.clients):
        bucket.sort(key=lambda device: device.sort_key)
    return view
