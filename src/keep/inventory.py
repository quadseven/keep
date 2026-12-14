"""Turns observations into devices and findings.

Records join by serial, then machine ID, then MAC. A hostname is only a label.
A device is healthy only when every signal it should have was read
successfully; anything less lands in the unknown bucket.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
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
    name: str
    kinds: set[Kind]
    observations: list[Observation]
    findings: list[Finding] = field(default_factory=list)
    gaps: list[str] = field(default_factory=list)

    @property
    def worst(self) -> Severity:
        return max((finding.severity for finding in self.findings), default=Severity.LOW)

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
        vulns = sum(o.vulns_critical or 0 for o in self.observations)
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


def _conflicts(left: set[str], right: set[str]) -> bool:
    return bool(left and right and left.isdisjoint(right))


class _Groups:
    """Union-find enforcing join-key precedence: serial > machine_id > mac."""

    def __init__(self, observations: list[Observation]):
        self.parent = list(range(len(observations)))
        self.serials = [{k} if (k := _norm_key(o.serial)) else set() for o in observations]
        self.machine_ids = [{k} if (k := _norm_key(o.machine_id)) else set() for o in observations]

    def find(self, index: int) -> int:
        while self.parent[index] != index:
            self.parent[index] = self.parent[self.parent[index]]
            index = self.parent[index]
        return index

    def union(self, left: int, right: int, *, check_machine_id: bool = True) -> None:
        a, b = self.find(left), self.find(right)
        if a == b:
            return
        if _conflicts(self.serials[a], self.serials[b]):
            return
        if check_machine_id and _conflicts(self.machine_ids[a], self.machine_ids[b]):
            return
        self.parent[b] = a
        self.serials[a] |= self.serials[b]
        self.machine_ids[a] |= self.machine_ids[b]


def _serial_keys(observation: Observation) -> tuple[str, ...]:
    key = _norm_key(observation.serial)
    return (key,) if key else ()


def _machine_id_keys(observation: Observation) -> tuple[str, ...]:
    key = _norm_key(observation.machine_id)
    return (key,) if key else ()


def _union_by_key(
    observations: list[Observation],
    groups: _Groups,
    keys_of: Callable[[Observation], Iterable[str]],
    *,
    check_machine_id: bool = True,
) -> None:
    first_seen: dict[str, int] = {}
    for index, observation in enumerate(observations):
        for key in keys_of(observation):
            groups.union(
                first_seen.setdefault(key, index),
                index,
                check_machine_id=check_machine_id,
            )


def _mac_conflicts(roots: set[int], groups: _Groups) -> bool:
    if len(roots) < 2:
        return False
    serial_roots = sum(1 for root in roots if groups.serials[root])
    machine_roots = sum(1 for root in roots if groups.machine_ids[root])
    return serial_roots >= 2 or machine_roots >= 2


def _quarantined_macs(observations: list[Observation], groups: _Groups) -> set[str]:
    roots_by_mac: dict[str, set[int]] = {}
    for index, observation in enumerate(observations):
        root = groups.find(index)
        for raw in observation.macs:
            if key := mac(raw):
                roots_by_mac.setdefault(key, set()).add(root)
    return {key for key, roots in roots_by_mac.items() if _mac_conflicts(roots, groups)}


def _union_macs(
    observations: list[Observation],
    groups: _Groups,
    quarantined: set[str],
) -> None:
    first_seen: dict[str, int] = {}
    for index, observation in enumerate(observations):
        for raw in observation.macs:
            key = mac(raw)
            if key and key not in quarantined:
                groups.union(
                    first_seen.setdefault(key, index),
                    index,
                    check_machine_id=True,
                )


def _join(observations: list[Observation]) -> list[list[Observation]]:
    ordered = sorted(observations, key=_observation_key)
    groups = _Groups(ordered)
    _union_by_key(ordered, groups, _serial_keys, check_machine_id=False)
    _union_by_key(ordered, groups, _machine_id_keys, check_machine_id=True)
    quarantined = _quarantined_macs(ordered, groups)
    _union_macs(ordered, groups, quarantined)
    joined: dict[int, list[Observation]] = {}
    for index, observation in enumerate(ordered):
        joined.setdefault(groups.find(index), []).append(observation)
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
    ordered = sorted(group, key=_observation_key)
    name = ordered[0].name.strip() or ordered[0].name
    device = Device(name=name, kinds={o.kind for o in ordered}, observations=ordered)
    for observation in ordered:
        device.findings.extend(_findings(observation, now))
        device.gaps.extend(_gaps(observation, by_source[observation.source]))
    device.findings.sort(key=_finding_key)
    return device


def device_status(device: Device) -> str:
    if device.kinds == {Kind.CLIENT}:
        return "client"
    if device.findings:
        return "attention"
    return "unknown" if device.gaps else "healthy"


def _bucket(device: Device, view: View) -> list[Device]:
    return {
        "client": view.clients,
        "attention": view.attention,
        "unknown": view.unknown,
        "healthy": view.healthy,
    }[device_status(device)]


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
