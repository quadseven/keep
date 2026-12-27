"""Read operator-verified Security records from the household database."""

from __future__ import annotations

import sqlite3
from collections import defaultdict
from contextlib import closing
from dataclasses import dataclass, field
from datetime import datetime
from itertools import chain
from pathlib import Path

from keep import versions
from keep.collectors.parse import mac, text
from keep.connectors import ConnectorNotice, ConnectorPolicy, ConnectorPolicyCatalog
from keep.inventory import Device, Finding, View, build, device_status
from keep.model import Kind, Observation, SourceRecord, SourceState
from keep.protection import OsLifecycleCatalog, ProtectionAssessment, SupportAssessment

CONTROLS = (
    ("equifax_freeze", "Equifax credit freeze"),
    ("experian_freeze", "Experian credit freeze"),
    ("transunion_freeze", "TransUnion credit freeze"),
    ("irs_ip_pin", "IRS Identity Protection PIN"),
    ("ssa_lock", "SSA account lock"),
    ("e_verify_self_lock", "E-Verify Self Lock"),
    ("email_mfa", "Primary email passkey or 2FA"),
    ("watchtower_review", "Password manager Watchtower review"),
)


@dataclass(frozen=True)
class Breach:
    count: int | None
    latest_breach_name: str | None
    latest_breach_on: str | None
    passwords_involved: bool | None
    checked_on: str | None


@dataclass(frozen=True)
class Control:
    key: str
    label: str
    status: str = "unknown"
    checked_on: str | None = None


@dataclass(frozen=True)
class DeviceReading:
    source: str
    source_state: SourceState
    kind: Kind
    observed_at: datetime
    updates_critical: int | None
    updates_other: int | None
    firmware_pending: bool | None


@dataclass(frozen=True)
class DeviceSecurity:
    name: str
    readings: list[DeviceReading] = field(default_factory=list)
    av_status: str | None = None
    os_support: str | None = None
    status: str = "unknown"
    worst: str | None = None
    findings: list[Finding] = field(default_factory=list)
    unknown: list[str] = field(default_factory=list)
    protection: ProtectionAssessment | None = None
    support: SupportAssessment | None = None


@dataclass(frozen=True)
class CryptoAccount:
    service: str
    controls: list[Control]


@dataclass(frozen=True)
class Person:
    name: str
    breach: Breach
    controls: list[Control]
    devices: list[DeviceSecurity]
    crypto_accounts: list[CryptoAccount]


@dataclass(frozen=True)
class Incident:
    id: int
    kind: str
    service: str | None
    title: str
    severity: str
    action: str
    reported_on: str
    state: str
    state_checked_on: str
    affected_people: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class NoticeEvidence:
    id: int
    publisher: str
    reference: str
    min_safe_version: str
    severity: str
    action: str
    link: str | None
    revised_on: str
    # "older", "equal" or "newer" once the installed release compared with the
    # notice's minimum safe version. None when the comparison is impossible.
    comparison: str | None


@dataclass(frozen=True)
class NoticeMatch:
    product: str
    scheme: str
    installed: str | None
    available: str | None
    version_checked_on: str | None
    status: str
    # Highest applicable minimum safe version: the binding floor when affected,
    # the highest reviewed floor when safe, None when unknown.
    floor: str | None
    evidence: list[NoticeEvidence] = field(default_factory=list)
    unknown: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class Security:
    configured: bool
    people: list[Person] = field(default_factory=list)
    incidents: list[Incident] = field(default_factory=list)
    notices: list[NoticeMatch] = field(default_factory=list)
    # False when a configured file predates the notices tables: nothing about
    # notices is known, so no notice verdict may be shown for such a file.
    # Meaningful only while configured; the no-file case never reads one.
    notices_table: bool = True


type DeviceKey = tuple[str, str]
type DeviceIndex = dict[DeviceKey, tuple[int, Device]]


def _norm_ref(value: str) -> str | None:
    normalized = value.strip()
    if not normalized:
        return None
    if canonical_mac := mac(normalized):
        return canonical_mac
    return normalized.casefold()


def _device_key(source: str, ref: str) -> DeviceKey | None:
    norm_source = source.strip().casefold()
    norm_ref = _norm_ref(ref)
    if not norm_source or norm_ref is None:
        return None
    return norm_source, norm_ref


def _reading(observation: Observation, state: SourceState) -> DeviceReading:
    patches = state is SourceState.OK and observation.kind is Kind.COMPUTER
    firmware = state is SourceState.OK and observation.kind is Kind.NETWORK_DEVICE
    return DeviceReading(
        source=observation.source,
        source_state=state,
        kind=observation.kind,
        observed_at=observation.observed_at,
        updates_critical=observation.updates_critical if patches else None,
        updates_other=observation.updates_other if patches else None,
        firmware_pending=observation.firmware_pending if firmware else None,
    )


def index_devices(view: View) -> DeviceIndex:
    index: DeviceIndex = {}
    for rank, device in enumerate(chain(view.attention, view.unknown, view.healthy, view.clients)):
        for item in device.observations:
            if (key := _device_key(item.source, item.ref)) is not None:
                index.setdefault(key, (rank, device))
    return index


def _assessment_summary(assessment: ProtectionAssessment | SupportAssessment | None) -> str | None:
    if assessment is None or assessment.status == "unknown":
        return None
    return assessment.status


def _device_security(device: Device, states: dict[str, SourceState]) -> DeviceSecurity:
    return DeviceSecurity(
        name=device.name,
        readings=[_reading(item, states[item.source]) for item in device.observations],
        av_status=_assessment_summary(device.protection),
        os_support=_assessment_summary(device.support),
        status=device_status(device),
        worst=device.worst.name.lower() if device.findings else None,
        findings=list(device.findings),
        unknown=list(device.gaps),
        protection=device.protection,
        support=device.support,
    )


def _devices(
    owners: list[tuple[DeviceKey | None, str]],
    device_index: DeviceIndex,
    states: dict[str, SourceState],
) -> list[DeviceSecurity]:
    matched_by_rank: dict[int, Device] = {}
    seen: set[DeviceKey] = set()
    unmatched: list[DeviceSecurity] = []
    for key, label in owners:
        if key is None:
            unmatched.append(DeviceSecurity(label))
            continue
        if key in seen:
            continue
        seen.add(key)
        entry = device_index.get(key)
        if entry is not None:
            rank, device = entry
            matched_by_rank[rank] = device
        else:
            unmatched.append(DeviceSecurity(label))
    result = [_device_security(device, states) for _, device in sorted(matched_by_rank.items())]
    result.extend(unmatched)
    return result


def _person(
    row: sqlite3.Row,
    saved: dict[str, tuple[str, str | None]],
    devices: list[DeviceSecurity],
    crypto_accounts: list[CryptoAccount],
) -> Person:
    passwords = row["passwords_involved"]
    return Person(
        name=row["name"],
        breach=Breach(
            row["breach_count"],
            row["latest_breach_name"],
            row["latest_breach_on"],
            None if passwords is None else bool(passwords),
            row["breach_checked_on"],
        ),
        controls=[
            Control(key, label, *saved.get(key, ("unknown", None))) for key, label in CONTROLS
        ],
        devices=devices,
        crypto_accounts=crypto_accounts,
    )


def _crypto_accounts(db: sqlite3.Connection) -> dict[int, list[CryptoAccount]]:
    accounts = defaultdict(list)
    for row in db.execute("""
        SELECT c.person_id, s.name, c.mfa_status, c.mfa_checked_on,
               c.withdrawal_status, c.withdrawal_checked_on
        FROM crypto_accounts c
        JOIN service_accounts a USING (person_id, service_id)
        JOIN services s ON s.id = c.service_id
        ORDER BY s.name
    """):
        accounts[row["person_id"]].append(
            CryptoAccount(
                row["name"],
                [
                    Control("mfa", "Passkey or 2FA", row["mfa_status"], row["mfa_checked_on"]),
                    Control(
                        "withdrawal",
                        "Withdrawal controls",
                        row["withdrawal_status"],
                        row["withdrawal_checked_on"],
                    ),
                ],
            )
        )
    return accounts


def _incidents(db: sqlite3.Connection) -> list[Incident]:
    rows = db.execute("""
        SELECT i.id, i.kind, s.name AS service, i.title, i.severity, i.action,
               i.reported_on, i.state, i.state_checked_on, p.name AS affected
        FROM incidents i
        LEFT JOIN services s ON s.id = i.service_id
        LEFT JOIN service_accounts a ON i.kind = 'vendor' AND a.service_id = i.service_id
        JOIN people p ON p.id = coalesce(i.person_id, a.person_id)
        ORDER BY CASE i.state WHEN 'open' THEN 0 WHEN 'done' THEN 1 ELSE 2 END,
                 CASE i.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1
                                 WHEN 'medium' THEN 2 ELSE 3 END,
                 i.reported_on DESC, i.id DESC, p.id
    """)
    incidents: dict[int, Incident] = {}
    for row in rows:
        key = row["id"]
        if key not in incidents:
            details = dict(row)
            del details["affected"]
            incidents[key] = Incident(**details)
        incidents[key].affected_people.append(row["affected"])
    return list(incidents.values())


_NOTICES_UNMATCHED = "No reviewed notices for this product."
_STATUS_RANK = {"affected": 0, "unknown": 1, "safe": 2}
_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _highest_floor(scheme: str, floors: list[str]) -> str:
    highest = floors[0]
    for floor in floors[1:]:
        if versions.compare(scheme, floor, highest) == versions.NEWER:
            highest = floor
    return highest


def _notice_match(product: sqlite3.Row, notices: list[sqlite3.Row]) -> NoticeMatch:
    scheme = product["version_scheme"]
    installed = product["installed_version"]
    evidence: list[NoticeEvidence] = []
    unknown: list[str] = []
    for notice in notices:
        identity = f"{notice['publisher']} {notice['reference']}"
        if installed is None:
            comparison = None
            unknown.append(f"{identity}: no installed release recorded")
        else:
            order = versions.compare(scheme, installed, notice["min_safe_version"])
            comparison = versions.COMPARISON_LABELS.get(order)
            if comparison is None:
                unknown.append(
                    f"{identity}: installed release {installed} does not compare with minimum"
                    f" safe version {notice['min_safe_version']} under the {scheme} scheme"
                )
        evidence.append(
            NoticeEvidence(
                notice["id"],
                notice["publisher"],
                notice["reference"],
                notice["min_safe_version"],
                notice["severity"],
                notice["action"],
                notice["link"],
                notice["revised_on"],
                comparison,
            )
        )
    matched = [item for item in evidence if item.comparison == "older"]
    if matched:
        status = "affected"
        floor = _highest_floor(scheme, [item.min_safe_version for item in matched])
    elif unknown or not evidence:
        status = "unknown"
        floor = None
        if not evidence:
            unknown.append(_NOTICES_UNMATCHED)
    else:
        status = "safe"
        floor = _highest_floor(scheme, [item.min_safe_version for item in evidence])
    return NoticeMatch(
        product=product["name"],
        scheme=scheme,
        installed=installed,
        available=product["available_version"],
        version_checked_on=product["version_checked_on"],
        status=status,
        floor=floor,
        evidence=evidence,
        unknown=unknown,
    )


def _has_notices_tables(db: sqlite3.Connection) -> bool:
    """True only when both notices tables exist, so a half-applied upgrade
    reads the same as a file made before the notices work: no verdicts."""
    rows = db.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table'"
        " AND name IN ('products', 'product_notices')"
    )
    return {row["name"] for row in rows} == {"products", "product_notices"}


def _notice_matches(db: sqlite3.Connection) -> list[NoticeMatch]:
    by_product: dict[int, list[sqlite3.Row]] = defaultdict(list)
    for row in db.execute("""
        SELECT id, product_id, publisher, reference, min_safe_version, severity, action,
               link, revised_on
        FROM product_notices ORDER BY id
    """):
        by_product[row["product_id"]].append(row)

    def order(match: NoticeMatch) -> tuple[int, int, str]:
        binding = min(
            (
                _SEVERITY_RANK.get(item.severity, len(_SEVERITY_RANK))
                for item in match.evidence
                if item.comparison == "older"
            ),
            default=len(_SEVERITY_RANK),
        )
        return _STATUS_RANK[match.status], binding, match.product

    matches = [
        _notice_match(product, by_product.get(product["id"], []))
        for product in db.execute("""
            SELECT id, name, version_scheme, installed_version, available_version,
                   version_checked_on
            FROM products ORDER BY name
        """)
    ]
    matches.sort(key=order)
    return matches


def connector_policies(path: Path | None) -> ConnectorPolicyCatalog:
    """Connector release policies from the reviewed notices store.

    Every reviewed product with at least one notice becomes a policy keyed by
    its name; a managed connector looks its product up there. A file that
    predates the notices tables, or no file at all, yields an empty catalog:
    connectors then read unknown with their reason, never compatible.
    """
    if path is None:
        return ConnectorPolicyCatalog(())
    try:
        conn = sqlite3.connect(f"{path.absolute().as_uri()}?mode=ro", uri=True)
    except sqlite3.OperationalError:
        # No store on disk yet (first run before the init): no policies yet.
        return ConnectorPolicyCatalog(())
    with closing(conn) as db:
        db.row_factory = sqlite3.Row
        if not _has_notices_tables(db):
            return ConnectorPolicyCatalog(())
        by_product: dict[int, list[ConnectorNotice]] = defaultdict(list)
        for row in db.execute("""
            SELECT product_id, publisher, reference, min_safe_version, severity, action, link
            FROM product_notices ORDER BY id
        """):
            by_product[row["product_id"]].append(
                ConnectorNotice(
                    publisher=row["publisher"] or "",
                    reference=row["reference"] or "",
                    min_safe_version=row["min_safe_version"] or "",
                    severity=row["severity"] or "",
                    action=row["action"] or "",
                    link=text(row["link"]),
                )
            )
        policies = [
            ConnectorPolicy(
                product=product["name"],
                scheme=product["version_scheme"],
                notices=tuple(by_product.get(product["id"], ())),
            )
            for product in db.execute("SELECT id, name, version_scheme FROM products ORDER BY name")
            if by_product.get(product["id"])
        ]
        return ConnectorPolicyCatalog(policies)


def load(
    path: Path | None,
    records: list[SourceRecord],
    now: datetime,
    *,
    device_index: DeviceIndex | None = None,
    lifecycle: OsLifecycleCatalog | None = None,
) -> Security:
    if path is None:
        return Security(configured=False)

    states = {record.name: record.state for record in records}
    with closing(sqlite3.connect(f"{path.absolute().as_uri()}?mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN")
        saved: dict[int, dict[str, tuple[str, str | None]]] = {}
        for row in db.execute("SELECT person_id, control, status, checked_on FROM controls"):
            saved.setdefault(row["person_id"], {})[row["control"]] = (
                row["status"],
                row["checked_on"],
            )
        owners: dict[int, list[tuple[DeviceKey | None, str]]] = {}
        for row in db.execute("""
            SELECT person_id, source, source_ref, label FROM device_owners
            ORDER BY label, source, source_ref
        """):
            owners.setdefault(row["person_id"], []).append(
                (_device_key(row["source"], row["source_ref"]), row["label"])
            )
        if owners:
            index = (
                index_devices(build(records, now, lifecycle=lifecycle))
                if device_index is None
                else device_index
            )
        else:
            index = {}
        accounts = _crypto_accounts(db)
        people = [
            _person(
                row,
                saved.get(row["id"], {}),
                _devices(owners.get(row["id"], []), index, states),
                accounts.get(row["id"], []),
            )
            for row in db.execute("""
                SELECT id, name, breach_count, latest_breach_name, latest_breach_on,
                       passwords_involved, breach_checked_on FROM people ORDER BY id
            """)
        ]
        incidents = _incidents(db)
        # A file made before the notices work has no notices tables; it keeps
        # its people and incidents, and reports no notice verdict at all.
        notices_table = _has_notices_tables(db)
        notices = _notice_matches(db) if notices_table else []
    return Security(
        configured=True,
        people=people,
        incidents=incidents,
        notices=notices,
        notices_table=notices_table,
    )
