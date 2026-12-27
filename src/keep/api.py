"""The JSON surface: the same readings the page shows, for agents.

Read-only. Unknown values stay null, never zero, and a failed source is
reported failed with its reason, never healthy.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from keep.appliances import ApplianceAssessment
from keep.collectors import parse
from keep.connectors import ConnectorAssessment, MatchedConnectorNotice
from keep.inventory import Device, Finding, JoinConflict, View
from keep.links import Destinations, reviewed_link, safe_url
from keep.model import Observation, SourceRecord, StoragePoolReading, VulnerabilityMatch
from keep.protection import ProtectionAssessment, SupportAssessment
from keep.security import (
    Breach,
    Control,
    CryptoAccount,
    DeviceReading,
    DeviceSecurity,
    Incident,
    NoticeEvidence,
    NoticeMatch,
    Person,
    Security,
)
from keep.vuln_matching import WorkloadScanAssessment

SEVERITY_NAMES = {1: "low", 2: "medium", 3: "high", 4: "critical"}
# Page order: what needs attention first, then what cannot be called, then
# what is healthy, then clients seen on the network only.
STATUS_ORDER = ("attention", "unknown", "healthy", "client")


def _when(moment: datetime | None) -> str | None:
    return moment.isoformat() if moment else None


def _reading(o: Observation, destinations: Destinations | None) -> dict[str, Any]:
    return {
        "source": o.source,
        "kind": o.kind.value,
        "name": o.name,
        "detail": o.detail,
        "observed_at": _when(o.observed_at),
        "online": o.online,
        "last_seen": _when(o.last_seen),
        "updates_critical": o.updates_critical,
        "updates_other": o.updates_other,
        "vulns_critical": o.vulns_critical,
        "vulns_other": o.vulns_other,
        "reboot_required": o.reboot_required,
        "firmware_pending": o.firmware_pending,
        "firmware_target": o.firmware_target,
        "image_digest": o.image_digest,
        "parent_ref": o.parent_ref,
        "parent_name": o.parent_name,
        # Same gate as the findings beside it: reviewed hosts only.
        "link": safe_url(
            o.link, allowed_hosts=destinations.allowed_hosts if destinations else None
        ),
    }


def _identifiers(device: Device) -> dict[str, list[str]]:
    raw_serials: list[str] = []
    machine_ids: set[str] = set()
    macs: set[str] = set()
    for observation in device.observations:
        if (serial := parse.serial(observation.serial)) is not None:
            raw_serials.append(serial)
        if (machine_id := parse.machine_id(observation.machine_id)) is not None:
            machine_ids.add(machine_id)
        for address in observation.macs:
            if (normalized := parse.mac(address)) is not None:
                macs.add(normalized)

    serials_by_key: dict[str, str] = {}
    for serial in sorted(raw_serials, key=lambda value: (value.casefold(), value)):
        serials_by_key.setdefault(serial.casefold(), serial)

    return {
        "serials": list(serials_by_key.values()),
        "machine_ids": sorted(machine_ids),
        "macs": sorted(macs),
    }


def _finding(f: Finding) -> dict[str, Any]:
    link = safe_url(f.link)
    result: dict[str, Any] = {
        "severity": SEVERITY_NAMES[int(f.severity)],
        "kind": f.kind,
        "summary": f.summary,
        "link": link,
    }
    if link is not None and f.action:
        result["action"] = f.action
    if f.kind in {"updates", "firmware"}:
        result.update(days_behind=f.days_behind, stale=f.stale)
    elif f.kind in {"os_support", "protection"}:
        result["stale"] = f.stale
    return result


def _connector_notice(
    notice: MatchedConnectorNotice, destinations: Destinations | None
) -> dict[str, Any]:
    return {
        "publisher": notice.publisher,
        "reference": notice.reference,
        "min_safe_version": notice.min_safe_version,
        "severity": notice.severity,
        "action": notice.action,
        "link": reviewed_link(notice.link, destinations),
    }


def _connector(
    assessment: ConnectorAssessment | None, destinations: Destinations | None
) -> dict[str, Any] | None:
    if assessment is None:
        return None
    return {
        "status": assessment.status,
        "product": assessment.product,
        "enrollment_ref": assessment.enrollment_ref,
        "installed_build": assessment.installed_build,
        "controller_release": assessment.controller_release,
        "latest_downloadable_build": assessment.latest_downloadable_build,
        "minimum_safe_build": assessment.minimum_safe_build,
        "report_source": assessment.report_source,
        "reported_at": _when(assessment.reported_at),
        "reason": assessment.reason,
        "advisories": [_connector_notice(item, destinations) for item in assessment.advisories],
    }


def _protection_assessment(assessment: ProtectionAssessment | None) -> dict[str, Any] | None:
    if assessment is None:
        return None
    return {
        "status": assessment.status,
        "source": assessment.source,
        "source_kind": assessment.source_kind,
        "os_family": assessment.os_family,
        "provider": assessment.provider,
        "assessed_at": _when(assessment.assessed_at),
        "last_scan_at": _when(assessment.last_scan_at),
        "stale": assessment.stale,
        "reason": assessment.reason,
    }


def _support_assessment(
    assessment: SupportAssessment | None, destinations: Destinations | None
) -> dict[str, Any] | None:
    if assessment is None:
        return None
    return {
        "status": assessment.status,
        "edition": assessment.edition,
        "release": assessment.release,
        "end_of_support_on": assessment.end_of_support_on,
        "published_on": assessment.published_on,
        "source": assessment.source,
        "stale": assessment.stale,
        "reason": assessment.reason,
        "link": reviewed_link(assessment.link, destinations),
    }


def _storage_pool(pool: StoragePoolReading) -> dict[str, Any]:
    return {"name": pool.name, "state": pool.state, "detail": pool.detail}


def _appliance_assessment(assessment: ApplianceAssessment | None) -> dict[str, Any] | None:
    if assessment is None:
        return None
    return {
        "role": assessment.role,
        "status": assessment.status,
        "firmware_current": assessment.firmware_current,
        "firmware_target": assessment.firmware_target,
        "pools": [_storage_pool(pool) for pool in assessment.pools],
        "reported_at": _when(assessment.reported_at),
        "expires_at": _when(assessment.expires_at),
        "source": assessment.source,
        "stale": assessment.stale,
        "reason": assessment.reason,
    }


def _vuln_match(match: VulnerabilityMatch, destinations: Destinations | None) -> dict[str, Any]:
    return {
        "advisory": match.advisory,
        "package": match.package,
        "installed": match.installed,
        "severity": match.severity,
        "fixed_version": match.fixed_version,
        "link": reviewed_link(match.link, destinations),
    }


def _vuln_scan(
    assessment: WorkloadScanAssessment | None, destinations: Destinations | None
) -> dict[str, Any] | None:
    if assessment is None:
        return None
    return {
        "status": assessment.status,
        "digest": assessment.digest,
        "scanner": assessment.scanner,
        "source": assessment.source,
        "scanned_at": _when(assessment.scanned_at),
        "feed_updated_at": _when(assessment.feed_updated_at),
        "stale": assessment.stale,
        "reason": assessment.reason,
        "matches": [_vuln_match(m, destinations) for m in assessment.matches],
    }


def _join_conflict(conflict: JoinConflict) -> dict[str, Any]:
    return {
        "key_kind": conflict.key_kind,
        "key_value": conflict.key_value,
        "reason": conflict.reason,
        "device_ids": list(conflict.device_ids),
        "device_names": list(conflict.device_names),
        "values": list(conflict.values),
    }


def _device(device: Device, status: str, destinations: Destinations | None) -> dict[str, Any]:
    return {
        "name": device.name,
        "status": status,
        "worst": SEVERITY_NAMES[int(device.worst)] if device.findings else None,
        "kinds": sorted(kind.value for kind in device.kinds),
        "sources": device.sources,
        "identifiers": _identifiers(device),
        "protection": _protection_assessment(device.protection),
        "support": _support_assessment(device.support, destinations),
        "connector": _connector(device.connector, destinations),
        "appliance": _appliance_assessment(device.appliance),
        "vulnerability_scan": _vuln_scan(device.vulnerability_scan, destinations),
        "join_conflicts": [_join_conflict(c) for c in device.join_conflicts],
        "findings": [_finding(f) for f in device.findings],
        "unknown": list(device.gaps),
        "readings": [_reading(o, destinations) for o in device.observations],
    }


def devices(view: View, destinations: Destinations | None = None) -> dict[str, Any]:
    buckets = {
        "attention": view.attention,
        "unknown": view.unknown,
        "healthy": view.healthy,
        "client": view.clients,
    }
    return {
        "devices": [
            _device(device, status, destinations)
            for status in STATUS_ORDER
            for device in buckets[status]
        ]
    }


def sources(records: list[SourceRecord]) -> dict[str, Any]:
    return {
        "sources": [
            {
                "name": r.name,
                "state": r.state.value,
                "reason": r.reason,
                "last_attempt": _when(r.last_attempt),
                "last_success": _when(r.last_success),
                # No successful read means the count is unknown, not zero.
                "records": len(r.observations) if r.last_success else None,
            }
            for r in records
        ]
    }


def _breach(b: Breach) -> dict[str, Any]:
    return {
        "count": b.count,
        "latest_breach_name": b.latest_breach_name,
        "latest_breach_on": b.latest_breach_on,
        "passwords_involved": b.passwords_involved,
        "checked_on": b.checked_on,
    }


def _control(c: Control) -> dict[str, Any]:
    return {
        "key": c.key,
        "label": c.label,
        "status": c.status,
        "checked_on": c.checked_on,
    }


def _security_reading(r: DeviceReading) -> dict[str, Any]:
    return {
        "source": r.source,
        "source_state": r.source_state.value,
        "kind": r.kind.value,
        "observed_at": _when(r.observed_at),
        "updates_critical": r.updates_critical,
        "updates_other": r.updates_other,
        "firmware_pending": r.firmware_pending,
    }


def _security_device(d: DeviceSecurity, destinations: Destinations | None) -> dict[str, Any]:
    return {
        "name": d.name,
        "readings": [_security_reading(r) for r in d.readings],
        "av_status": d.av_status,
        "os_support": d.os_support,
        "status": d.status,
        "worst": d.worst,
        "findings": [_finding(f) for f in d.findings],
        "unknown": list(d.unknown),
        "protection": _protection_assessment(d.protection),
        "support": _support_assessment(d.support, destinations),
    }


def _crypto_account(a: CryptoAccount) -> dict[str, Any]:
    return {
        "service": a.service,
        "controls": [_control(c) for c in a.controls],
    }


def _person(p: Person, destinations: Destinations | None) -> dict[str, Any]:
    return {
        "name": p.name,
        "breach": _breach(p.breach),
        "controls": [_control(c) for c in p.controls],
        "devices": [_security_device(d, destinations) for d in p.devices],
        "crypto_accounts": [_crypto_account(a) for a in p.crypto_accounts],
    }


def _incident(i: Incident) -> dict[str, Any]:
    return {
        "id": i.id,
        "kind": i.kind,
        "service": i.service,
        "title": i.title,
        "severity": i.severity,
        "action": i.action,
        "reported_on": i.reported_on,
        "state": i.state,
        "state_checked_on": i.state_checked_on,
        "affected_people": list(i.affected_people),
    }


def _notice_evidence(e: NoticeEvidence, destinations: Destinations | None) -> dict[str, Any]:
    return {
        "id": e.id,
        "publisher": e.publisher,
        "reference": e.reference,
        "min_safe_version": e.min_safe_version,
        "severity": e.severity,
        "action": e.action,
        "link": reviewed_link(e.link, destinations),
        "revised_on": e.revised_on,
        "comparison": e.comparison,
    }


def _notice_match(m: NoticeMatch, destinations: Destinations | None) -> dict[str, Any]:
    return {
        "product": m.product,
        "scheme": m.scheme,
        "installed": m.installed,
        "available": m.available,
        "version_checked_on": m.version_checked_on,
        "status": m.status,
        "floor": m.floor,
        "notices": [_notice_evidence(e, destinations) for e in m.evidence],
        "unknown": list(m.unknown),
    }


def security(data: Security, destinations: Destinations | None = None) -> dict[str, Any]:
    return {
        "configured": data.configured,
        "people": [_person(p, destinations) for p in data.people],
        "incidents": [_incident(i) for i in data.incidents],
        "notices": [_notice_match(m, destinations) for m in data.notices],
        "notices_table": data.notices_table,
    }
