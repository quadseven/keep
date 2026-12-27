"""The first screen: what needs attention, worst first. Every value is escaped."""

from __future__ import annotations

import logging
import re
from collections.abc import Iterable
from datetime import UTC, date, datetime
from html import escape

from keep.appliances import ApplianceAssessment
from keep.inventory import (
    Device,
    Finding,
    JoinConflict,
    Severity,
    View,
    relative_age,
    unavailable_label,
)
from keep.links import safe_url
from keep.model import Kind, SourceFailure, SourceRecord, SourceState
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

SEVERITY_LABELS = {
    Severity.CRITICAL: "critical",
    Severity.HIGH: "high",
    Severity.MEDIUM: "medium",
    Severity.LOW: "low",
}
SEVERITY_BY_NAME = {label: level for level, label in SEVERITY_LABELS.items()}

CONTROL_STATUS_STYLES = {
    "in place": "state ok",
    "missing": "state bad",
    "unknown": "state wait",
    "not offered": "meta",
}

NOT_COLLECTED = (
    "Not collected yet: SSH hosts, image SBOM matching. "
    "A device here has been checked only for what its listed sources report."
)
MEMORY_NOTE = "Device readings live in memory, so a restart clears them."

CSS = """
:root{color-scheme:light dark;--bg:#f6f5f2;--panel:#fff;--ink:#1d1f21;--mute:#62676d;--line:#dfddd7;
--crit:#b3261e;--high:#b4530a;--med:#7a6200;--low:#3f6b8c;--ok:#2f6f46}
@media(prefers-color-scheme:dark){:root{--bg:#141517;--panel:#1c1e21;--ink:#e8e7e3;--mute:#9a9fa6;
--line:#2e3136;--crit:#ff8a80;--high:#ffb26b;--med:#e3cc6a;--low:#8fc1e3;--ok:#86d3a0}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:0.9375rem/1.45 system-ui,sans-serif}
.skip-link{position:absolute;left:-9999px;top:auto;width:1px;height:1px;overflow:hidden}
.skip-link:focus{position:fixed;left:12px;top:12px;width:auto;height:auto;overflow:visible;
padding:8px 12px;background:var(--panel);color:var(--ink);border:2px solid var(--ink);
border-radius:6px;font-weight:600;z-index:100}
header{max-width:880px;margin:0 auto;padding:16px 16px 0}
header nav{display:flex;gap:16px;padding-bottom:12px;border-bottom:1px solid var(--line)}
header nav a{text-decoration:none}
header nav a:hover,header nav a:focus-visible{text-decoration:underline}
header nav a[aria-current="page"]{font-weight:600;text-decoration:underline;text-underline-offset:4px}
main{max-width:880px;margin:0 auto;padding:20px 16px 48px}
h1{font-size:1.375rem;margin:0}h2{font-size:0.9375rem;margin:28px 0 8px}
.sub,.note{color:var(--mute);font-size:0.8125rem}.note{margin:8px 0 0}
.src{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:8px;margin:14px 0}
.src > div,.src > article,.dev{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:10px 12px}
.state{font-weight:600}.ok{color:var(--ok)}.bad{color:var(--crit)}.wait{color:var(--med)}
.locked{border:1px solid var(--crit);border-radius:8px;padding:12px;margin-top:14px;background:var(--panel)}
.dev{margin-bottom:8px}.top{display:flex;gap:8px;align-items:baseline;flex-wrap:wrap}
.name{margin:0;font-size:inherit;font-weight:600;overflow-wrap:anywhere}.meta{color:var(--mute);font-size:0.8125rem}
ul{margin:6px 0 0;padding:0;list-style:none}li{padding:2px 0}
li:has(> .pill){display:flex;align-items:baseline;gap:4px}
.pill{font-size:0.75rem;font-weight:600;min-width:4.5em;display:inline-block;flex-shrink:0}
.critical{color:var(--crit)}.high{color:var(--high)}.medium{color:var(--med)}.low{color:var(--low)}
details{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:6px 12px;margin-bottom:8px}
summary{cursor:pointer;font-weight:600;min-height:24px;padding:4px 0}a{color:inherit}
header nav a,p>a{display:inline-flex;align-items:center;min-height:24px;min-width:24px;padding:2px 0}
.dev li a,.filter-summary a{display:inline-block;min-height:24px;min-width:24px;padding:2px 0;overflow-wrap:anywhere}
a:focus-visible,summary:focus-visible,.filter button:focus-visible{outline:2px solid currentColor;outline-offset:2px;border-radius:3px}
.triage{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:10px 12px;margin-top:12px}
.triage-row,.sev-row{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
.sev-row{gap:12px;margin-top:8px;padding-top:8px;border-top:1px solid var(--line);font-size:0.8125rem}
.chip{border:1px solid var(--line);border-radius:6px;padding:4px 9px;font-size:0.8125rem;text-decoration:none;display:inline-flex;gap:6px;align-items:baseline}
a.chip:hover{border-color:var(--ink)}
.chip.mute{color:var(--mute)}
.sev{font-weight:600}
section[id],details[id]{scroll-margin-top:12px}
.filter{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-top:14px;background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:10px 12px}
.filter input,.filter select,.filter button{font:inherit;font-size:0.875rem;padding:6px 8px;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--ink)}
.filter input{flex:1 1 200px;min-width:0}
.filter button{cursor:pointer;font-weight:600;min-height:24px}
.filter-summary{display:flex;flex-wrap:wrap;gap:8px;justify-content:space-between;align-items:center;margin-top:8px;font-size:0.8125rem;color:var(--mute)}
@media(forced-colors:active){
.src > div,.src > article,.dev,details,.triage,.filter,.locked,.chip,.filter input,.filter select,.filter button{border:1px solid CanvasText}
a:focus-visible,summary:focus-visible,.filter button:focus-visible{outline:2px solid Highlight;outline-offset:2px}
.skip-link:focus{background:Canvas;color:CanvasText;border-color:Highlight}
a.chip:hover{border-color:Highlight}}
"""


logger = logging.getLogger(__name__)
_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_META_SEPARATOR = ' <span aria-hidden="true">|</span> '


def _age(moment: datetime | None, now: datetime) -> str:
    if moment is None:
        return "never"
    return relative_age(moment, now)


def _iso_datetime(moment: datetime) -> str:
    utc = moment.astimezone(UTC) if moment.tzinfo is not None else moment.replace(tzinfo=UTC)
    return utc.isoformat(timespec="seconds").replace("+00:00", "Z")


def _time_moment(moment: datetime | None, label: str) -> str:
    escaped = escape(label)
    if moment is None:
        return escaped
    return f'<time datetime="{escape(_iso_datetime(moment))}">{escaped}</time>'


def _time_age(moment: datetime | None, now: datetime) -> str:
    if moment is None:
        return "never"
    return _time_moment(moment, relative_age(moment, now))


def _is_iso_date(value: str) -> bool:
    if not _ISO_DATE_RE.match(value):
        return False
    try:
        date.fromisoformat(value)
    except ValueError:
        logger.warning("Ignoring invalid ISO date value %r when rendering <time>", value)
        return False
    return True


def _time_date(value: str | None) -> str:
    if value is None:
        return "Unknown"
    escaped = escape(value)
    if _is_iso_date(value):
        return f'<time datetime="{escaped}">{escaped}</time>'
    return escaped


def _join_meta(parts: Iterable[str]) -> str:
    return _META_SEPARATOR.join(part for part in parts if part)


def _source(record: SourceRecord, now: datetime) -> str:
    style = {SourceState.OK: "ok", SourceState.PENDING: "wait"}.get(record.state, "bad")
    devices = len(record.observations)
    parts = [
        '<article><div class="top">'
        f'<h3 class="name">{escape(record.name)}</h3> '
        f'<span class="state {style}">{escape(record.state.value)}</span></div>'
    ]
    if record.reason:
        parts.append(f'<div class="meta">{escape(record.reason)}</div>')
    if record.last_attempt and record.last_attempt != record.last_success:
        parts.append(f'<div class="meta">Last attempt {_time_age(record.last_attempt, now)}</div>')
    if record.last_success:
        parts.append(
            f'<div class="meta">{devices} records, read {_time_age(record.last_success, now)}</div>'
        )
    else:
        parts.append('<div class="meta">No successful read yet, so nothing is known here</div>')
    parts.append("</article>")
    return "".join(parts)


def _sources(records: list[SourceRecord], now: datetime) -> str:
    return (
        '<section class="src" aria-label="Sources">'
        + "".join(_source(r, now) for r in records)
        + "</section>"
    )


def _offline_last_seen_map(device: Device, now: datetime) -> dict[str, list[datetime]]:
    """Exact last-seen moments per offline summary text, in source order.

    Keyed by the summary alone: findings carry filtered links, so a link key
    could not always match, and a cross-link fallback would hand one reading's
    exact time to another. Findings render in the same source order the map
    was built in, so popping in order pairs each finding with its own reading.
    """
    seen: dict[str, list[datetime]] = {}
    for observation in device.observations:
        if observation.online is False and observation.last_seen is not None:
            summary = (
                f"{unavailable_label(observation.kind)}, "
                f"last seen {relative_age(observation.last_seen, now)}"
            )
            seen.setdefault(summary, []).append(observation.last_seen)
    return seen


def _finding_summary(finding: Finding, offline_seen: dict[str, list[datetime]]) -> str:
    marker = ", last seen "
    if finding.kind == "offline" and marker in finding.summary:
        prefix, _, age = finding.summary.partition(marker)
        matches = offline_seen.get(finding.summary)
        if matches:
            moment = matches.pop(0)
            return f"{prefix}{marker}{_time_moment(moment, age)}"
    return escape(finding.summary)


def _finding_link(finding: Finding, summary_html: str, device_name: str) -> str:
    url = safe_url(finding.link)
    if url is None:
        return summary_html
    clean_name = device_name.strip()
    if finding.action:
        aria_attr = (
            f' aria-label="{escape(f"{finding.action} for {clean_name}")}"' if clean_name else ""
        )
        action_link = (
            f'<a href="{escape(url)}" rel="noreferrer"{aria_attr}>{escape(finding.action)}</a>'
        )
        return f"<span>{summary_html} - {action_link}</span>"
    aria_attr = (
        f' aria-label="{escape(f"{finding.summary} for {clean_name}")}"' if clean_name else ""
    )
    return f'<a href="{escape(url)}" rel="noreferrer"{aria_attr}>{summary_html}</a>'


def _finding_row(
    finding: Finding,
    device_name: str,
    offline_seen: dict[str, list[datetime]] | None = None,
) -> str:
    label = SEVERITY_LABELS[finding.severity]
    summary = (
        _finding_summary(finding, offline_seen)
        if offline_seen is not None
        else escape(finding.summary)
    )
    if finding.days_behind is not None:
        unit = "day" if finding.days_behind == 1 else "days"
        summary += f" - {finding.days_behind} {unit} behind"
    if finding.stale:
        summary += " (stale)"
    summary = _finding_link(finding, summary, device_name)
    return f'<li><span class="pill {label}">{label}</span> {summary}</li>'


def _gap_row(gap: str) -> str:
    return f'<li class="meta">Unknown: {escape(gap)}</li>'


def _protection_detail(
    assessment: ProtectionAssessment | None, av_status: str | None, now: datetime
) -> str:
    status = av_status
    if status is None and assessment is not None and assessment.status != "unknown":
        status = assessment.status
    if status is None:
        return "Unknown"
    details: list[str] = []
    if assessment is not None:
        if assessment.provider:
            details.append(escape(assessment.provider))
        if assessment.assessed_at is not None:
            details.append(f"assessed {_time_age(assessment.assessed_at, now)}")
        if assessment.stale and assessment.reason:
            details.append(escape(assessment.reason))
    label = escape(status)
    return f"{label} ({', '.join(details)})" if details else label


def _support_detail(assessment: SupportAssessment | None, os_support: str | None) -> str:
    status = os_support
    if status is None and assessment is not None and assessment.status != "unknown":
        status = assessment.status
    if status is None:
        return "Unknown"
    details: list[str] = []
    if assessment is not None:
        edition_release = " ".join(
            part for part in (assessment.edition, assessment.release) if part
        )
        if edition_release:
            details.append(escape(edition_release))
        if assessment.end_of_support_on:
            prefix = "ended " if assessment.status == "unsupported" else "until "
            details.append(f"{prefix}{_time_date(assessment.end_of_support_on)}")
        if assessment.stale and assessment.reason:
            details.append(escape(assessment.reason))
    label = escape(status)
    return f"{label} ({', '.join(details)})" if details else label


def _assessment_rows(device: Device, now: datetime) -> list[str]:
    rows: list[str] = []
    if device.protection is not None and (
        device.protection.status not in {"unknown", "not required"}
        or device.protection.provider is not None
        or device.protection.assessed_at is not None
        or device.protection.os_family is not None
    ):
        rows.append(
            f'<li class="meta">Protection: {_protection_detail(device.protection, None, now)}</li>'
        )
    if device.support is not None and (
        device.support.status != "unknown"
        or device.support.edition is not None
        or device.support.release is not None
    ):
        rows.append(f'<li class="meta">OS support: {_support_detail(device.support, None)}</li>')
    return rows


def _connector_rows(device: Device, now: datetime) -> list[str]:
    """The connector judgment line, after the findings and before the gaps."""
    assessment = device.connector
    if assessment is None:
        return []
    parts = [f"status {escape(assessment.status)}"]
    if assessment.installed_build:
        parts.append(f"installed build {escape(assessment.installed_build)}")
    if assessment.minimum_safe_build:
        parts.append(f"floor {escape(assessment.minimum_safe_build)}")
    if assessment.controller_release:
        parts.append(f"controller release {escape(assessment.controller_release)}")
    if assessment.latest_downloadable_build:
        parts.append(f"latest downloadable {escape(assessment.latest_downloadable_build)}")
    report_bits = []
    if assessment.report_source:
        report_bits.append(escape(assessment.report_source))
    if assessment.reported_at is not None:
        report_bits.append(_time_age(assessment.reported_at, now))
    if report_bits:
        parts.append(f"report {' / '.join(report_bits)}")
    return [f'<li class="meta">Connector: {", ".join(parts)}</li>']


def _appliance_row(assessment: ApplianceAssessment, now: datetime) -> str:
    parts = [escape(assessment.role)]
    if assessment.firmware_current:
        fw = escape(assessment.firmware_current)
        if assessment.firmware_target and assessment.firmware_target != assessment.firmware_current:
            fw += f" -> {escape(assessment.firmware_target)}"
        parts.append(f"firmware {fw}")
    elif assessment.firmware_target:
        parts.append(f"firmware target {escape(assessment.firmware_target)}")
    if assessment.pools:
        pool_summary = ", ".join(f"{escape(p.name)}: {escape(p.state)}" for p in assessment.pools)
        parts.append(f"pools {pool_summary}")
    if assessment.reported_at is not None:
        parts.append(f"reported {_time_age(assessment.reported_at, now)}")
    if assessment.stale and assessment.reason:
        parts.append(escape(assessment.reason))
    return f'<li class="meta">Appliance: {", ".join(parts)}</li>'


def _conflict_row(conflict: JoinConflict) -> str:
    names = " / ".join(escape(name) for name in conflict.device_names)
    return (
        f'<li class="meta">Join conflict on {escape(conflict.key_kind)} '
        f"({escape(conflict.reason)} mismatch across {names})</li>"
    )


def _workload_rows(device: Device) -> list[str]:
    """Image digests and parent references, one row per reading that has one."""
    rows: list[str] = []
    for observation in device.observations:
        if observation.image_digest:
            rows.append(f"<li>Image digest: {escape(observation.image_digest)}</li>")
        if observation.parent_name or observation.parent_ref:
            parts = []
            if observation.parent_name:
                parts.append(escape(observation.parent_name))
            if observation.parent_ref:
                parts.append(f'<span class="meta">({escape(observation.parent_ref)})</span>')
            rows.append(f"<li>Parent: {' '.join(parts)}</li>")
    return rows


def _device(device: Device, now: datetime) -> str:
    kinds = ", ".join(sorted(kind.value for kind in device.kinds if kind is not Kind.CLIENT))
    meta = _join_meta(
        escape(part) for part in (kinds, device.detail, ", ".join(device.sources)) if part
    )
    offline_seen = _offline_last_seen_map(device, now)
    rows = [_finding_row(finding, device.name, offline_seen) for finding in device.findings]
    rows.extend(_assessment_rows(device, now))
    rows.extend(_connector_rows(device, now))
    if device.appliance is not None:
        rows.append(_appliance_row(device.appliance, now))
    rows.extend(_conflict_row(conflict) for conflict in device.join_conflicts)
    rows.extend(_gap_row(gap) for gap in device.gaps)
    rows.extend(_workload_rows(device))
    body = f'<ul role="list">{"".join(rows)}</ul>' if rows else ""
    return (
        f'<article class="dev"><div class="top"><h3 class="name">{escape(device.name)}</h3>'
        f'<span class="meta">{meta}</span></div>{body}</article>'
    )


def _folded(
    title: str,
    devices: list[Device],
    section_id: str,
    now: datetime,
    *,
    open_by_default: bool = False,
) -> str:
    if not devices:
        return ""
    open_attr = " open" if open_by_default else ""
    return (
        f'<details id="{escape(section_id)}"{open_attr}>'
        f"<summary>{escape(title)}: {len(devices)}</summary>"
        + "".join(_device(device, now) for device in devices)
        + "</details>"
    )


def _bucket_chip(label: str, count: int, section_id: str, *, always_link: bool = False) -> str:
    safe_label = escape(label)
    if always_link or count > 0:
        return f'<a class="chip" href="#{escape(section_id)}">{safe_label} <b>{count}</b></a>'
    return f'<span class="chip mute">{safe_label} <b>{count}</b></span>'


def _summary(view: View, failures: list[SourceFailure], known: bool) -> str:
    if not known:
        items = [
            '<span class="meta">No source has been read yet. '
            "Triage counts are unavailable until a source succeeds.</span>"
        ]
        if failures:
            items.append(
                f'<a class="chip bad" href="#failures">Failures <b>{len(failures)}</b></a>'
            )
        return (
            '<nav class="triage" aria-label="Triage summary">'
            f'<div class="triage-row">{"".join(items)}</div></nav>'
        )

    chips = [
        _bucket_chip("Needs attention", len(view.attention), "attention", always_link=True),
        _bucket_chip("Unknown", len(view.unknown), "unknown"),
        _bucket_chip("Healthy", len(view.healthy), "healthy"),
        _bucket_chip("Clients", len(view.clients), "clients"),
    ]
    if failures:
        chips.append(f'<a class="chip bad" href="#failures">Failures <b>{len(failures)}</b></a>')

    rows = [f'<div class="triage-row">{"".join(chips)}</div>']
    if view.attention:
        counts = {severity: 0 for severity in SEVERITY_LABELS}
        for device in view.attention:
            counts[device.worst] = counts.get(device.worst, 0) + 1
        severities = ['<span class="meta">Attention by severity:</span>']
        for severity in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW):
            label = SEVERITY_LABELS[severity]
            count = counts[severity]
            style = f"sev {label}" if count else "meta"
            severities.append(f'<span class="{style}">{label}: <b>{count}</b></span>')
        rows.append(f'<div class="sev-row">{"".join(severities)}</div>')

    return f'<nav class="triage" aria-label="Triage summary">{"".join(rows)}</nav>'


def _normalize_filters(
    query: str, severity: str, source: str
) -> tuple[str, Severity | None, str, str]:
    clean_query = query.strip()
    clean_severity_name = severity.strip().lower()
    target_severity = SEVERITY_BY_NAME.get(clean_severity_name)
    if target_severity is None:
        clean_severity_name = ""
    clean_source = source.strip()
    return clean_query, target_severity, clean_severity_name, clean_source


def _matches_query(device: Device, query: str) -> bool:
    needle = query.lower()
    haystacks = [device.name, *device.sources, *(f.summary for f in device.findings)]
    if device.detail:
        haystacks.append(device.detail)
    return any(needle in text.lower() for text in haystacks)


def _matches(device: Device, query: str, severity: Severity | None, source: str) -> bool:
    if severity is not None and not any(f.severity is severity for f in device.findings):
        return False
    if source and not any(s.lower() == source.lower() for s in device.sources):
        return False
    return not query or _matches_query(device, query)


def _filter_view(view: View, query: str, severity: Severity | None, source: str) -> View:
    return View(
        attention=[d for d in view.attention if _matches(d, query, severity, source)],
        unknown=[d for d in view.unknown if _matches(d, query, severity, source)],
        healthy=[d for d in view.healthy if _matches(d, query, severity, source)],
        clients=[d for d in view.clients if _matches(d, query, severity, source)],
    )


def _count(view: View) -> int:
    return len(view.attention) + len(view.unknown) + len(view.healthy) + len(view.clients)


def _severity_options(severity_name: str) -> str:
    options = ['<option value="">All severities</option>']
    for label in SEVERITY_LABELS.values():
        selected = " selected" if label == severity_name else ""
        options.append(f'<option value="{label}"{selected}>{label.capitalize()}</option>')
    return "".join(options)


def _source_options(records: list[SourceRecord], source: str) -> str:
    options = ['<option value="">All sources</option>']
    selected_source = source.lower()
    for raw_name in dict.fromkeys(record.name for record in records):
        selected = " selected" if selected_source and raw_name.lower() == selected_source else ""
        safe_name = escape(raw_name)
        options.append(f'<option value="{safe_name}"{selected}>{safe_name}</option>')
    return "".join(options)


def _filter_summary(query: str, severity_name: str, source: str, matched: int, total: int) -> str:
    terms = []
    if query:
        terms.append(f'q: "{escape(query)}"')
    if severity_name:
        terms.append(f"severity: {escape(severity_name)}")
    if source:
        terms.append(f"source: {escape(source)}")
    noun = "device" if total == 1 else "devices"
    detail = f" ({', '.join(terms)})" if terms else ""
    return (
        '<div class="filter-summary">'
        f'<span role="status">Showing {matched} of {total} {noun}{detail}</span>'
        '<a href="/">Clear filters</a>'
        "</div>"
    )


def _filter_bar(
    records: list[SourceRecord],
    query: str,
    severity_name: str,
    source: str,
    matched: int,
    total: int,
    active: bool,
) -> str:
    form = (
        '<form method="get" action="/" class="filter">'
        f'<input type="search" name="q" value="{escape(query)}" '
        'placeholder="Search devices, findings, sources" aria-label="Search devices">'
        f'<select name="severity" aria-label="Severity">{_severity_options(severity_name)}</select>'
        f'<select name="source" aria-label="Source">{_source_options(records, source)}</select>'
        '<button type="submit">Filter</button>'
        "</form>"
    )
    if not active:
        return form
    return form + _filter_summary(query, severity_name, source, matched, total)


def _header(current: str) -> str:
    links = (("/", "Devices"), ("/security", "Security"))
    items = "".join(
        f'<a href="{href}"' + (' aria-current="page"' if href == current else "") + f">{label}</a>"
        for href, label in links
    )
    return f'<header><nav aria-label="Primary">{items}</nav></header>'


def _shell(body: str, title: str = "Keep", header: str = "") -> str:
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>{escape(title)}</title><style>{CSS}</style></head><body>"
        '<a class="skip-link" href="#main-content">Skip to main content</a>'
        f'{header}<main id="main-content">{body}</main></body></html>'
    )


def _attention_section(
    shown: View, now: datetime, *, known: bool, active: bool, matched: int
) -> str:
    if shown.attention:
        return "".join(_device(device, now) for device in shown.attention)
    if not known:
        return (
            '<p class="sub" role="status">'
            "No source has been read yet, so this list says nothing.</p>"
        )
    if active:
        message = (
            "No devices match the current filters."
            if matched == 0
            else "No devices needing attention match the current filters."
        )
        return f'<p class="sub" role="status">{message}</p>'
    return '<p class="sub" role="status">Nothing flagged by the sources read so far.</p>'


def _failures_section(failures: list[SourceFailure], now: datetime) -> str:
    if not failures:
        return ""
    rows = "".join(
        f"<li>{_time_age(f.at, now)}: {escape(f.source)}, {escape(f.reason)}</li>"
        for f in reversed(failures[-20:])
    )
    return (
        f'<details id="failures"><summary>Recent source failures: {len(failures)}</summary>'
        f'<ul role="list">{rows}</ul></details>'
    )


def inventory_page(
    view: View,
    records: list[SourceRecord],
    failures: list[SourceFailure],
    identity: str,
    now: datetime,
    *,
    query: str = "",
    severity: str = "",
    source: str = "",
) -> str:
    known = any(record.last_success for record in records)
    clean_query, target_severity, severity_name, clean_source = _normalize_filters(
        query, severity, source
    )
    active = bool(clean_query or target_severity is not None or clean_source)
    total = _count(view)
    shown = _filter_view(view, clean_query, target_severity, clean_source) if active else view
    matched = _count(shown)
    parts = [
        "<h1>Keep</h1>",
        f'<div class="sub">Signed in as {escape(identity)}</div>',
        "<h2>Sources</h2>",
        _sources(records, now),
        _summary(shown, failures, known),
        _filter_bar(records, clean_query, severity_name, clean_source, matched, total, active),
        '<section id="attention"><h2>Needs attention, worst first</h2>'
        + _attention_section(shown, now, known=known, active=active, matched=matched)
        + "</section>",
        _folded(
            "Unknown, not enough data to call",
            shown.unknown,
            "unknown",
            now,
            open_by_default=active,
        ),
        _folded("Healthy", shown.healthy, "healthy", now, open_by_default=active),
        _folded(
            "Other network clients, seen on the network only",
            shown.clients,
            "clients",
            now,
            open_by_default=active,
        ),
        _failures_section(failures, now),
        f'<p class="note">{escape(NOT_COLLECTED)} {escape(MEMORY_NOTE)}</p>',
    ]
    return _shell("".join(parts), title="Devices - Keep", header=_header("/"))


def _known(value: str | int | bool | None) -> str:
    if value is None:
        return "Unknown"
    if isinstance(value, bool):
        return "Yes" if value else "No"
    return escape(str(value))


def _control(control: Control) -> str:
    style = CONTROL_STATUS_STYLES.get(control.status, "state wait")
    checked = (
        f"checked {_time_date(control.checked_on)}" if control.checked_on else "check date unknown"
    )
    return (
        f"<li>{escape(control.label)}: "
        f'<span class="{style}">{escape(control.status.capitalize())}</span> ({checked})</li>'
    )


def _device_reading(reading: DeviceReading, now: datetime) -> str:
    source = escape(reading.source)
    state = escape(reading.source_state.value)
    observed = _time_age(reading.observed_at, now)
    parts = [f'<li><span class="meta">{source} ({state}), read {observed}</span><ul role="list">']
    if reading.kind is Kind.COMPUTER:
        parts.extend(
            (
                f"<li>Critical patches pending: {_known(reading.updates_critical)}</li>",
                f"<li>Other patches pending: {_known(reading.updates_other)}</li>",
            )
        )
    elif reading.kind is Kind.NETWORK_DEVICE:
        parts.append(f"<li>Firmware update pending: {_known(reading.firmware_pending)}</li>")
    else:
        parts.append("<li>Patch status: Unknown</li>")
    return "".join(parts) + "</ul></li>"


def _device_security(device: DeviceSecurity, now: datetime) -> str:
    findings = "".join(_finding_row(finding, device.name) for finding in device.findings)
    readings = "".join(_device_reading(reading, now) for reading in device.readings)
    gaps = "".join(_gap_row(gap) for gap in device.unknown)
    antivirus = _protection_detail(device.protection, device.av_status, now)
    os_support = _support_detail(device.support, device.os_support)
    return (
        f'<li><div class="top"><h4 class="name">{escape(device.name)}</h4>'
        f'<span class="meta">{escape(device.status)}</span></div><ul role="list">'
        f"{findings}"
        f"{readings or '<li>No device reading available.</li>'}"
        f"{gaps}"
        f"<li>Antivirus: {antivirus}</li>"
        f"<li>OS support: {os_support}</li></ul></li>"
    )


def _crypto_account(account: CryptoAccount) -> str:
    controls = "".join(_control(control) for control in account.controls)
    return (
        f'<li><h4 class="name">{escape(account.service)}</h4><ul role="list">{controls}</ul></li>'
    )


def _latest_breach(breach: Breach) -> str:
    if breach.count == 0:
        return "None reported"
    if breach.latest_breach_name and breach.latest_breach_on:
        return f"{escape(breach.latest_breach_name)} ({_time_date(breach.latest_breach_on)})"
    if breach.latest_breach_name:
        return escape(breach.latest_breach_name)
    if breach.latest_breach_on:
        return _time_date(breach.latest_breach_on)
    return "Unknown"


def _posture(person: Person, now: datetime) -> str:
    breach = person.breach
    latest = _latest_breach(breach)
    last_checked = _time_date(breach.checked_on) if breach.checked_on else "Unknown"
    controls = "".join(_control(control) for control in person.controls)
    devices = "".join(_device_security(device, now) for device in person.devices)
    accounts = "".join(_crypto_account(account) for account in person.crypto_accounts)
    return (
        f'<article class="dev"><h2>{escape(person.name)}</h2>'
        '<h3>Breach exposure</h3><ul role="list">'
        f"<li>Breach count: {_known(breach.count)}</li>"
        f"<li>Most recent breach: {latest}</li>"
        f"<li>Passwords involved: {_known(breach.passwords_involved)}</li>"
        f"<li>Last checked: {last_checked}</li></ul>"
        f'<h3>Protective controls</h3><ul role="list">{controls}</ul>'
        "<h3>Device security, worst first</h3>"
        + (
            f'<ul role="list">{devices}</ul>'
            if devices
            else '<p class="sub">No devices linked.</p>'
        )
        + "<h3>Custodial crypto account protections</h3>"
        + (
            f'<ul role="list">{accounts}</ul>'
            if accounts
            else '<p class="sub">No custodial accounts recorded.</p>'
        )
        + "</article>"
    )


def _incident(incident: Incident) -> str:
    severity = escape(incident.severity)
    affected = ", ".join(escape(name) for name in incident.affected_people)
    kind = "Breach notice" if incident.kind == "breach" else "Vendor incident"
    meta_parts = [kind]
    if incident.service:
        meta_parts.append(escape(incident.service))
    meta_parts.append(f"Reported {_time_date(incident.reported_on)}")
    return (
        '<article class="dev"><div class="top">'
        f'<span class="pill {severity}">{severity}</span> '
        f'<h3 class="name">{escape(incident.title)}</h3></div>'
        f'<div class="meta">{_join_meta(meta_parts)}</div>'
        f'<ul role="list"><li>Affected: {affected}</li><li>Action: {escape(incident.action)}</li>'
        f"<li>State: {escape(incident.state.capitalize())} "
        f"(checked {_time_date(incident.state_checked_on)})</li></ul></article>"
    )


def _folded_incidents(title: str, incidents: list[Incident]) -> str:
    if not incidents:
        return ""
    return (
        f"<details><summary>{escape(title)}: {len(incidents)}</summary>"
        + "".join(_incident(incident) for incident in incidents)
        + "</details>"
    )


_NOTICE_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
_COMPARISON_TEXT = {
    "older": "is older than",
    "equal": "meets",
    "newer": "is newer than",
}


def _binding_severity(match: NoticeMatch) -> str:
    matched = [item for item in match.evidence if item.comparison == "older"]
    return min(
        matched,
        key=lambda item: _NOTICE_SEVERITY_RANK.get(item.severity, len(_NOTICE_SEVERITY_RANK)),
    ).severity


def _notice_anchor(evidence: NoticeEvidence) -> str:
    label = f"{escape(evidence.publisher)} {escape(evidence.reference)}"
    if evidence.link and evidence.link.startswith("https://"):
        return f'<a href="{escape(evidence.link)}" rel="noreferrer">{label}</a>'
    return label


def _notice_evidence_row(evidence: NoticeEvidence, installed: str | None) -> str:
    head = f"{_notice_anchor(evidence)} (revised {_time_date(evidence.revised_on)})"
    if evidence.comparison and installed is not None:
        body = (
            f": installed {escape(installed)} {_COMPARISON_TEXT[evidence.comparison]} "
            f"minimum safe version {escape(evidence.min_safe_version)}, "
            f"severity {escape(evidence.severity)}. Action: {escape(evidence.action)}"
        )
    else:
        body = f": severity {escape(evidence.severity)}. Action: {escape(evidence.action)}"
    return f"<li>{head}{body}</li>"


def _notice_card(match: NoticeMatch) -> str:
    meta = [f"Scheme {escape(match.scheme)}"]
    if match.installed is not None:
        installed = f"Installed {escape(match.installed)}"
        if match.version_checked_on:
            installed += f" (checked {_time_date(match.version_checked_on)})"
        meta.append(installed)
    if match.available is not None:
        meta.append(f"Available {escape(match.available)}")
    if match.status == "affected":
        severity = _binding_severity(match)
        badge = f'<span class="pill {escape(severity)}">{escape(severity)}</span>'
        rows = [
            f"<li>Minimum safe version: {escape(match.floor)} "
            f"(installed {escape(match.installed or '')} is older)</li>"
        ]
    elif match.status == "safe":
        badge = '<span class="state ok">Safe</span>'
        rows = [f"<li>Meets minimum safe version: {escape(match.floor)} (highest applicable)</li>"]
    else:
        badge = '<span class="state wait">Unknown</span>'
        rows = []
    rows.extend(_notice_evidence_row(item, match.installed) for item in match.evidence)
    rows.extend(f'<li class="meta">Unknown: {escape(gap)}</li>' for gap in match.unknown)
    return (
        '<article class="dev"><div class="top">'
        f'{badge} <h3 class="name">{escape(match.product)}</h3></div>'
        f'<div class="meta">{_join_meta(meta)}</div>'
        f'<ul role="list">{"".join(rows)}</ul></article>'
    )


def _security_summary(data: Security, open_incidents: int) -> str:
    all_controls = [
        control
        for person in data.people
        for control in (
            *person.controls,
            *(item for account in person.crypto_accounts for item in account.controls),
        )
    ]
    missing_controls = sum(1 for control in all_controls if control.status == "missing")
    unknown_controls = sum(1 for control in all_controls if control.status == "unknown")
    if data.notices_table:
        affected_products = sum(1 for match in data.notices if match.status == "affected")
        affected = (
            "Affected products",
            affected_products,
            "bad" if affected_products else "ok",
        )
    else:
        # No notices tables: the count is unknown, never a claimed zero.
        affected = ("Affected products", "Unknown", "wait")
    items = (
        affected,
        ("Open incidents", open_incidents, "bad" if open_incidents else "ok"),
        ("Missing controls", missing_controls, "bad" if missing_controls else "ok"),
        ("Unknown controls", unknown_controls, "wait" if unknown_controls else "ok"),
    )
    cards = "".join(
        f'<div><b>{label}</b> <span class="state {style}">{count}</span></div>'
        for label, count, style in items
    )
    return f'<section class="src" aria-label="Security triage summary">{cards}</section>'


def security_page(data: Security | None, now: datetime) -> str:
    nav = _header("/security")
    heading = "<h1>Security</h1>"
    if data is None:
        return _shell(
            heading + '<p class="locked" role="alert">Security database unavailable.</p>',
            title="Security unavailable - Keep",
            header=nav,
        )
    if not data.configured:
        return _shell(
            heading + '<p class="sub" role="status">Security database is not configured.</p>',
            title="Security - Keep",
            header=nav,
        )
    open_incidents = [incident for incident in data.incidents if incident.state == "open"]
    closed_incidents = [incident for incident in data.incidents if incident.state != "open"]
    summary = _security_summary(data, len(open_incidents))
    people = "".join(_posture(person, now) for person in data.people)
    if data.notices_table:
        notice_cards = "".join(_notice_card(match) for match in data.notices)
        notices = notice_cards or '<p class="sub" role="status">No product notices recorded.</p>'
    else:
        notices = (
            '<p class="sub" role="status">The security file has no product notices table yet.</p>'
        )
    if not data.incidents:
        feed = '<p class="sub" role="status">No matched incidents recorded.</p>'
    else:
        open_html = (
            "".join(_incident(incident) for incident in open_incidents)
            or '<p class="sub" role="status">No open incidents.</p>'
        )
        feed = open_html + _folded_incidents("Resolved and dismissed incidents", closed_incidents)
    return _shell(
        heading
        + summary
        + (people or '<p class="sub" role="status">No people recorded.</p>')
        + "<h2>Product notices</h2>"
        + notices
        + "<h2>Incident feed</h2>"
        + feed,
        title="Security - Keep",
        header=nav,
    )


def locked_page(reason: str, missing: list[str], records: list[SourceRecord], now: datetime) -> str:
    """Shown to anyone refused. Source health only, never a device."""
    if missing:
        title = "Sign-in not configured - Keep"
        message = "Sign-in is not set up, so no device data is shown. Missing: " + ", ".join(
            missing
        )
    else:
        title = "Access denied - Keep"
        message = f"This identity is not allowed to see device data ({reason})."
    return _shell(
        "<h1>Keep</h1>"
        f'<div class="locked" role="alert">{escape(message)}</div>'
        "<h2>Sources</h2>" + _sources(records, now),
        title=title,
    )
