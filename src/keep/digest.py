"""Daily change digest and critical vulnerability email delivery.

The digest consumes the inventory view and never re-derives findings from
raw readings: a finding is confirmed only when the view itself says so
(``stale`` false, which every finding carries from its source read's state).
One episode counter per (device, finding kind) keeps new and worsened items
appearing once, and one bounded delivery record per channel and UTC day
keeps retries and races honest.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import sqlite3
import sys
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, replace
from datetime import UTC, date, datetime, timedelta
from itertools import chain
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import psycopg

from keep.connectors import ConnectorPolicyCatalog
from keep.digest_store import (
    DEFAULT_LEASE_SECONDS,
    DEFAULT_MAX_ATTEMPTS,
    ClaimOutcome,
    DeliveryRecord,
    DeliveryState,
    DigestStore,
    FindingState,
    decode_items,
    encode_items,
)
from keep.inventory import Finding, Severity, build
from keep.links import Destinations
from keep.model import SourceError, SourceRecord, SourceState
from keep.net import fetch_json, url_refusal
from keep.protection import OsLifecycleCatalog
from keep.security import connector_policies
from keep.storage import ReadingStore

log = logging.getLogger("keep.digest")

SEVERITY_NAMES = {
    Severity.LOW: "low",
    Severity.MEDIUM: "medium",
    Severity.HIGH: "high",
    Severity.CRITICAL: "critical",
}
SEVERITY_BY_NAME = {label: level for level, label in SEVERITY_NAMES.items()}

DIGEST_SOURCES = (
    "Action1",
    "UniFi",
    "Proxmox",
    "Tailscale",
    "Kubernetes",
    "Beszel",
    "ImageScan",
    "LocalProtection",
    "ConnectorInventory",
    "ApplianceReport",
)

_ACTIONS = {
    ("vulnerability", Severity.CRITICAL): "Review critical vulnerability",
    ("vulnerability", Severity.MEDIUM): "Review vulnerability",
    ("updates", Severity.HIGH): "Install critical updates",
    ("updates", Severity.MEDIUM): "Install pending updates",
    ("firmware", Severity.MEDIUM): "Apply firmware update",
    ("offline", Severity.HIGH): "Check offline device",
    ("offline", Severity.LOW): "None yet, it may be switched off",
    ("reboot", Severity.LOW): "Schedule reboot",
}
_ACTION_FALLBACK = "Review finding"
MAX_TEXT_LENGTH = 100
MAX_SUMMARY_LENGTH = 200
DISCORD_CONTENT_LIMIT = 2000
# The colon too: without it an address in a name is no link.
_DISCORD_MARKS = re.compile(r"[\\`*_~|\[\]<>:]")
# One daily cycle of slack: a source whose last attempt is older has stopped.
SOURCE_FRESHNESS = timedelta(hours=25)


class DeliveryError(Exception):
    """A channel delivery failed. uncertain=True means the peer may have received it."""

    def __init__(self, reason: str, *, uncertain: bool = False):
        super().__init__(reason)
        self.reason = reason
        self.uncertain = uncertain


@dataclass(frozen=True)
class Acknowledgement:
    """External operator acknowledgement loaded from private operator input."""

    subject: str
    finding: str
    severity: Severity
    acknowledged_on: date
    episode: int | None = None


@dataclass(frozen=True)
class DigestItem:
    """One grouped finding transition ready for digest or critical email delivery."""

    subject_id: str
    subject_name: str
    finding_key: str
    episode: int
    severity: str
    severity_rank: int
    summary: str
    action: str
    link: str | None

    def to_dict(self) -> dict[str, object]:
        return {
            "subject_id": self.subject_id,
            "subject_name": self.subject_name,
            "finding_key": self.finding_key,
            "episode": self.episode,
            "severity": self.severity,
            "severity_rank": self.severity_rank,
            "summary": self.summary,
            "action": self.action,
            "link": self.link,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> DigestItem:
        return cls(
            subject_id=str(raw["subject_id"]),
            subject_name=str(raw["subject_name"]),
            finding_key=str(raw["finding_key"]),
            episode=int(raw["episode"]),
            severity=str(raw["severity"]),
            severity_rank=int(raw["severity_rank"]),
            summary=str(raw["summary"]),
            action=str(raw["action"]),
            link=str(raw["link"]) if raw.get("link") else None,
        )


@dataclass(frozen=True)
class DigestMessage:
    """Outbound daily summary or critical vulnerability alert without personal data."""

    day: date
    channel: str
    items: tuple[DigestItem, ...]
    text: str
    # Findings that wait because this message has no room for them.
    waiting: int = 0

    def to_payload(self) -> dict[str, Any]:
        return {
            "day": self.day.isoformat(),
            "channel": self.channel,
            "text": self.text,
            "items": [item.to_dict() for item in self.items],
        }


def discord_payload(message: DigestMessage) -> dict[str, Any]:
    """The message as a Discord webhook takes it, one text. No name in it can
    notify anybody, make a link or change how the lines after it look."""
    lines = [message.text.split("\n", 1)[0], *map(_discord_line, message.items)]
    if message.waiting:
        lines.append(f"and {message.waiting} more on the Keep page, told here once there is room")
    # Bit 4 leaves out link previews.
    return {"content": "\n".join(lines), "allowed_mentions": {"parse": []}, "flags": 4}


def discord_fit(message: DigestMessage) -> int:
    """How many items, from the first, one Discord text can hold. The first
    always fits: names and summaries have a length limit, and a long link goes."""

    def fits(told: int) -> bool:
        part = replace(message, items=message.items[:told], waiting=len(message.items) - told)
        return _utf16_length(discord_payload(part)["content"]) <= DISCORD_CONTENT_LIMIT

    if fits(len(message.items)):
        return len(message.items)
    told = 1
    while fits(told + 1):
        told += 1
    return told


def _discord_line(item: DigestItem) -> str:
    """One item with every mark Discord reads taken as a plain letter. Only
    the reviewed link stays one, and goes when it alone would fill the text."""
    plain = replace(
        item,
        subject_name=_DISCORD_MARKS.sub(r"\\\g<0>", item.subject_name),
        summary=_DISCORD_MARKS.sub(r"\\\g<0>", item.summary),
    )
    line = _item_line(plain)
    if _utf16_length(line) > DISCORD_CONTENT_LIMIT // 2:
        line = _item_line(replace(plain, link=None))
    return line


def _utf16_length(text: str) -> int:
    return len(text.encode("utf-16-le")) // 2


@dataclass(frozen=True)
class DigestRunResult:
    """Observable outcome of one daily digest run."""

    day: date
    chat_status: DeliveryState | None
    email_status: DeliveryState | None
    uncertain: tuple[DeliveryRecord, ...]
    failed: tuple[DeliveryRecord, ...]


type ChannelSender = Callable[[DigestMessage], None]


def _parse_ack_entry(raw: Any) -> Acknowledgement | None:
    if not isinstance(raw, dict):
        return None
    subject = raw.get("subject")
    finding = raw.get("finding")
    sev_name = raw.get("severity")
    ack_on = raw.get("acknowledged_on")
    if not all(isinstance(v, str) and v.strip() for v in (subject, finding, sev_name, ack_on)):
        return None
    severity = SEVERITY_BY_NAME.get(sev_name.strip().lower())
    if severity is None:
        return None
    raw_ep = raw.get("episode")
    try:
        parsed_date = date.fromisoformat(ack_on.strip())
        if raw_ep is not None and (type(raw_ep) is not int or raw_ep < 1):
            raise ValueError("episode must be a positive integer")
    except ValueError:
        return None
    return Acknowledgement(
        subject=subject.strip(),
        finding=finding.strip().lower(),
        severity=severity,
        acknowledged_on=parsed_date,
        episode=raw_ep,
    )


def load_acknowledgements(path: Path | str | None) -> list[Acknowledgement]:
    """Load dated operator acknowledgements from a private JSON file.

    Malformed entries are skipped and logged rather than suppressing findings.
    A wholly unreadable or malformed file is skipped too, with a warning: the
    run proceeds with nothing acknowledged, so acknowledged items re-appear
    (loud) rather than the day's digest dying entirely.
    """
    if path is None:
        return []
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        log.warning("ignored_unreadable_acknowledgements error=%r", error)
        return []
    entries = raw.get("acknowledgements") if isinstance(raw, dict) else raw
    if not isinstance(entries, list):
        log.warning("ignored_unreadable_acknowledgements error=%r", "not a list of entries")
        return []
    parsed: list[Acknowledgement] = []
    skipped = 0
    for entry in entries:
        item = _parse_ack_entry(entry)
        if item is None:
            skipped += 1
        else:
            parsed.append(item)
    if skipped:
        log.warning("ignored_invalid_acknowledgements count=%d", skipped)
    return parsed


def _ack_covers(
    ack: Acknowledgement,
    state: FindingState,
    severity: Severity,
    started_on: date,
    recovered_on: date | None,
) -> bool:
    """Whether one acknowledgement silences this exact episode or transition."""
    if ack.subject != state.subject_id or ack.finding != state.finding_key:
        return False
    if ack.severity < severity:
        return False
    if ack.episode is not None:
        return ack.episode == state.episode
    if ack.acknowledged_on < started_on:
        return False
    if recovered_on is not None and ack.acknowledged_on <= recovered_on:
        return False
    return True


def _is_acknowledged(
    state: FindingState,
    severity: Severity,
    acknowledgements: Iterable[Acknowledgement],
) -> bool:
    started_on = date.fromisoformat(state.episode_started_on)
    recovered_on = date.fromisoformat(state.last_recovered_on) if state.last_recovered_on else None
    return any(
        _ack_covers(ack, state, severity, started_on, recovered_on) for ack in acknowledgements
    )


def _representative(findings: list[Finding]) -> Finding:
    """The finding that speaks for its kind: highest severity, then oldest moment."""
    return min(
        findings,
        key=lambda f: (
            -int(f.severity),
            f.last_seen or datetime.max.replace(tzinfo=UTC),
            f.summary,
            f.link or "",
        ),
    )


def _with_more(group: list[Finding], representative: Finding) -> Finding:
    """The digest tells one line per device and kind. Findings of the
    representative's own level that sit behind that line are counted on it,
    so none of them is dropped without a word."""
    more = [f for f in group if f.severity == representative.severity and f is not representative]
    if not more:
        return representative
    word = SEVERITY_NAMES[int(representative.severity)]
    suffix = f"; {len(more)} more {word} finding" + ("s" if len(more) > 1 else "")
    summary = _one_line(representative.summary, MAX_SUMMARY_LENGTH - len(suffix)) + suffix
    return replace(representative, summary=summary)


def _subject_confirmed(device, source_states: dict[str, SourceState]) -> bool:
    """Recovery needs proof: every source read OK, no gap, no stale finding."""
    return bool(
        device.observations
        and all(source_states.get(o.source) is SourceState.OK for o in device.observations)
        and not device.gaps
        and not any(f.stale for f in device.findings)
    )


def _confirmed_findings(
    records: list[SourceRecord],
    now: datetime,
    destinations: Destinations | None,
    lifecycle: OsLifecycleCatalog | None = None,
    catalog: ConnectorPolicyCatalog | None = None,
) -> tuple[dict[tuple[str, str], Finding], dict[str, str], set[str]]:
    """Confirmed findings of the day, per device subject, from the view itself.

    A finding is confirmed only when the view says so: its ``stale`` field is
    false, which every finding carries from its source read's state. A device
    counts as fully confirmed for recovery only when every one of its sources
    read OK and it shows no gap and no stale finding - a failed read, a
    missing metric or an unknown count can never prove recovery. Every view
    bucket is walked, including client-only devices.
    """
    source_states = {record.name: record.state for record in records}
    view = build(records, now, lifecycle=lifecycle, catalog=catalog, destinations=destinations)
    observed: dict[tuple[str, str], Finding] = {}
    device_names: dict[str, str] = {}
    confirmed_subjects: set[str] = set()
    for device in chain(view.attention, view.unknown, view.healthy, view.clients):
        device_names[device.id] = device.name
        candidates: dict[str, list[Finding]] = {}
        for finding in device.findings:
            if not finding.stale:
                candidates.setdefault(finding.kind, []).append(finding)
        for kind, group in candidates.items():
            representative = _representative(group)
            if kind == "vulnerability":
                representative = _with_more(group, representative)
            observed[(device.id, kind)] = representative
        if _subject_confirmed(device, source_states):
            confirmed_subjects.add(device.id)
    return observed, device_names, confirmed_subjects


def _one_line(text: str, limit: int) -> str:
    """Collapse every whitespace run - a line break in a source name must not
    write a line of its own into the message - and cut at a sane length."""
    collapsed = " ".join(text.split())
    return collapsed[:limit].rstrip()


# A hardware address with any separator or none. The last group of a UUID is
# twelve hex digits too and stays.
_HARDWARE_ADDRESS = re.compile(
    r"(?<![0-9a-f])(?<![0-9a-f][:-])"
    r"(?<![0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-)"
    r"(?:[0-9a-f]{2}(?:[:-][0-9a-f]{2}){5}|[0-9a-f]{4}(?:\.[0-9a-f]{4}){2}|[0-9a-f]{12})"
    r"(?![0-9a-f]|[:-][0-9a-f]{2}(?![0-9a-f]))",
    re.IGNORECASE,
)
# Written like a network address, with its port or prefix length.
_NETWORK_ADDRESS = re.compile(
    r"(?:(?<!\d)(?<!\d\.)(?P<v4>\d{1,3}(?:\.\d{1,3}){3})(?!\d|\.\d)"
    r"|\[?(?<![0-9a-z:])(?P<v6>[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7})(?![0-9a-z:]|\.\d)\]?)"
    r"(?::\d{1,5}(?!\d)|/\d{1,3}(?!\d))?",
    re.IGNORECASE,
)
# As in a host name made of the address.
_DASHED_ADDRESS = re.compile(r"(?<!\d)(?<!\d-)(?P<v4>\d{1,3}(?:-\d{1,3}){3})(?!\d|-\d)")
_TAILNET = re.compile(r"\.[\w-]+\.ts\.net\b\.?", re.IGNORECASE)


def _drop_if_address(found: re.Match[str]) -> str:
    named = found.groupdict()
    try:
        ipaddress.ip_address(named.get("v6") or named["v4"].replace("-", "."))
    except ValueError:
        return found[0]
    return ""


def _drop_addresses(text: str) -> str:
    # In this order: an IPv6 address can hold what looks like a hardware
    # address, and that one what looks like a dashed IPv4 address.
    text = _NETWORK_ADDRESS.sub(_drop_if_address, text)
    text = _HARDWARE_ADDRESS.sub("", text)
    return _DASHED_ADDRESS.sub(_drop_if_address, text)


def _names_address(link: str) -> bool:
    # Twice: an id that was already escaped is escaped again in a template.
    plain = unquote(unquote(link))
    return _drop_addresses(plain) != plain


def _without_address(name: str) -> str:
    """The name without the addresses and the tailnet's name in it. A device
    that has only an address for a name keeps it on the pages."""
    bare = _drop_addresses(name)
    if bare != name:
        bare = bare.replace("()", "").strip(" -_([:")
    return _TAILNET.sub("", bare) or "unnamed device"


def _summary_to_send(kind: str, summary: str) -> str:
    """A storage finding without the appliance's own words about it: they name
    drives by serial number. The page has them."""
    if kind == "storage":
        summary = re.sub(r"( is (?:degraded|faulted)): .*(?= \()", r"\1", summary)
    return summary


def _item_for(
    subject_id: str, subject_name: str, kind: str, finding: Finding, episode: int
) -> DigestItem:
    return DigestItem(
        subject_id=subject_id,
        subject_name=_one_line(_without_address(subject_name), MAX_TEXT_LENGTH),
        finding_key=kind,
        episode=episode,
        severity=SEVERITY_NAMES[finding.severity],
        severity_rank=int(finding.severity),
        summary=_one_line(_summary_to_send(kind, finding.summary), MAX_SUMMARY_LENGTH),
        action=_ACTIONS.get((kind, finding.severity), _ACTION_FALLBACK),
        link=None if finding.link and _names_address(finding.link) else finding.link,
    )


def _channel_eligible(
    channel: str, kind: str, severity_rank: int, episode: int, state: FindingState
) -> bool:
    """The channel's own eligibility: chat speaks for a new episode or an
    escalation above what it reported; email only for a critical vulnerability
    new to its episode."""
    if channel == "chat":
        return state.chat_reported_episode < episode or severity_rank > state.chat_reported_severity
    return (
        kind == "vulnerability"
        and severity_rank == int(Severity.CRITICAL)
        and state.email_reported_episode < episode
    )


def _eligible_items(
    device_names: dict[str, str],
    observed: dict[tuple[str, str], Finding],
    states: dict[tuple[str, str], FindingState],
    acknowledgements: Iterable[Acknowledgement],
) -> tuple[list[DigestItem], list[DigestItem]]:
    """The candidates this run would say. Holds are not applied here: they
    are read inside the claim's own transaction, where the truth is."""
    acks = list(acknowledgements)
    chat_items: list[DigestItem] = []
    email_items: list[DigestItem] = []

    for key in sorted(
        observed,
        key=lambda k: (-int(observed[k].severity), device_names[k[0]].lower(), k[1]),
    ):
        finding = observed[key]
        state = states[key]
        if _is_acknowledged(state, finding.severity, acks):
            continue
        item = _item_for(key[0], device_names[key[0]], key[1], finding, state.episode)
        if _channel_eligible("chat", key[1], int(finding.severity), state.episode, state):
            chat_items.append(item)
        if _channel_eligible("email", key[1], int(finding.severity), state.episode, state):
            email_items.append(item)
    return chat_items, email_items


def _format_message(day: date, channel: str, items: tuple[DigestItem, ...]) -> DigestMessage:
    header = (
        f"Keep critical vulnerability alert ({day.isoformat()})"
        if channel == "email"
        else f"Keep daily digest ({day.isoformat()})"
    )
    text = "\n".join([header, *map(_item_line, items)])
    return DigestMessage(day=day, channel=channel, items=items, text=text)


def _item_line(item: DigestItem) -> str:
    line = (
        f"- [{item.severity}] {item.subject_name}: {item.summary} "
        f"(action: {item.action}, episode {item.episode})"
    )
    return f"{line} {item.link}" if item.link else line


def _held_transitions(
    store: DigestStore,
    *,
    skip: tuple[date, str] | None = None,
) -> dict[str, set[tuple[str, str, int, int]]]:
    """What may already be out: items of sending records (a live lease) and of
    uncertain records, for every day. The finding state's reported markers
    carry the same suppression for uncertain sends; the sending hold covers
    the moment before an outcome is known. ``skip`` names one (day, channel)
    row to leave out - the caller's own claimed row, whose items are exactly
    what it is about to say."""
    held: dict[str, set[tuple[str, str, int, int]]] = {"chat": set(), "email": set()}
    records = store.list_deliveries_in_state(DeliveryState.SENDING)
    records += store.list_deliveries_in_state(DeliveryState.UNCERTAIN)
    for record in records:
        if skip is not None and (record.day, record.channel) == skip:
            continue
        bucket = held.setdefault(record.channel, set())
        for raw in decode_items(record.items_json):
            item = DigestItem.from_dict(raw)
            bucket.add((item.subject_id, item.finding_key, item.episode, item.severity_rank))
    return held


def _surfaced_uncertain(
    records: Iterable[DeliveryRecord],
    states: Mapping[tuple[str, str], FindingState],
    acknowledgements: Iterable[Acknowledgement],
) -> Iterable[DeliveryRecord]:
    """An uncertain delivery keeps being surfaced until every item it carried
    is acknowledged or its episode is over - then it settles by itself, with
    no new command. An item whose finding state is gone counts as over."""
    acks = list(acknowledgements)
    for record in records:
        live = False
        for raw in decode_items(record.items_json):
            item = DigestItem.from_dict(raw)
            state = states.get((item.subject_id, item.finding_key))
            if state is None or state.episode != item.episode or state.status != "active":
                continue
            if _is_acknowledged(state, Severity(item.severity_rank), acks):
                continue
            live = True
            break
        if live:
            yield record


def _held_covers(
    held: Mapping[str, set[tuple[str, str, int, int]]],
    channel: str,
    transition: tuple[str, str, int, int],
) -> bool:
    """A held item covers its episode at that severity and below: better is
    not worse, only an escalation above the held severity may speak again."""
    subject_id, finding_key, episode, rank = transition
    return any(
        held_subject == subject_id
        and held_kind == finding_key
        and held_episode == episode
        and held_rank >= rank
        for held_subject, held_kind, held_episode, held_rank in held.get(channel, ())
    )


def _sayable_now(
    store: DigestStore,
    acknowledgements: Iterable[Acknowledgement],
    day: date,
    channel: str,
    items: list[dict],
) -> list[dict]:
    """The candidates re-read against the store, run inside the claim's own
    transaction: whatever another worker committed before our claim took the
    write lock - a send that advanced the reported markers, a live sending
    lease on another day, an uncertainty that holds its items - unsays itself
    here, so the record is written narrowed and nothing unsaid goes out. Our
    own claimed row does not hold itself. Only what is still true to say
    survives."""
    held = _held_transitions(store, skip=(day, channel))
    states = {(state.subject_id, state.finding_key): state for state in store.list_finding_states()}
    acks = list(acknowledgements)
    kept: list[DigestItem] = []
    for raw in items:
        item = DigestItem.from_dict(raw)
        state = states.get((item.subject_id, item.finding_key))
        if state is None or state.episode != item.episode or state.status != "active":
            continue
        if _is_acknowledged(state, Severity(item.severity_rank), acks):
            continue
        if not _channel_eligible(
            channel, item.finding_key, item.severity_rank, item.episode, state
        ):
            continue
        transition = (item.subject_id, item.finding_key, item.episode, item.severity_rank)
        if _held_covers(held, channel, transition):
            continue
        kept.append(item)
    return [item.to_dict() for item in kept]


class WebhookSender:
    """HTTPS JSON webhook sender backed by keep.net.fetch_json.

    The lenient success reading is asked for explicitly: any 2xx answers a
    webhook, with whatever body it brings. Classification rides on the error's
    ``uncertain`` field - net knows where the request began to go out, the
    reason's text does not."""

    def __init__(
        self,
        url: str,
        bearer_token: str | None = None,
        payload: Callable[[DigestMessage], dict[str, Any]] = DigestMessage.to_payload,
        fit: Callable[[DigestMessage], int] | None = None,
    ):
        self._url = url
        self._bearer_token = bearer_token
        self._payload = payload
        self.fit = fit

    def __call__(self, message: DigestMessage) -> None:
        # Some webhook services refuse a request that names no client.
        headers = {"Content-Type": "application/json", "User-Agent": "keep-digest"}
        if self._bearer_token:
            headers["Authorization"] = f"Bearer {self._bearer_token}"
        body = json.dumps(self._payload(message), sort_keys=True).encode("utf-8")
        try:
            fetch_json(self._url, headers=headers, body=body, any_success=True)
        except SourceError as error:
            raise DeliveryError(error.reason, uncertain=error.uncertain) from error


def log_line(message: DigestMessage) -> None:
    """Print the day's list as one line for a reader of this job's log, and
    send it nowhere. It names no device id: the text says all a reader needs."""
    told = {
        "day": message.day.isoformat(),
        "count": len(message.items),
        "worst": max(message.items, key=lambda item: item.severity_rank).severity,
        "lines": message.text.split("\n")[1:],
    }
    print(f"digest {json.dumps(told, sort_keys=True)}", flush=True)


def channel_off(message: DigestMessage) -> None:
    """The sender of a channel the operator switched off: nothing is claimed,
    marked or failed for it, so what is still open is told once it is on."""
    raise AssertionError("a channel that is off sends nothing")


_CLAIM_STATES = {
    ClaimOutcome.ALREADY_SENT: DeliveryState.SENT,
    ClaimOutcome.UNCERTAIN: DeliveryState.UNCERTAIN,
    ClaimOutcome.IN_PROGRESS: DeliveryState.SENDING,
    ClaimOutcome.EXHAUSTED: DeliveryState.FAILED,
    ClaimOutcome.SETTLED: DeliveryState.CLOSED,
}


def _outcome_too_late(day: date, channel: str) -> tuple[None, None]:
    """An outcome that arrived after the lease was lost changes nothing in the
    store; the row keeps its state (uncertainty stays surfaced), and this
    worker says it wrote nothing."""
    log.warning("digest_delivery_outcome_too_late day=%s channel=%s", day.isoformat(), channel)
    return None, None


def _send_prepared(
    *,
    day: date,
    channel: str,
    saved_items: tuple[DigestItem, ...],
    sender: ChannelSender | None,
    store: DigestStore,
    now: datetime,
    attempts: int,
    waiting: int = 0,
) -> tuple[DeliveryState | None, DeliveryRecord | None]:
    """Send one claimed message and record the honest outcome of the attempt.

    The record already carries the items the claim wrote; nothing here
    rewrites them, so what was on its way is what the record keeps. An
    outcome whose lease was lost mid-send changes nothing and reports None."""
    if sender is None:
        updated = store.mark_outcome(
            day=day,
            channel=channel,
            state=DeliveryState.FAILED,
            error="channel sender not configured",
            now=now,
            attempts=attempts,
        )
        if updated is None:
            return _outcome_too_late(day, channel)
        return DeliveryState.FAILED, updated

    message = replace(_format_message(day, channel, saved_items), waiting=waiting)
    try:
        sender(message)
    except DeliveryError as error:
        target = DeliveryState.UNCERTAIN if error.uncertain else DeliveryState.FAILED
        log.warning(
            "digest_delivery_%s day=%s channel=%s reason=%s",
            target.value,
            day.isoformat(),
            channel,
            error.reason,
        )
        updated = store.mark_outcome(
            day=day,
            channel=channel,
            state=target,
            error=error.reason,
            now=now,
            attempts=attempts,
        )
        if updated is None:
            return _outcome_too_late(day, channel)
        return target, updated
    except Exception as error:  # noqa: BLE001 - unexpected error after send attempt is uncertain
        log.warning(
            "digest_delivery_uncertain day=%s channel=%s error=%s",
            day.isoformat(),
            channel,
            type(error).__name__,
            exc_info=True,
        )
        updated = store.mark_outcome(
            day=day,
            channel=channel,
            state=DeliveryState.UNCERTAIN,
            error=f"sender error: {type(error).__name__}",
            now=now,
            attempts=attempts,
        )
        if updated is None:
            return _outcome_too_late(day, channel)
        return DeliveryState.UNCERTAIN, updated

    reported = [
        (item.subject_id, item.finding_key, item.episode, item.severity_rank)
        for item in saved_items
    ]
    sent_record = store.mark_sent(
        day=day, channel=channel, now=now, reported=reported, attempts=attempts
    )
    if sent_record is None:
        return _outcome_too_late(day, channel)
    return DeliveryState.SENT, sent_record


def _deliver_channel(
    *,
    day: date,
    channel: str,
    candidate_items: list[DigestItem],
    sender: ChannelSender | None,
    store: DigestStore,
    now: datetime,
    lease_seconds: float,
    max_attempts: int,
    acknowledgements: Iterable[Acknowledgement] = (),
) -> tuple[DeliveryState | None, DeliveryRecord | None]:
    if sender is channel_off:
        return None, None
    items_json = (
        encode_items([item.to_dict() for item in candidate_items]) if candidate_items else None
    )

    fit = getattr(sender, "fit", None)
    waiting = 0

    def claim_sayable(claimed_channel: str, items: list[dict]) -> list[dict]:
        """What is true to say and has room. The record holds only that, so
        what waits stays new, however the send ends."""
        nonlocal waiting
        kept = _sayable_now(store, acknowledgements, day, claimed_channel, items)
        if fit is None:
            return kept
        told = fit(_format_message(day, channel, tuple(map(DigestItem.from_dict, kept))))
        waiting = len(kept) - told
        return kept[:told]

    outcome, record = store.prepare_delivery(
        day=day,
        channel=channel,
        items_json=items_json,
        now=now,
        lease_seconds=lease_seconds,
        max_attempts=max_attempts,
        sayable_filter=claim_sayable,
    )
    if outcome is not ClaimOutcome.SEND:
        if record is None:
            return None, None
        return _CLAIM_STATES[outcome], record

    saved_items = tuple(DigestItem.from_dict(raw) for raw in decode_items(record.items_json))
    return _send_prepared(
        day=day,
        channel=channel,
        saved_items=saved_items,
        sender=sender,
        store=store,
        now=now,
        attempts=record.attempts,
        waiting=waiting,
    )


def deliver_daily_digest(
    records: Iterable[SourceRecord],
    now: datetime,
    store: DigestStore,
    *,
    chat_sender: ChannelSender | None,
    email_sender: ChannelSender | None,
    acknowledgements: Iterable[Acknowledgement] = (),
    destinations: Destinations | None = None,
    lifecycle: OsLifecycleCatalog | None = None,
    catalog: ConnectorPolicyCatalog | None = None,
    lease_seconds: float = DEFAULT_LEASE_SECONDS,
    max_attempts: int = DEFAULT_MAX_ATTEMPTS,
) -> DigestRunResult:
    """Evaluate confirmed changes for the UTC day and deliver chat and critical email."""
    utc_now = now.astimezone(UTC)
    day = utc_now.date()
    record_list = list(records)

    store.expire_stale_deliveries(utc_now)
    observed, device_names, confirmed_subjects = _confirmed_findings(
        record_list, utc_now, destinations, lifecycle, catalog
    )
    states = store.sync_episodes(
        day,
        observed.keys(),
        confirmed_subjects,
        utc_now,
        sources={key: finding.source for key, finding in observed.items()},
        ok_sources={record.name for record in record_list if record.state is SourceState.OK},
        run_sources={
            record.name for record in record_list if record.state is not SourceState.NOT_CONFIGURED
        },
        seen_subjects=device_names.keys(),
        severities={key: int(finding.severity) for key, finding in observed.items()},
    )
    chat_items, email_items = _eligible_items(device_names, observed, states, acknowledgements)

    chat_status, chat_record = _deliver_channel(
        day=day,
        channel="chat",
        candidate_items=chat_items,
        sender=chat_sender,
        store=store,
        now=utc_now,
        lease_seconds=lease_seconds,
        max_attempts=max_attempts,
        acknowledgements=acknowledgements,
    )
    email_status, email_record = _deliver_channel(
        day=day,
        channel="email",
        candidate_items=email_items,
        sender=email_sender,
        store=store,
        now=utc_now,
        lease_seconds=lease_seconds,
        max_attempts=max_attempts,
        acknowledgements=acknowledgements,
    )

    # A channel that is off has nobody left to look after an old uncertain send.
    off = {
        channel
        for channel, sender in (("chat", chat_sender), ("email", email_sender))
        if sender is channel_off
    }
    unsure = [
        record
        for record in store.list_deliveries_in_state(DeliveryState.UNCERTAIN)
        if record.channel not in off
    ]
    uncertain = tuple(_surfaced_uncertain(unsure, states, acknowledgements))
    failed = tuple(
        rec
        for rec in (chat_record, email_record)
        if rec is not None and rec.state is DeliveryState.FAILED
    )
    return DigestRunResult(
        day=day,
        chat_status=chat_status,
        email_status=email_status,
        uncertain=uncertain,
        failed=failed,
    )


# What a channel's address may say in place of an address.
_WORDS: dict[str, ChannelSender] = {"off": channel_off, "log": log_line}
_FORMATS = {"": (DigestMessage.to_payload, None), "discord": (discord_payload, discord_fit)}


def _env_sender(source: Mapping[str, str], channel: str) -> tuple[ChannelSender | None] | None:
    """The sender of one channel, None in it when no address is set, or None
    when a setting of the channel cannot be meant."""
    prefix = f"KEEP_DIGEST_{channel}"
    url = (source.get(f"{prefix}_URL") or "").strip()
    if not url:
        return (None,)
    if url in _WORDS:
        return (_WORDS[url],)
    if (refusal := url_refusal(url)) is not None:
        log.error("digest_channel_address_refused key=%s reason=%s", f"{prefix}_URL", refusal)
        return None
    form = _FORMATS.get((source.get(f"{prefix}_FORMAT") or "").strip())
    if form is None:
        log.error("digest_channel_format_unknown key=%s", f"{prefix}_FORMAT")
        return None
    return (WebhookSender(url, (source.get(f"{prefix}_TOKEN") or "").strip() or None, *form),)


def _required_paths(source: Mapping[str, str]) -> tuple[str, str] | None:
    """The two keys no run can do without, or None when either is unset."""
    dsn = (source.get("KEEP_INVENTORY_DSN") or "").strip()
    state_path = (source.get("KEEP_DIGEST_STATE_DB") or "").strip()
    if not (dsn and state_path):
        log.error("KEEP_INVENTORY_DSN and KEEP_DIGEST_STATE_DB are required for keep.digest")
        return None
    return dsn, state_path


def _env_inputs(source: Mapping[str, str]) -> tuple | None:
    """Resolve the run's configuration, or None when a required key is missing
    or a configured channel address cannot be meant."""
    got = _required_paths(source)
    if got is None:
        return None
    dsn, state_path = got

    ack_path = (source.get("KEEP_ACKNOWLEDGEMENTS_FILE") or "").strip() or None
    acks = load_acknowledgements(ack_path) if ack_path else []

    chat = _env_sender(source, "CHAT")
    email = _env_sender(source, "EMAIL")
    if chat is None or email is None:
        return None
    destinations = Destinations.from_env(source)
    if destinations.allowed_hosts is None:
        # The pages show an unreviewed link to a signed-in person. A message
        # leaves the house, and a console's link is an address at home.
        destinations = replace(destinations, allowed_hosts=frozenset())
    return (
        dsn,
        state_path,
        acks,
        chat[0],
        email[0],
        destinations,
    )


def _env_evidence(
    source: Mapping[str, str],
) -> tuple[OsLifecycleCatalog | None, ConnectorPolicyCatalog]:
    """What the pages judge by besides the readings: the supported systems and
    the reviewed connector notices, from the same two settings."""
    lifecycle_path = (source.get("KEEP_OS_LIFECYCLE_PATH") or "").strip()
    security_path = (source.get("KEEP_SECURITY_DB") or "").strip()
    return (
        OsLifecycleCatalog.from_json_file(Path(lifecycle_path)) if lifecycle_path else None,
        connector_policies(Path(security_path) if security_path else None),
    )


def run_from_env(env: Mapping[str, str] | None = None, *, now: datetime | None = None) -> int:
    """Run one daily digest pass from environment configuration. Returns exit code."""
    source = os.environ if env is None else env
    inputs = _env_inputs(source)
    if inputs is None:
        # The cause already said its own true line: a missing required key or
        # a refused channel address.
        return 2
    dsn, state_path, acks, chat_sender, email_sender, destinations = inputs

    try:
        records_by_name, _ = ReadingStore(dsn).read(DIGEST_SOURCES)
    except (psycopg.Error, ValueError, TypeError) as error:
        # The error's own text can quote the address with its password.
        log.error("digest_inventory_unreadable error=%s", type(error).__name__)
        return 1
    try:
        lifecycle, catalog = _env_evidence(source)
    except (OSError, ValueError, sqlite3.Error) as error:
        # Without them the message would leave out what the pages show.
        log.error("digest_evidence_unreadable error=%s", type(error).__name__)
        return 1
    store = DigestStore(state_path)
    utc_now = (now or datetime.now(UTC)).astimezone(UTC)
    result = deliver_daily_digest(
        records_by_name.values(),
        utc_now,
        store,
        chat_sender=chat_sender,
        email_sender=email_sender,
        acknowledgements=acks,
        destinations=destinations,
        lifecycle=lifecycle,
        catalog=catalog,
    )
    store.prune_deliveries(utc_now.date())
    # A silence must not look like health: a source with no record, or one
    # whose last attempt is older than a daily cycle, fails the run even when
    # the sources that still answer look calm.
    silent = [
        name for name in DIGEST_SOURCES if _source_is_silent(records_by_name.get(name), utc_now)
    ]
    if silent:
        log.error("digest_sources_silent sources=%s", ",".join(silent))
    if result.uncertain or result.failed or silent:
        return 1
    return 0


def _source_is_silent(record: SourceRecord | None, utc_now: datetime) -> bool:
    if record is None or record.last_attempt is None:
        return True
    return utc_now - record.last_attempt > SOURCE_FRESHNESS


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s %(message)s")
    return run_from_env()


if __name__ == "__main__":
    sys.exit(main())
