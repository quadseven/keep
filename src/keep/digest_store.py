"""Transactional persistence for daily digest episodes and delivery records.

One row per (subject, finding kind) carries the episode counter and what each
channel already reported for it. One row per (day, channel) carries the
bounded delivery attempt. Recovery is decided here, inside the same
transaction that advances episodes, so a finding only counts as recovered
when the caller proved the whole device confirmed.
"""

from __future__ import annotations

import json
import logging
import sqlite3
from collections.abc import Callable, Iterable, Mapping
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from enum import StrEnum
from pathlib import Path

log = logging.getLogger("keep.digest_store")

MAX_ERROR_LENGTH = 120
DEFAULT_LEASE_SECONDS = 300.0
DEFAULT_MAX_ATTEMPTS = 3
DEFAULT_RETENTION_DAYS = 90

_SCHEMA = """
CREATE TABLE IF NOT EXISTS digest_finding_state (
    subject_id TEXT NOT NULL,
    finding_key TEXT NOT NULL,
    episode INTEGER NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'recovered')),
    source TEXT,
    episode_started_on TEXT NOT NULL,
    last_recovered_on TEXT,
    chat_reported_episode INTEGER NOT NULL DEFAULT 0,
    chat_reported_severity INTEGER NOT NULL DEFAULT 0,
    email_reported_episode INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (subject_id, finding_key)
);

CREATE TABLE IF NOT EXISTS digest_delivery (
    day TEXT NOT NULL,
    channel TEXT NOT NULL CHECK (channel IN ('chat', 'email')),
    state TEXT NOT NULL CHECK (state IN ('sending', 'sent', 'failed', 'uncertain', 'closed')),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    items_json TEXT NOT NULL,
    last_error TEXT,
    lease_until TEXT,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (day, channel)
);
"""


class DeliveryState(StrEnum):
    SENDING = "sending"
    SENT = "sent"
    FAILED = "failed"
    UNCERTAIN = "uncertain"
    CLOSED = "closed"


class ClaimOutcome(StrEnum):
    SEND = "send"
    ALREADY_SENT = "already_sent"
    IN_PROGRESS = "in_progress"
    UNCERTAIN = "uncertain"
    EXHAUSTED = "exhausted"
    SETTLED = "settled"


@dataclass(frozen=True)
class FindingState:
    subject_id: str
    finding_key: str
    episode: int
    status: str
    source: str | None
    episode_started_on: str
    last_recovered_on: str | None
    chat_reported_episode: int
    chat_reported_severity: int
    email_reported_episode: int


@dataclass(frozen=True)
class DeliveryRecord:
    day: date
    channel: str
    state: DeliveryState
    attempts: int
    items_json: str
    last_error: str | None
    lease_until: datetime | None
    updated_at: datetime


def _iso(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat()


def _parse_dt(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value) if value else None


def _clean_error(reason: str | None) -> str | None:
    if not reason:
        return None
    cleaned = " ".join(reason.split())
    return cleaned[:MAX_ERROR_LENGTH] or None


def _row_to_finding_state(row: sqlite3.Row) -> FindingState:
    return FindingState(
        subject_id=row["subject_id"],
        finding_key=row["finding_key"],
        episode=row["episode"],
        status=row["status"],
        source=row["source"],
        episode_started_on=row["episode_started_on"],
        last_recovered_on=row["last_recovered_on"],
        chat_reported_episode=row["chat_reported_episode"],
        chat_reported_severity=row["chat_reported_severity"],
        email_reported_episode=row["email_reported_episode"],
    )


def _row_to_delivery(row: sqlite3.Row) -> DeliveryRecord:
    return DeliveryRecord(
        day=date.fromisoformat(row["day"]),
        channel=row["channel"],
        state=DeliveryState(row["state"]),
        attempts=row["attempts"],
        items_json=row["items_json"],
        last_error=row["last_error"],
        lease_until=_parse_dt(row["lease_until"]),
        updated_at=datetime.fromisoformat(row["updated_at"]),
    )


def _advance_reported(
    db: sqlite3.Connection,
    channel: str,
    reported: Iterable[tuple[str, str, int, int]],
    now_str: str,
) -> None:
    """Advance per-channel reported markers inside the caller's transaction.

    Chat stores the episode and the highest severity reported for it, so an
    escalation above what was reported re-reports while anything at or below
    stays quiet. Email stores the episode it last reported."""
    for subject_id, finding_key, episode, severity in reported:
        if channel == "chat":
            db.execute(
                """
                UPDATE digest_finding_state
                SET chat_reported_episode = CASE
                        WHEN ? > chat_reported_episode THEN ?
                        ELSE chat_reported_episode END,
                    chat_reported_severity = CASE
                        WHEN ? > chat_reported_episode THEN ?
                        WHEN ? = chat_reported_episode
                             AND ? > chat_reported_severity THEN ?
                        ELSE chat_reported_severity END,
                    updated_at = ?
                WHERE subject_id = ? AND finding_key = ?
                """,
                (
                    episode,
                    episode,
                    episode,
                    severity,
                    episode,
                    severity,
                    severity,
                    now_str,
                    subject_id,
                    finding_key,
                ),
            )
        else:
            db.execute(
                """
                UPDATE digest_finding_state
                SET email_reported_episode = CASE
                        WHEN ? > email_reported_episode THEN ?
                        ELSE email_reported_episode END,
                    updated_at = ?
                WHERE subject_id = ? AND finding_key = ?
                """,
                (episode, episode, now_str, subject_id, finding_key),
            )


def _reported_tuples(items_json: str | None) -> list[tuple[str, str, int, int]]:
    """The (subject, finding, episode, severity) transitions a record carried."""
    if not items_json:
        return []
    try:
        raw_items = decode_items(items_json)
    except ValueError:
        log.warning("digest_delivery_items_unreadable")
        return []
    tuples: list[tuple[str, str, int, int]] = []
    for raw in raw_items:
        try:
            tuples.append(
                (
                    str(raw["subject_id"]),
                    str(raw["finding_key"]),
                    int(raw["episode"]),
                    int(raw["severity_rank"]),
                )
            )
        except (KeyError, TypeError, ValueError):
            log.warning("digest_delivery_item_unreadable")
    return tuples


def _recovered_keys(
    existing: dict[tuple[str, str], FindingState],
    active: set[tuple[str, str]],
    confirmed: set[str],
    ok_sources: set[str],
    run_sources: Iterable[str] = (),
) -> set[tuple[str, str]]:
    """The active findings this run may call over: the whole device arrived
    confirmed, the kind has no finding left, and either the source that
    reported the finding was read well this run - no other source's sighting
    proves it - or the finding names no source at all, because the assessment
    derived it, and every source of the run was read well. A run whose source
    set is unknown never recovers a derived finding."""
    run = set(run_sources)
    all_ok = bool(run) and ok_sources >= run
    return {
        key
        for key, state in existing.items()
        if state.status == "active"
        and key[0] in confirmed
        and key not in active
        and (
            (state.source is not None and state.source in ok_sources)
            or (state.source is None and all_ok)
        )
    }


def _close_claimed_row(
    db: sqlite3.Connection,
    day_str: str,
    channel: str,
    note: str,
    now_str: str,
    attempts: int,
) -> int:
    """Close a claimed sending row inside the caller's transaction, giving the
    attempt back: a close without a send spends nothing. The row changes only
    while it is still this worker's (sending, same attempt); 0 says it is not."""
    return db.execute(
        """
        UPDATE digest_delivery
        SET state = 'closed', last_error = ?, lease_until = NULL, updated_at = ?,
            attempts = MAX(attempts - 1, 0)
        WHERE day = ? AND channel = ? AND state = 'sending' AND attempts = ?
        """,
        (note, now_str, day_str, channel, attempts),
    ).rowcount


class DigestStore:
    """SQLite-backed transactional state for daily digest episodes and deliveries."""

    def __init__(self, path: Path | str):
        self._path = Path(path)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as db:
            db.execute("PRAGMA journal_mode = WAL")
            db.executescript(_SCHEMA)

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self._path, timeout=5.0, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA busy_timeout = 5000")
        db.execute("PRAGMA foreign_keys = ON")
        return db

    def _sync_active(
        self,
        db: sqlite3.Connection,
        existing: dict[tuple[str, str], FindingState],
        active: set[tuple[str, str]],
        sources: Mapping[tuple[str, str], str | None],
        day_str: str,
        now_str: str,
    ) -> None:
        for subject_id, finding_key in sorted(active):
            key = (subject_id, finding_key)
            source = sources.get(key)
            prev = existing.get(key)
            if prev is None:
                db.execute(
                    """
                    INSERT INTO digest_finding_state (
                        subject_id, finding_key, episode, status, source,
                        episode_started_on, last_recovered_on,
                        chat_reported_episode, chat_reported_severity,
                        email_reported_episode, updated_at
                    ) VALUES (?, ?, 1, 'active', ?, ?, NULL, 0, 0, 0, ?)
                    """,
                    (subject_id, finding_key, source, day_str, now_str),
                )
            elif prev.status == "recovered":
                db.execute(
                    """
                    UPDATE digest_finding_state
                    SET episode = ?, status = 'active', source = ?,
                        episode_started_on = ?,
                        chat_reported_episode = 0,
                        chat_reported_severity = 0,
                        email_reported_episode = 0,
                        updated_at = ?
                    WHERE subject_id = ? AND finding_key = ?
                    """,
                    (prev.episode + 1, source, day_str, now_str, subject_id, finding_key),
                )
            elif prev.source != source:
                # The reading that speaks for this finding changed; recovery
                # must be proved by whichever source reports it now.
                db.execute(
                    """
                    UPDATE digest_finding_state
                    SET source = ?, updated_at = ?
                    WHERE subject_id = ? AND finding_key = ?
                    """,
                    (source, now_str, subject_id, finding_key),
                )

    def sync_episodes(
        self,
        day: date,
        active_keys: Iterable[tuple[str, str]],
        confirmed_subjects: Iterable[str],
        now: datetime,
        *,
        sources: Mapping[tuple[str, str], str | None],
        ok_sources: Iterable[str] = (),
        run_sources: Iterable[str] = (),
    ) -> dict[tuple[str, str], FindingState]:
        """Advance episodes for confirmed active and confirmed recovered findings only.

        A finding counts as recovered only when its whole device arrived
        confirmed this run (``confirmed_subjects``) and the source that
        reported it (``sources`` remembers it per run) was read well in this
        run (``ok_sources``) and no longer reports it. Another source that
        still sees the device proves nothing about the finding; a source that
        is not known in the record can never prove recovery. A failed read, a
        missing metric or an unknown count can never prove recovery either.
        A finding that names no source - the assessment derived it - is over
        only when every source of the run (``run_sources``) was read well.
        """
        day_str = day.isoformat()
        now_str = _iso(now)
        active = set(active_keys)
        confirmed = set(confirmed_subjects)
        ok = set(ok_sources)
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                existing = {
                    (row["subject_id"], row["finding_key"]): _row_to_finding_state(row)
                    for row in db.execute("SELECT * FROM digest_finding_state")
                }
                recovered = _recovered_keys(existing, active, confirmed, ok, run_sources)
                self._sync_active(db, existing, active, sources, day_str, now_str)
                for subject_id, finding_key in sorted(recovered):
                    db.execute(
                        """
                        UPDATE digest_finding_state
                        SET status = 'recovered', last_recovered_on = ?, updated_at = ?
                        WHERE subject_id = ? AND finding_key = ?
                        """,
                        (day_str, now_str, subject_id, finding_key),
                    )
                states = {
                    (row["subject_id"], row["finding_key"]): _row_to_finding_state(row)
                    for row in db.execute("SELECT * FROM digest_finding_state")
                }
                db.execute("COMMIT")
                return states
            except BaseException:
                db.execute("ROLLBACK")
                raise

    def expire_stale_deliveries(self, now: datetime) -> list[DeliveryRecord]:
        """Mark interrupted sending rows whose lease expired as uncertain."""
        now_str = _iso(now)
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                rows = db.execute(
                    """
                    SELECT * FROM digest_delivery
                    WHERE state = 'sending' AND lease_until IS NOT NULL AND lease_until <= ?
                    """,
                    (now_str,),
                ).fetchall()
                expired: list[DeliveryRecord] = []
                for row in rows:
                    # The send may have reached the peer: quiet what it carried.
                    _advance_reported(
                        db,
                        row["channel"],
                        _reported_tuples(row["items_json"]),
                        now_str,
                    )
                    db.execute(
                        """
                        UPDATE digest_delivery
                        SET state = 'uncertain',
                            last_error = 'delivery interrupted before confirmation',
                            lease_until = NULL,
                            updated_at = ?
                        WHERE day = ? AND channel = ? AND state = 'sending'
                        """,
                        (now_str, row["day"], row["channel"]),
                    )
                    updated = db.execute(
                        "SELECT * FROM digest_delivery WHERE day = ? AND channel = ?",
                        (row["day"], row["channel"]),
                    ).fetchone()
                    if updated is not None:
                        expired.append(_row_to_delivery(updated))
                db.execute("COMMIT")
                return expired
            except BaseException:
                db.execute("ROLLBACK")
                raise

    def claim_delivery(
        self,
        *,
        day: date,
        channel: str,
        items_json: str,
        now: datetime,
        lease_seconds: float = DEFAULT_LEASE_SECONDS,
        max_attempts: int = DEFAULT_MAX_ATTEMPTS,
    ) -> bool:
        """Atomically claim a new or failed delivery slot; return True if claimed."""
        outcome, _ = self.prepare_delivery(
            day=day,
            channel=channel,
            items_json=items_json,
            now=now,
            lease_seconds=lease_seconds,
            max_attempts=max_attempts,
        )
        return outcome is ClaimOutcome.SEND

    def _claim_existing_delivery(
        self,
        db: sqlite3.Connection,
        record: DeliveryRecord,
        *,
        day_str: str,
        channel: str,
        items_json: str | None,
        now: datetime,
        now_str: str,
        lease_str: str,
        max_attempts: int,
    ) -> tuple[ClaimOutcome, DeliveryRecord]:
        if record.state is DeliveryState.SENT:
            return ClaimOutcome.ALREADY_SENT, record
        if record.state is DeliveryState.UNCERTAIN:
            return ClaimOutcome.UNCERTAIN, record
        if record.state is DeliveryState.SENDING:
            if record.lease_until is not None and record.lease_until <= now:
                _advance_reported(
                    db,
                    channel,
                    _reported_tuples(record.items_json),
                    now_str,
                )
                db.execute(
                    """
                    UPDATE digest_delivery
                    SET state = 'uncertain',
                        last_error = 'delivery interrupted before confirmation',
                        lease_until = NULL,
                        updated_at = ?
                    WHERE day = ? AND channel = ?
                    """,
                    (now_str, day_str, channel),
                )
                updated = db.execute(
                    "SELECT * FROM digest_delivery WHERE day = ? AND channel = ?",
                    (day_str, channel),
                ).fetchone()
                return ClaimOutcome.UNCERTAIN, _row_to_delivery(updated)
            return ClaimOutcome.IN_PROGRESS, record
        if items_json is None:
            # Nothing left to say: settle here, inside the claim's one
            # transaction. The row never goes through sending, no attempt is
            # consumed, and a worker killed anywhere nearby cannot turn items
            # that were confirmed refused into an uncertain send.
            db.execute(
                """
                UPDATE digest_delivery
                SET state = 'closed', last_error = ?, lease_until = NULL, updated_at = ?
                WHERE day = ? AND channel = ? AND state IN ('failed', 'closed')
                """,
                (
                    _clean_error("closed without a send: nothing left to deliver"),
                    now_str,
                    day_str,
                    channel,
                ),
            )
            updated = db.execute(
                "SELECT * FROM digest_delivery WHERE day = ? AND channel = ?",
                (day_str, channel),
            ).fetchone()
            return ClaimOutcome.SETTLED, _row_to_delivery(updated)
        if record.state is DeliveryState.CLOSED and record.attempts >= max_attempts:
            return ClaimOutcome.SETTLED, record
        if record.attempts >= max_attempts:
            return ClaimOutcome.EXHAUSTED, record
        # The claim writes what is true now into the record, in the same
        # transaction that takes the attempt: a retry killed on its way still
        # leaves behind exactly what it said, and the hold reads that list. A
        # row closed without a send opens again for items that exist now.
        db.execute(
            """
            UPDATE digest_delivery
            SET state = 'sending',
                attempts = attempts + 1,
                items_json = COALESCE(?, items_json),
                lease_until = ?,
                updated_at = ?
            WHERE day = ? AND channel = ? AND state IN ('failed', 'closed')
            """,
            (items_json, lease_str, now_str, day_str, channel),
        )
        updated = db.execute(
            "SELECT * FROM digest_delivery WHERE day = ? AND channel = ?",
            (day_str, channel),
        ).fetchone()
        return ClaimOutcome.SEND, _row_to_delivery(updated)

    def prepare_delivery(
        self,
        *,
        day: date,
        channel: str,
        items_json: str | None,
        now: datetime,
        lease_seconds: float = DEFAULT_LEASE_SECONDS,
        max_attempts: int = DEFAULT_MAX_ATTEMPTS,
        sayable_filter: Callable[[str, list[dict]], list[dict]] | None = None,
    ) -> tuple[ClaimOutcome, DeliveryRecord | None]:
        """Atomically inspect or claim the single delivery record for (day, channel).

        The claim writes ``items_json`` into the record in the same transaction,
        so a retry carries what is true now from the moment it is claimed.
        ``sayable_filter`` runs inside that same transaction: whatever is no
        longer true to say is dropped before the record is written, so the
        record holds exactly what will be sent, and nothing left settles the
        claim at once with the attempt given back."""
        day_str = day.isoformat()
        now_str = _iso(now)
        lease_str = _iso(now + timedelta(seconds=lease_seconds))
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                # The race the pre-claim holds cannot see: a live send of this
                # channel on another day is in progress, so this claim stands
                # down rather than saying the same thing twice.
                racing = db.execute(
                    """
                    SELECT * FROM digest_delivery
                    WHERE channel = ? AND day != ? AND state = 'sending'
                      AND lease_until IS NOT NULL AND lease_until > ?
                    ORDER BY day
                    LIMIT 1
                    """,
                    (channel, day_str, now_str),
                ).fetchone()
                if racing is not None:
                    db.execute("COMMIT")
                    return ClaimOutcome.IN_PROGRESS, _row_to_delivery(racing)
                row = db.execute(
                    "SELECT * FROM digest_delivery WHERE day = ? AND channel = ?",
                    (day_str, channel),
                ).fetchone()
                if row is not None:
                    result = self._claim_existing_delivery(
                        db,
                        _row_to_delivery(row),
                        day_str=day_str,
                        channel=channel,
                        items_json=items_json,
                        now=now,
                        now_str=now_str,
                        lease_str=lease_str,
                        max_attempts=max_attempts,
                    )
                    if result[0] is ClaimOutcome.SEND:
                        result = self._narrow_claimed(
                            db,
                            day_str=day_str,
                            channel=channel,
                            now_str=now_str,
                            record=result[1],
                            sayable_filter=sayable_filter,
                        )
                    db.execute("COMMIT")
                    return result

                if items_json is None:
                    db.execute("COMMIT")
                    return ClaimOutcome.ALREADY_SENT, None

                db.execute(
                    """
                    INSERT INTO digest_delivery (
                        day, channel, state, attempts, items_json,
                        last_error, lease_until, updated_at
                    ) VALUES (?, ?, 'sending', 1, ?, NULL, ?, ?)
                    """,
                    (day_str, channel, items_json, lease_str, now_str),
                )
                created = db.execute(
                    "SELECT * FROM digest_delivery WHERE day = ? AND channel = ?",
                    (day_str, channel),
                ).fetchone()
                result = self._narrow_claimed(
                    db,
                    day_str=day_str,
                    channel=channel,
                    now_str=now_str,
                    record=_row_to_delivery(created),
                    sayable_filter=sayable_filter,
                )
                db.execute("COMMIT")
                return result
            except BaseException:
                db.execute("ROLLBACK")
                raise

    def _narrow_claimed(
        self,
        db: sqlite3.Connection,
        *,
        day_str: str,
        channel: str,
        now_str: str,
        record: DeliveryRecord,
        sayable_filter: Callable[[str, list[dict]], list[dict]] | None,
    ) -> tuple[ClaimOutcome, DeliveryRecord]:
        """Drop what is no longer true to say, inside the claim's transaction.

        The record is written narrowed in the same transaction that claimed it,
        so it holds exactly what will be sent; when nothing survives, the claim
        closes here at once and gives the attempt back. The filter reads the
        store's committed state (its own connection), which no other worker can
        change while this claim holds the write lock."""
        if sayable_filter is None:
            return ClaimOutcome.SEND, record
        decoded = decode_items(record.items_json)
        kept = sayable_filter(channel, decoded)
        if kept != decoded:
            if not kept:
                _close_claimed_row(
                    db,
                    day_str,
                    channel,
                    _clean_error("closed without a send: nothing left to deliver"),
                    now_str,
                    record.attempts,
                )
            else:
                db.execute(
                    "UPDATE digest_delivery SET items_json = ? WHERE day = ? AND channel = ?",
                    (encode_items(kept), day_str, channel),
                )
            row = db.execute(
                "SELECT * FROM digest_delivery WHERE day = ? AND channel = ?",
                (day_str, channel),
            ).fetchone()
            outcome = ClaimOutcome.SETTLED if not kept else ClaimOutcome.SEND
            return outcome, _row_to_delivery(row)
        return ClaimOutcome.SEND, record

    def mark_sent(
        self,
        *,
        day: date,
        channel: str,
        now: datetime,
        reported: Iterable[tuple[str, str, int, int]],
        attempts: int,
    ) -> DeliveryRecord | None:
        """Record confirmed delivery and advance per-channel reported state atomically.

        The row changes only while it is still this worker's: state sending
        and the same attempt number the claim took. Returns None when the
        lease was already lost - nothing is changed, and the caller says so."""
        day_str = day.isoformat()
        now_str = _iso(now)
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                applied = db.execute(
                    """
                    UPDATE digest_delivery
                    SET state = 'sent', last_error = NULL, lease_until = NULL, updated_at = ?
                    WHERE day = ? AND channel = ? AND state = 'sending' AND attempts = ?
                    """,
                    (now_str, day_str, channel, attempts),
                )
                if applied.rowcount == 0:
                    db.execute("COMMIT")
                    return None
                _advance_reported(db, channel, reported, now_str)
                row = db.execute(
                    "SELECT * FROM digest_delivery WHERE day = ? AND channel = ?",
                    (day_str, channel),
                ).fetchone()
                db.execute("COMMIT")
                return _row_to_delivery(row)
            except BaseException:
                db.execute("ROLLBACK")
                raise

    def mark_outcome(
        self,
        *,
        day: date,
        channel: str,
        state: DeliveryState,
        error: str | None,
        now: datetime,
        attempts: int,
    ) -> DeliveryRecord | None:
        """Record a confirmed failure or uncertain outcome for a delivery.

        The row changes only while it is still this worker's: state sending
        and the same attempt number the claim took. Returns None when the
        lease was already lost - nothing is changed, and the caller says so.
        The record keeps the items the claim wrote, so an uncertain outcome
        advances this channel's reported markers for exactly what may have
        been said: it stays quiet while the uncertainty itself keeps being
        surfaced."""
        if state not in (DeliveryState.FAILED, DeliveryState.UNCERTAIN):
            raise ValueError(f"unsupported failure state: {state}")
        day_str = day.isoformat()
        now_str = _iso(now)
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                carried_row = db.execute(
                    "SELECT * FROM digest_delivery WHERE day = ? AND channel = ?",
                    (day_str, channel),
                ).fetchone()
                if carried_row is None:
                    raise ValueError(f"no delivery record for {day_str} {channel}")
                applied = db.execute(
                    """
                    UPDATE digest_delivery
                    SET state = ?, last_error = ?,
                        lease_until = NULL, updated_at = ?
                    WHERE day = ? AND channel = ?
                      AND state = 'sending' AND attempts = ?
                    """,
                    (
                        state.value,
                        _clean_error(error),
                        now_str,
                        day_str,
                        channel,
                        attempts,
                    ),
                )
                if applied.rowcount == 0:
                    db.execute("COMMIT")
                    return None
                carried = carried_row["items_json"]
                if state is DeliveryState.UNCERTAIN:
                    _advance_reported(db, channel, _reported_tuples(carried), now_str)
                updated = db.execute(
                    "SELECT * FROM digest_delivery WHERE day = ? AND channel = ?",
                    (day_str, channel),
                ).fetchone()
                db.execute("COMMIT")
                return _row_to_delivery(updated)
            except BaseException:
                db.execute("ROLLBACK")
                raise

    def close_delivery(
        self,
        *,
        day: date,
        channel: str,
        now: datetime,
        note: str,
        attempts: int,
    ) -> DeliveryRecord | None:
        """Settle a delivery without a send: nothing left is true to deliver.

        The row changes only while it is still this worker's: state sending
        and the same attempt number the claim took. The close gives the
        attempt back - nothing was sent, so nothing was spent - and returns
        None when the lease was already lost, changing nothing."""
        day_str = day.isoformat()
        now_str = _iso(now)
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                applied = _close_claimed_row(
                    db, day_str, channel, _clean_error(note), now_str, attempts
                )
                if applied == 0:
                    db.execute("COMMIT")
                    return None
                row = db.execute(
                    "SELECT * FROM digest_delivery WHERE day = ? AND channel = ?",
                    (day_str, channel),
                ).fetchone()
                db.execute("COMMIT")
                return _row_to_delivery(row)
            except BaseException:
                db.execute("ROLLBACK")
                raise

    def list_deliveries(self, day: date | None = None) -> list[DeliveryRecord]:
        with closing(self._connect()) as db:
            if day is None:
                rows = db.execute("SELECT * FROM digest_delivery ORDER BY day, channel").fetchall()
            else:
                rows = db.execute(
                    "SELECT * FROM digest_delivery WHERE day = ? ORDER BY channel",
                    (day.isoformat(),),
                ).fetchall()
            return [_row_to_delivery(row) for row in rows]

    def list_deliveries_in_state(self, state: DeliveryState) -> list[DeliveryRecord]:
        with closing(self._connect()) as db:
            rows = db.execute(
                "SELECT * FROM digest_delivery WHERE state = ? ORDER BY day, channel",
                (state.value,),
            ).fetchall()
            return [_row_to_delivery(row) for row in rows]

    def list_uncertain_deliveries(self) -> list[DeliveryRecord]:
        return self.list_deliveries_in_state(DeliveryState.UNCERTAIN)

    def list_finding_states(self) -> list[FindingState]:
        with closing(self._connect()) as db:
            rows = db.execute(
                "SELECT * FROM digest_finding_state ORDER BY subject_id, finding_key"
            ).fetchall()
            return [_row_to_finding_state(row) for row in rows]

    def prune_deliveries(self, today: date, *, keep_days: int = DEFAULT_RETENTION_DAYS) -> int:
        """Prune delivery records older than keep_days, whatever their state.

        Uncertainty keeps surfacing only within the retention window; what it
        said already went into the finding state's reported markers, so an
        aged-out uncertain record can never turn into a blind resend."""
        cutoff = (today - timedelta(days=keep_days)).isoformat()
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                cur = db.execute(
                    """
                    DELETE FROM digest_delivery
                    WHERE day < ?
                    """,
                    (cutoff,),
                )
                db.execute("COMMIT")
                return cur.rowcount
            except BaseException:
                db.execute("ROLLBACK")
                raise


def encode_items(items: list[dict[str, object]]) -> str:
    return json.dumps(items, sort_keys=True, separators=(",", ":"))


def decode_items(raw: str) -> list[dict[str, object]]:
    loaded = json.loads(raw)
    if not isinstance(loaded, list):
        raise ValueError("delivery items payload must be a list")
    return loaded
