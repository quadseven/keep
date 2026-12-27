"""Atomic, per-source publication of completed inventory polls."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import psycopg
from psycopg.types.json import Jsonb

from keep.episodes import Episodes, advance
from keep.model import SourceFailure, SourceRecord, SourceState, UpdateEpisode
from keep.runner import FAILURES_KEPT, _deserialize_observation, _serialize_observation


def _episodes(batch: list[dict] | None) -> Episodes:
    return {
        (item["ref"], item["metric"]): UpdateEpisode(
            item["target"], item["seconds"], datetime.fromisoformat(item["confirmed_at"])
        )
        for item in batch or []
    }


def _next_episodes(db: psycopg.Connection, attempt: SourceRecord) -> Jsonb | None:
    if attempt.state is not SourceState.OK or attempt.last_attempt is None:
        return None
    previous = db.execute(
        """
        SELECT (SELECT started_at FROM source_attempt WHERE source = %s
                ORDER BY started_at DESC LIMIT 1), (
            SELECT episodes FROM source_attempt WHERE source = %s AND state = 'ok'
            ORDER BY started_at DESC LIMIT 1
        )
        """,
        (attempt.name, attempt.name),
    ).fetchone()
    # Scalar subqueries yield (None, None) for the first poll.
    last, batch = previous
    clocks = advance(_episodes(batch), last, attempt.last_attempt, attempt.observations)
    return Jsonb(
        [
            {
                "ref": ref,
                "metric": metric,
                "target": clock.target,
                "seconds": clock.seconds,
                "confirmed_at": clock.confirmed_at.isoformat(),
            }
            for (ref, metric), clock in clocks.items()
        ]
    )


@dataclass(frozen=True)
class Claim:
    generation: int
    started_at: datetime
    cleanup_due: bool


class ReadingStore:
    def __init__(self, dsn: str):
        self._dsn = dsn

    def _connect(self) -> psycopg.Connection:
        return psycopg.connect(
            self._dsn,
            connect_timeout=5,
            options="-c statement_timeout=10000 -c lock_timeout=5000 -c timezone=UTC",
        )

    def claim(self, interval: float) -> Claim | None:
        """One short transaction elects the publisher. No lock spans collection."""
        with self._connect() as db:
            row = db.execute(
                """
                INSERT INTO inventory_publisher (generation, started_at, expires_at)
                VALUES (1, statement_timestamp(), statement_timestamp() + %s)
                ON CONFLICT (singleton) DO UPDATE SET
                    generation = inventory_publisher.generation + 1,
                    started_at = excluded.started_at,
                    expires_at = excluded.expires_at,
                    published = false
                WHERE inventory_publisher.expires_at <= excluded.started_at
                RETURNING generation, started_at, cleaned_on IS DISTINCT FROM started_at::date
                """,
                (timedelta(seconds=interval),),
            ).fetchone()
        return Claim(*row) if row else None

    def commit_batch(self, claim: Claim, attempts: list[SourceRecord]) -> bool:
        """Fence the entire source set, including failures, at commit time."""
        if not attempts or any(a.last_attempt != claim.started_at for a in attempts):
            raise ValueError("a batch needs the same start time as its claim")
        with self._connect() as db:
            db.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            held = db.execute(
                """
                SELECT generation FROM inventory_publisher
                WHERE generation = %s AND started_at = %s AND NOT published
                    AND expires_at > clock_timestamp() FOR UPDATE
                """,
                (claim.generation, claim.started_at),
            ).fetchone()
            if not held:
                return False
            for attempt in attempts:
                if not self._insert(db, attempt):
                    db.rollback()
                    return False
            # A large insert or a blocked source lock may have used up the lease.
            written = db.execute(
                """
                UPDATE inventory_publisher SET published = true
                WHERE generation = %s AND expires_at > clock_timestamp()
                """,
                (claim.generation,),
            )
            if written.rowcount != 1:
                db.rollback()
                return False
        return True

    def publish(self, attempt: SourceRecord) -> None:
        """Publish one manual reading, using the existing source high-water mark."""
        with self._connect() as db:
            db.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            self._insert(db, attempt)

    def _insert(self, db: psycopg.Connection, attempt: SourceRecord) -> bool:
        """Serialize source high-water checks within the caller's transaction."""
        batch = None
        if attempt.state is SourceState.OK:
            batch = Jsonb([_serialize_observation(item) for item in attempt.observations])
        db.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", (attempt.name,))
        inserted = db.execute(
            """
            INSERT INTO source_attempt (source, started_at, state, reason, observations, episodes)
            SELECT %s, %s, %s, %s, %s, %s
            WHERE NOT EXISTS (
                SELECT 1 FROM source_attempt WHERE source = %s AND started_at >= %s
            )
            ON CONFLICT (source, started_at) DO NOTHING
            """,
            (
                attempt.name,
                attempt.last_attempt,
                attempt.state.value,
                attempt.reason,
                batch,
                _next_episodes(db, attempt),
                attempt.name,
                attempt.last_attempt,
            ),
        )
        return inserted.rowcount == 1

    def prune(self, now: datetime) -> None:
        """Keep recent detail, one good batch per UTC day and the two live pointers."""
        utc = now.astimezone(UTC)
        with self._connect() as db:
            db.execute(
                """
                WITH ranked AS (
                    SELECT source, started_at,
                        max(started_at) OVER (PARTITION BY source) AS latest,
                        max(started_at) FILTER (WHERE state = 'ok')
                            OVER (PARTITION BY source) AS last_good,
                        max(started_at) FILTER (WHERE state = 'ok')
                            OVER (PARTITION BY source, started_at::date) AS daily
                    FROM source_attempt
                )
                DELETE FROM source_attempt a USING ranked r
                WHERE a.source = r.source AND a.started_at = r.started_at
                    AND r.started_at <= %s
                    AND r.started_at <> r.latest
                    AND r.started_at IS DISTINCT FROM r.last_good
                    AND (r.started_at::date <= %s OR r.started_at IS DISTINCT FROM r.daily)
                """,
                (utc - timedelta(days=30), utc.date() - timedelta(days=90)),
            )

            db.execute(
                """
                UPDATE inventory_publisher SET cleaned_on = %s
                WHERE started_at::date = %s AND published
                """,
                (utc.date(), utc.date()),
            )

    def read(self, names: Iterable[str]) -> tuple[dict[str, SourceRecord], list[SourceFailure]]:
        """Read the latest attempt and last complete batch in one consistent snapshot."""
        records = {name: SourceRecord(name) for name in names}
        with self._connect() as db:
            db.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            rows = db.execute(
                """
                SELECT s.name, a.state, a.reason, a.started_at,
                       good.started_at, good.observations, good.episodes
                FROM unnest(%s::text[]) AS s(name)
                CROSS JOIN LATERAL (
                    SELECT state, reason, started_at FROM source_attempt
                    WHERE source = s.name ORDER BY started_at DESC LIMIT 1
                ) a
                LEFT JOIN LATERAL (
                    SELECT started_at, observations, episodes FROM source_attempt
                    WHERE source = s.name AND state = 'ok' ORDER BY started_at DESC LIMIT 1
                ) good ON true
                """,
                (list(records),),
            )
            for name, state, reason, attempted, succeeded, batch, clocks in rows:
                records[name] = SourceRecord(
                    name,
                    SourceState(state),
                    reason,
                    attempted,
                    succeeded,
                    [_deserialize_observation(item, name) for item in batch or []],
                    _episodes(clocks),
                )
            failures = db.execute(
                """
                SELECT source, started_at, reason FROM source_attempt
                WHERE state = 'failed' AND source = ANY(%s)
                ORDER BY started_at DESC, source LIMIT %s
                """,
                (list(records), FAILURES_KEPT),
            ).fetchall()
        return records, [SourceFailure(*row) for row in reversed(failures)]
