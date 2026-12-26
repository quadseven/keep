"""Atomic, per-source publication of completed inventory polls."""

from __future__ import annotations

from collections.abc import Iterable

import psycopg
from psycopg.types.json import Jsonb

from keep.model import SourceFailure, SourceRecord, SourceState
from keep.runner import FAILURES_KEPT, _deserialize_observation, _serialize_observation


class ReadingStore:
    def __init__(self, dsn: str):
        self._dsn = dsn

    def _connect(self) -> psycopg.Connection:
        return psycopg.connect(
            self._dsn,
            connect_timeout=5,
            options="-c statement_timeout=10000 -c lock_timeout=5000 -c timezone=UTC",
        )

    def publish(self, attempt: SourceRecord) -> None:
        """Use the source and poll start time as the stable batch key."""
        batch = None
        if attempt.state is SourceState.OK:
            batch = Jsonb([_serialize_observation(item) for item in attempt.observations])
        with self._connect() as db:
            # Serialize competing publishers before checking the high-water mark.
            # The next statement sees the preceding publisher's commit.
            db.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            db.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", (attempt.name,))
            db.execute(
                """
                INSERT INTO source_attempt (source, started_at, state, reason, observations)
                SELECT %s, %s, %s, %s, %s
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
                    attempt.name,
                    attempt.last_attempt,
                ),
            )

    def read(self, names: Iterable[str]) -> tuple[dict[str, SourceRecord], list[SourceFailure]]:
        """Read the latest attempt and last complete batch in one consistent snapshot."""
        records = {name: SourceRecord(name) for name in names}
        with self._connect() as db:
            db.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            rows = db.execute(
                """
                SELECT s.name, a.state, a.reason, a.started_at, good.started_at, good.observations
                FROM unnest(%s::text[]) AS s(name)
                CROSS JOIN LATERAL (
                    SELECT state, reason, started_at FROM source_attempt
                    WHERE source = s.name ORDER BY started_at DESC LIMIT 1
                ) a
                LEFT JOIN LATERAL (
                    SELECT started_at, observations FROM source_attempt
                    WHERE source = s.name AND state = 'ok' ORDER BY started_at DESC LIMIT 1
                ) good ON true
                """,
                (list(records),),
            )
            for name, state, reason, attempted, succeeded, batch in rows:
                records[name] = SourceRecord(
                    name,
                    SourceState(state),
                    reason,
                    attempted,
                    succeeded,
                    [_deserialize_observation(item, name) for item in batch or []],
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
