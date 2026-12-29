"""Tests for the daily change digest and critical vulnerability email (#108)."""

from __future__ import annotations

import contextlib
import inspect
import json
import logging
import sqlite3
import ssl
import threading
from contextlib import contextmanager
from dataclasses import replace
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import pytest

from fixtures import mac
from keep import digest as digest_module
from keep import net
from keep.digest import (
    DIGEST_SOURCES,
    Acknowledgement,
    DeliveryError,
    DigestItem,
    DigestMessage,
    WebhookSender,
    deliver_daily_digest,
    load_acknowledgements,
)
from keep.digest_store import DeliveryState, DigestStore, decode_items, encode_items
from keep.inventory import Finding, Severity, build
from keep.links import Destinations
from keep.model import (
    ConnectorBuildReport,
    ImageScanReport,
    Kind,
    Observation,
    SourceError,
    SourceRecord,
    SourceState,
    UpdateEpisode,
    VulnerabilityMatch,
)
from test_net import Server, http

SCHEMA = Path(__file__).resolve().parents[1] / "src/keep/security.sql"

DAY1 = datetime(2026, 1, 10, 14, 0, tzinfo=UTC)
DAY2 = DAY1 + timedelta(days=1)
DAY3 = DAY1 + timedelta(days=2)
DAY4 = DAY1 + timedelta(days=3)
DAY5 = DAY1 + timedelta(days=4)
DAY6 = DAY1 + timedelta(days=5)


def _obs(
    name: str = "TEST-HOST-1",
    *,
    source: str = "Action1",
    ref: str = "TEST-REF-1",
    serial: str = "TEST-SERIAL-0001",
    kind: Kind = Kind.COMPUTER,
    online: bool | None = True,
    updates_critical: int | None = 0,
    updates_other: int | None = 0,
    vulns_critical: int | None = 0,
    vulns_other: int | None = 0,
    reboot_required: bool | None = False,
    firmware_pending: bool | None = None,
    firmware_target: str | None = None,
    link: str | None = "https://console.example.com/device/1",
    at: datetime = DAY1,
) -> Observation:
    return Observation(
        source=source,
        ref=ref,
        observed_at=at,
        kind=kind,
        name=name,
        serial=serial,
        macs=(mac(1),),
        online=online,
        updates_critical=updates_critical,
        updates_other=updates_other,
        vulns_critical=vulns_critical,
        vulns_other=vulns_other,
        reboot_required=reboot_required,
        firmware_pending=firmware_pending,
        firmware_target=firmware_target,
        link=link,
    )


def _ok(*observations: Observation, name: str = "Action1", at: datetime = DAY1, episodes=None):
    return SourceRecord(
        name=name,
        state=SourceState.OK,
        last_attempt=at,
        last_success=at,
        observations=list(observations),
        episodes=dict(episodes or {}),
    )


def _failed(
    *observations: Observation,
    name: str = "Action1",
    at: datetime = DAY2,
    last_success: datetime | None = DAY1,
    reason: str = "timed out",
) -> SourceRecord:
    return SourceRecord(
        name=name,
        state=SourceState.FAILED,
        reason=reason,
        last_attempt=at,
        last_success=last_success,
        observations=list(observations),
    )


def _unconfigured(
    *observations: Observation, name: str = "Beszel", at: datetime = DAY2
) -> SourceRecord:
    return SourceRecord(
        name=name,
        state=SourceState.NOT_CONFIGURED,
        reason="missing appliance token",
        last_attempt=at,
        observations=list(observations),
    )


class _RecordingSender:
    def __init__(self, outcomes: list[Exception | None] | None = None):
        self.sent: list[DigestMessage] = []
        self._outcomes = list(outcomes or [])
        self._lock = threading.Lock()

    def __call__(self, message: DigestMessage) -> None:
        with self._lock:
            self.sent.append(message)
            outcome = self._outcomes.pop(0) if self._outcomes else None
        if outcome is not None:
            raise outcome


def test_a_new_finding_appears_once_in_chat_and_never_in_email(tmp_path: Path):
    # Ticket #108 box 1: a new finding is reported once, in chat only - no email.
    store = DigestStore(tmp_path / "digest.sqlite3")
    chat = _RecordingSender()
    email = _RecordingSender()
    day1_rec = _ok(
        _obs(updates_other=3, at=DAY1),
        at=DAY1,
        episodes={("TEST-REF-1", "updates_other"): UpdateEpisode(None, 0, DAY1)},
    )
    res1 = deliver_daily_digest([day1_rec], DAY1, store, chat_sender=chat, email_sender=email)
    assert res1.chat_status == DeliveryState.SENT
    assert res1.email_status is None
    assert len(chat.sent) == 1
    assert len(email.sent) == 0
    assert chat.sent[0].items[0].finding_key == "updates"
    assert chat.sent[0].items[0].severity == "medium"


def test_age_alone_never_escalates_or_resends_a_finding(tmp_path: Path):
    # Ticket #108 box 1: the same finding, ten confirmed days behind, stays
    # quiet: age alone is not a change, and nothing goes to email.
    store = DigestStore(tmp_path / "digest.sqlite3")
    chat = _RecordingSender()
    email = _RecordingSender()
    day1_rec = _ok(
        _obs(updates_other=3, at=DAY1),
        at=DAY1,
        episodes={("TEST-REF-1", "updates_other"): UpdateEpisode(None, 0, DAY1)},
    )
    deliver_daily_digest([day1_rec], DAY1, store, chat_sender=chat, email_sender=email)
    day2_rec = _ok(
        _obs(updates_other=3, at=DAY2),
        at=DAY2,
        episodes={("TEST-REF-1", "updates_other"): UpdateEpisode(None, 10 * 86400, DAY2)},
    )
    res2 = deliver_daily_digest([day2_rec], DAY2, store, chat_sender=chat, email_sender=email)
    assert res2.chat_status is None
    assert len(chat.sent) == 1
    assert len(email.sent) == 0


def test_a_worsened_finding_reports_once_then_quiets_at_the_same_severity(tmp_path: Path):
    # Ticket #108 box 1: worsening to HIGH reports once in chat (still no email);
    # the next day at the same severity, even with a bigger count, stays quiet.
    store = DigestStore(tmp_path / "digest.sqlite3")
    chat = _RecordingSender()
    email = _RecordingSender()
    day1_rec = _ok(
        _obs(updates_other=3, at=DAY1),
        at=DAY1,
        episodes={("TEST-REF-1", "updates_other"): UpdateEpisode(None, 0, DAY1)},
    )
    deliver_daily_digest([day1_rec], DAY1, store, chat_sender=chat, email_sender=email)
    day3_rec = _ok(_obs(updates_critical=1, updates_other=3, at=DAY3), at=DAY3)
    res3 = deliver_daily_digest([day3_rec], DAY3, store, chat_sender=chat, email_sender=email)
    assert res3.chat_status == DeliveryState.SENT
    assert res3.email_status is None
    assert len(chat.sent) == 2
    assert chat.sent[1].items[0].severity == "high"
    assert len(email.sent) == 0
    day4_rec = _ok(_obs(updates_critical=2, updates_other=3, at=DAY4), at=DAY4)
    res4 = deliver_daily_digest([day4_rec], DAY4, store, chat_sender=chat, email_sender=email)
    assert res4.chat_status is None
    assert len(chat.sent) == 2


def test_a_finding_that_improves_and_worsens_again_is_told_again(tmp_path: Path):
    # A finding that worsens, improves and worsens again inside one episode
    # is a worsening the second time: on a confirmed day the chat marker
    # follows the finding down, so the return to HIGH is told again.
    store = DigestStore(tmp_path / "flap.sqlite3")
    chat = _RecordingSender()
    email = _RecordingSender()
    deliver_daily_digest(
        [
            _ok(
                _obs(updates_other=3, at=DAY1),
                at=DAY1,
                episodes={("TEST-REF-1", "updates_other"): UpdateEpisode(None, 0, DAY1)},
            )
        ],
        DAY1,
        store,
        chat_sender=chat,
        email_sender=email,
    )
    res3 = deliver_daily_digest(
        [_ok(_obs(updates_critical=1, updates_other=3, at=DAY3), at=DAY3)],
        DAY3,
        store,
        chat_sender=chat,
        email_sender=email,
    )
    assert res3.chat_status == DeliveryState.SENT
    res4 = deliver_daily_digest(
        [_ok(_obs(updates_other=3, at=DAY4), at=DAY4)],
        DAY4,
        store,
        chat_sender=chat,
        email_sender=email,
    )
    assert res4.chat_status is None  # the improvement itself says nothing
    res5 = deliver_daily_digest(
        [_ok(_obs(updates_critical=1, updates_other=3, at=DAY5), at=DAY5)],
        DAY5,
        store,
        chat_sender=chat,
        email_sender=email,
    )
    assert res5.chat_status == DeliveryState.SENT  # the second worsening is told
    assert len(chat.sent) == 3
    assert chat.sent[2].items[0].severity == "high"
    assert len(email.sent) == 0


def test_a_critical_vulnerability_that_improves_and_worsens_again_emails_again(tmp_path: Path):
    # A critical vulnerability that improves and worsens again inside one
    # episode qualifies again: a confirmed day that reads it below critical
    # opens the email marker, and the return to critical sends a second mail.
    store = DigestStore(tmp_path / "flap-mail.sqlite3")
    chat = _RecordingSender()
    email = _RecordingSender()
    deliver_daily_digest(
        [
            _ok(
                _obs(online=False, updates_critical=2, vulns_critical=1, vulns_other=4, at=DAY1),
                at=DAY1,
            )
        ],
        DAY1,
        store,
        chat_sender=chat,
        email_sender=email,
    )
    assert len(email.sent) == 1
    res3 = deliver_daily_digest(
        [_ok(_obs(online=False, updates_critical=2, vulns_other=4, at=DAY3), at=DAY3)],
        DAY3,
        store,
        chat_sender=chat,
        email_sender=email,
    )
    assert res3.email_status is None  # the improvement says nothing; the marker opens
    res4 = deliver_daily_digest(
        [
            _ok(
                _obs(online=False, updates_critical=2, vulns_critical=1, vulns_other=4, at=DAY4),
                at=DAY4,
            )
        ],
        DAY4,
        store,
        chat_sender=chat,
        email_sender=email,
    )
    assert res4.email_status == DeliveryState.SENT
    assert len(email.sent) == 2


def test_a_missing_count_between_two_critical_days_never_opens_the_email_again(
    tmp_path: Path,
):
    # Only a confirmed day may move a marker: a count that is missing leaves
    # the device unproved. Critical, then a day with the critical count
    # absent, then critical again - one email, not two.
    store = DigestStore(tmp_path / "missing-count.sqlite3")
    chat = _RecordingSender()
    email = _RecordingSender()
    deliver_daily_digest(
        [
            _ok(
                _obs(online=False, updates_critical=2, vulns_critical=1, vulns_other=4, at=DAY1),
                at=DAY1,
            )
        ],
        DAY1,
        store,
        chat_sender=chat,
        email_sender=email,
    )
    assert len(email.sent) == 1
    res2 = deliver_daily_digest(
        [
            _ok(
                _obs(online=False, updates_critical=2, vulns_critical=None, vulns_other=4, at=DAY2),
                at=DAY2,
            )
        ],
        DAY2,
        store,
        chat_sender=chat,
        email_sender=email,
    )
    assert res2.email_status is None
    res3 = deliver_daily_digest(
        [
            _ok(
                _obs(online=False, updates_critical=2, vulns_critical=1, vulns_other=4, at=DAY3),
                at=DAY3,
            )
        ],
        DAY3,
        store,
        chat_sender=chat,
        email_sender=email,
    )
    assert res3.email_status is None  # the absent count never opened the marker
    assert len(email.sent) == 1


def _medium_update_acks(tmp_path: Path) -> list[Acknowledgement]:
    """One medium updates acknowledgement; a malformed entry rides along and is ignored."""
    subject_id = build([_ok(_obs(updates_other=2))], DAY1).attention[0].id
    ack_path = tmp_path / "acks.json"
    ack_path.write_text(
        json.dumps(
            {
                "acknowledgements": [
                    {
                        "subject": subject_id,
                        "finding": "updates",
                        "severity": "medium",
                        "acknowledged_on": "2026-01-10",
                        "reason": "Scheduled maintenance window",
                    },
                    {"subject": subject_id, "finding": "offline", "severity": "bogus"},
                ]
            }
        ),
        encoding="utf-8",
    )
    return load_acknowledgements(ack_path)


def test_an_acknowledged_finding_stays_quiet_until_it_escalates(tmp_path: Path):
    # Ticket #108 box 1: the operator acknowledged the finding outside the app;
    # an unchanged acknowledged item stays quiet until it escalates.
    store = DigestStore(tmp_path / "digest.sqlite3")
    chat = _RecordingSender()
    email = _RecordingSender()
    acks = _medium_update_acks(tmp_path)
    res1 = deliver_daily_digest(
        [_ok(_obs(updates_other=2, at=DAY1), at=DAY1)],
        DAY1,
        store,
        chat_sender=chat,
        email_sender=email,
        acknowledgements=acks,
    )
    assert res1.chat_status is None
    assert len(chat.sent) == 0
    res2 = deliver_daily_digest(
        [_ok(_obs(updates_critical=1, updates_other=2, at=DAY2), at=DAY2)],
        DAY2,
        store,
        chat_sender=chat,
        email_sender=email,
        acknowledgements=acks,
    )
    assert res2.chat_status == DeliveryState.SENT
    assert len(chat.sent) == 1
    assert chat.sent[0].items[0].severity == "high"


def test_a_recurrence_after_a_confirmed_recovery_is_told_again(tmp_path: Path):
    # Ticket #108 box 1: after a confirmed recovery ends the acknowledged
    # episode, a recurrence is a new episode the old acknowledgement does
    # not suppress.
    store = DigestStore(tmp_path / "digest.sqlite3")
    chat = _RecordingSender()
    email = _RecordingSender()
    acks = _medium_update_acks(tmp_path)
    res1 = deliver_daily_digest(
        [_ok(_obs(updates_other=2, at=DAY1), at=DAY1)],
        DAY1,
        store,
        chat_sender=chat,
        email_sender=email,
        acknowledgements=acks,
    )
    assert res1.chat_status is None
    assert len(chat.sent) == 0
    res3 = deliver_daily_digest(
        [_ok(_obs(updates_critical=0, updates_other=0, at=DAY3), at=DAY3)],
        DAY3,
        store,
        chat_sender=chat,
        email_sender=email,
        acknowledgements=acks,
    )
    assert res3.chat_status is None
    assert len(chat.sent) == 0
    res4 = deliver_daily_digest(
        [_ok(_obs(updates_other=1, at=DAY4), at=DAY4)],
        DAY4,
        store,
        chat_sender=chat,
        email_sender=email,
        acknowledgements=acks,
    )
    assert res4.chat_status == DeliveryState.SENT
    assert len(chat.sent) == 1
    assert chat.sent[0].items[0].episode == 2
    assert chat.sent[0].items[0].severity == "medium"


def test_a_wholly_unreadable_acknowledgements_file_yields_no_acks(tmp_path: Path, caplog):
    # A whole-file failure - corrupt JSON, a wrong top-level shape, an unreadable
    # path - must not raise into the run: skip the file, warn, and deliver with
    # nothing acknowledged. Losing a day of acknowledgements makes acknowledged
    # items re-appear, loud, while a dead run would silence the day's alerts.
    ack_path = tmp_path / "acks.json"
    with caplog.at_level(logging.WARNING, logger="keep.digest"):
        ack_path.write_text("{not json", encoding="utf-8")
        assert load_acknowledgements(ack_path) == []
        ack_path.write_text("5", encoding="utf-8")
        assert load_acknowledgements(ack_path) == []
        ack_path.write_text('{"acknowledgements": 5}', encoding="utf-8")
        assert load_acknowledgements(ack_path) == []
        assert load_acknowledgements(tmp_path) == []  # a directory cannot be read
    assert any("ignored_unreadable_acknowledgements" in rec.getMessage() for rec in caplog.records)


def test_a_broken_acknowledgements_file_does_not_kill_the_run(tmp_path: Path, monkeypatch):
    # The digest must still go out when the acknowledgements file is broken:
    # the run proceeds with nothing acknowledged instead of dying.
    state_db = tmp_path / "state.sqlite3"
    ack_path = tmp_path / "acks.json"
    ack_path.write_text("{not json", encoding="utf-8")
    sent_urls: list[str] = []

    class _FakeReadingStore:
        def __init__(self, dsn: str):
            self.dsn = dsn

        def read(self, names):
            return {
                name: _ok(_obs(vulns_critical=1, at=DAY1), name=name, at=DAY1)
                for name in DIGEST_SOURCES
            }, []

    def fake_fetch_json(url, *, headers=None, body=None, trust_pem=None, any_success=False):
        sent_urls.append(url)
        return {"ok": True}

    monkeypatch.setattr(digest_module, "ReadingStore", _FakeReadingStore)
    monkeypatch.setattr(digest_module, "fetch_json", fake_fetch_json)

    code = digest_module.run_from_env(
        {
            "KEEP_INVENTORY_DSN": "postgresql://localhost/test",
            "KEEP_DIGEST_STATE_DB": str(state_db),
            "KEEP_ACKNOWLEDGEMENTS_FILE": str(ack_path),
            "KEEP_DIGEST_CHAT_URL": "https://hooks.example.com/chat",
            "KEEP_DIGEST_EMAIL_URL": "https://hooks.example.com/email",
        },
        now=DAY1,
    )
    assert code == 0
    assert sent_urls == ["https://hooks.example.com/chat", "https://hooks.example.com/email"]


def test_high_chat_findings_never_qualify_for_email(tmp_path: Path):
    # Ticket #108 box 2: HIGH offline and HIGH updates go to chat only; a
    # MEDIUM vulnerability never qualifies for the critical email.
    store = DigestStore(tmp_path / "digest.sqlite3")
    chat = _RecordingSender()
    email = _RecordingSender()
    rec1 = _ok(_obs(online=False, updates_critical=2, vulns_other=4, at=DAY1), at=DAY1)
    res1 = deliver_daily_digest([rec1], DAY1, store, chat_sender=chat, email_sender=email)
    assert res1.chat_status == DeliveryState.SENT
    assert res1.email_status is None
    assert len(chat.sent) == 1
    assert len(email.sent) == 0


def test_an_unconfirmed_read_keeps_the_vuln_episode_active_and_emails_nothing(tmp_path: Path):
    # Ticket #108 box 2: a failed read carrying the stale critical vuln is not
    # a confirmation, and an unknown count is not a recovery: no email, and
    # the episode stays active through both.
    store = DigestStore(tmp_path / "digest.sqlite3")
    chat = _RecordingSender()
    email = _RecordingSender()
    rec1 = _ok(_obs(online=False, updates_critical=2, vulns_other=4, at=DAY1), at=DAY1)
    deliver_daily_digest([rec1], DAY1, store, chat_sender=chat, email_sender=email)
    rec2 = _failed(_obs(vulns_critical=2, at=DAY1), at=DAY2, last_success=DAY1)
    res2 = deliver_daily_digest([rec2], DAY2, store, chat_sender=chat, email_sender=email)
    assert res2.chat_status is None
    assert res2.email_status is None
    assert len(email.sent) == 0
    [state] = [s for s in store.list_finding_states() if s.finding_key == "vulnerability"]
    assert state.status == "active"
    rec6 = _ok(
        _obs(online=False, updates_critical=2, vulns_critical=None, vulns_other=None, at=DAY6),
        at=DAY6,
    )
    deliver_daily_digest([rec6], DAY6, store, chat_sender=chat, email_sender=email)
    [state] = [s for s in store.list_finding_states() if s.finding_key == "vulnerability"]
    assert state.status == "active"


def test_a_confirmed_worsening_emails_once_and_no_retry_fakes_more(tmp_path: Path):
    # Ticket #108 box 2: a confirmed MEDIUM -> CRITICAL worsening sends exactly
    # one email; a failed read afterwards fakes no recovery, and the next OK
    # read of the same vuln sends no duplicate.
    store = DigestStore(tmp_path / "digest.sqlite3")
    chat = _RecordingSender()
    email = _RecordingSender()
    rec1 = _ok(_obs(online=False, updates_critical=2, vulns_other=4, at=DAY1), at=DAY1)
    deliver_daily_digest([rec1], DAY1, store, chat_sender=chat, email_sender=email)
    rec3 = _ok(
        _obs(online=False, updates_critical=2, vulns_critical=1, vulns_other=4, at=DAY3), at=DAY3
    )
    res3 = deliver_daily_digest([rec3], DAY3, store, chat_sender=chat, email_sender=email)
    assert res3.chat_status == DeliveryState.SENT
    assert res3.email_status == DeliveryState.SENT
    assert len(email.sent) == 1
    assert len(email.sent[0].items) == 1
    assert email.sent[0].items[0].finding_key == "vulnerability"
    assert email.sent[0].items[0].severity == "critical"
    rec4 = _failed(at=DAY4, last_success=DAY3)
    deliver_daily_digest([rec4], DAY4, store, chat_sender=chat, email_sender=email)
    rec5 = _ok(
        _obs(online=False, updates_critical=2, vulns_critical=1, vulns_other=4, at=DAY5), at=DAY5
    )
    res5 = deliver_daily_digest([rec5], DAY5, store, chat_sender=chat, email_sender=email)
    assert res5.chat_status is None
    assert res5.email_status is None
    assert len(email.sent) == 1


def test_a_failed_read_never_shows_a_recovered_device_as_healthy(tmp_path: Path):
    # Ticket #108: the silence of a failed source is not health. A device whose
    # findings vanished only because its only source failed must not recover,
    # and must re-report as a new episode only after a truly confirmed recovery.
    store = DigestStore(tmp_path / "silence.sqlite3")
    chat = _RecordingSender()
    email = _RecordingSender()

    # Day 1: offline finding confirmed.
    deliver_daily_digest(
        [_ok(_obs(online=False, at=DAY1), at=DAY1)],
        DAY1,
        store,
        chat_sender=chat,
        email_sender=email,
    )
    assert len(chat.sent) == 1

    # Day 2: the source fails while carrying the stale offline reading: quiet, active.
    res2 = deliver_daily_digest(
        [_failed(_obs(online=False, at=DAY1), at=DAY2, last_success=DAY1)],
        DAY2,
        store,
        chat_sender=chat,
        email_sender=email,
    )
    assert res2.chat_status is None
    assert len(chat.sent) == 1
    [state] = store.list_finding_states()
    assert (state.finding_key, state.status) == ("offline", "active")

    # Day 3: the source comes back OK and the device is truly online: confirmed recovery.
    res3 = deliver_daily_digest(
        [_ok(_obs(online=True, at=DAY3), at=DAY3)],
        DAY3,
        store,
        chat_sender=chat,
        email_sender=email,
    )
    assert res3.chat_status is None
    [state] = store.list_finding_states()
    assert (state.finding_key, state.status) == ("offline", "recovered")

    # Day 4: offline again -> a new episode reports once.
    res4 = deliver_daily_digest(
        [_ok(_obs(online=False, at=DAY4), at=DAY4)],
        DAY4,
        store,
        chat_sender=chat,
        email_sender=email,
    )
    assert res4.chat_status == DeliveryState.SENT
    assert chat.sent[1].items[0].episode == 2


def test_two_racing_workers_for_one_day_never_duplicate_dispatch(tmp_path: Path):
    # Ticket #108 box 2: two workers racing for one day never generate duplicate dispatch.
    db_path = tmp_path / "race.sqlite3"
    # Pre-initialize schema once before threads race.
    DigestStore(db_path)

    chat = _RecordingSender()
    email = _RecordingSender()
    record = _ok(_obs(vulns_critical=2, at=DAY1), at=DAY1)
    barrier = threading.Barrier(2, timeout=5)
    errors: list[Exception] = []

    def worker() -> None:
        try:
            worker_store = DigestStore(db_path)
            barrier.wait()
            deliver_daily_digest(
                [record],
                DAY1,
                worker_store,
                chat_sender=chat,
                email_sender=email,
            )
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10)

    assert errors == []
    assert len(chat.sent) == 1
    assert len(email.sent) == 1
    deliveries = _delivery_rows(DigestStore(db_path), date(2026, 1, 10))
    assert {(d.channel, d.state, d.attempts) for d in deliveries} == {
        ("chat", DeliveryState.SENT, 1),
        ("email", DeliveryState.SENT, 1),
    }


def test_a_restart_retries_only_the_confirmed_failure_and_never_resends_chat(tmp_path: Path):
    # Ticket #108 box 3: after a partial delivery and a restart, the succeeded
    # channel is never resent and the confirmed failure is retried once.
    db_path = tmp_path / "partial.sqlite3"
    record = _ok(_obs(vulns_critical=3, at=DAY1), at=DAY1)

    chat1 = _RecordingSender([None])
    email1 = _RecordingSender([DeliveryError("connection failed", uncertain=False)])
    res1 = deliver_daily_digest(
        [record], DAY1, DigestStore(db_path), chat_sender=chat1, email_sender=email1
    )
    assert res1.chat_status == DeliveryState.SENT
    assert res1.email_status == DeliveryState.FAILED
    assert len(chat1.sent) == 1
    assert len(email1.sent) == 1

    # Simulated restart: fresh DigestStore against the same database.
    chat2 = _RecordingSender([None])
    email2 = _RecordingSender([None])
    res2 = deliver_daily_digest(
        [record],
        DAY1 + timedelta(minutes=5),
        DigestStore(db_path),
        chat_sender=chat2,
        email_sender=email2,
    )
    assert res2.chat_status == DeliveryState.SENT
    assert res2.email_status == DeliveryState.SENT
    # Chat was already confirmed sent -> 0 sends after restart.
    assert len(chat2.sent) == 0
    # Email had a confirmed failure -> retried once after restart and succeeded.
    assert len(email2.sent) == 1


def test_a_retried_day_keeps_exactly_one_delivery_record_per_channel(tmp_path: Path):
    # Ticket #108 box 3: retry or not, one bounded delivery record per channel
    # and day - the retry advances the same record instead of adding one.
    db_path = tmp_path / "partial.sqlite3"
    record = _ok(_obs(vulns_critical=3, at=DAY1), at=DAY1)
    deliver_daily_digest(
        [record],
        DAY1,
        DigestStore(db_path),
        chat_sender=_RecordingSender([None]),
        email_sender=_RecordingSender([DeliveryError("connection failed", uncertain=False)]),
    )
    deliver_daily_digest(
        [record],
        DAY1 + timedelta(minutes=5),
        DigestStore(db_path),
        chat_sender=_RecordingSender([None]),
        email_sender=_RecordingSender([None]),
    )
    deliveries = {d.channel: d for d in _delivery_rows(DigestStore(db_path), date(2026, 1, 10))}
    assert set(deliveries) == {"chat", "email"}
    assert deliveries["chat"].attempts == 1
    assert deliveries["chat"].state == DeliveryState.SENT
    assert deliveries["email"].attempts == 2
    assert deliveries["email"].state == DeliveryState.SENT


def test_an_uncertain_timeout_surfaces_uncertainty_and_never_resends(tmp_path: Path):
    # Ticket #108 box 3: an uncertain transport timeout is surfaced, not
    # classified as failure, and a restart never blindly resends the message
    # the peer may already have received.
    db_path = tmp_path / "uncertain.sqlite3"
    record = _ok(_obs(vulns_critical=1, at=DAY1), at=DAY1)
    chat1 = _RecordingSender([DeliveryError("timed out", uncertain=True)])
    res1 = deliver_daily_digest(
        [record],
        DAY1,
        DigestStore(db_path),
        chat_sender=chat1,
        email_sender=_RecordingSender([None]),
    )
    assert res1.chat_status == DeliveryState.UNCERTAIN
    assert res1.email_status == DeliveryState.SENT
    assert len(res1.uncertain) == 1
    assert res1.uncertain[0].channel == "chat"
    assert res1.uncertain[0].last_error == "timed out"

    # Restart: must NOT blindly resend chat, and must continue surfacing uncertainty.
    chat2 = _RecordingSender([None])
    res2 = deliver_daily_digest(
        [record],
        DAY1 + timedelta(minutes=10),
        DigestStore(db_path),
        chat_sender=chat2,
        email_sender=_RecordingSender([None]),
    )
    assert len(chat2.sent) == 0
    assert res2.chat_status == DeliveryState.UNCERTAIN
    assert len(res2.uncertain) == 1
    assert res2.uncertain[0].attempts == 1


def test_an_uncertain_day_that_goes_by_still_surfaces_its_uncertainty(tmp_path: Path):
    # Ticket #108 box 3: even on the next UTC day, the held uncertain
    # transition is still surfaced, not resent, and never dropped.
    db_path = tmp_path / "uncertain.sqlite3"
    record = _ok(_obs(vulns_critical=1, at=DAY1), at=DAY1)
    deliver_daily_digest(
        [record],
        DAY1,
        DigestStore(db_path),
        chat_sender=_RecordingSender([DeliveryError("timed out", uncertain=True)]),
        email_sender=_RecordingSender([None]),
    )
    chat_next_day = _RecordingSender([None])
    res_next_day = deliver_daily_digest(
        [record],
        DAY2,
        DigestStore(db_path),
        chat_sender=chat_next_day,
        email_sender=_RecordingSender([None]),
    )
    assert len(chat_next_day.sent) == 0
    assert len(res_next_day.uncertain) == 1
    assert res_next_day.uncertain[0].day == date(2026, 1, 10)


def test_a_crash_mid_send_becomes_uncertain_after_the_lease_expires(tmp_path: Path):
    # Ticket #108 box 3: a simulated process crash while holding an active
    # 'sending' claim leaves the carried item behind; after the lease expires
    # the interrupted send becomes UNCERTAIN and is never resent.
    crash_db = tmp_path / "crash.sqlite3"
    record = _ok(_obs(vulns_critical=1, at=DAY1), at=DAY1)
    store = DigestStore(crash_db)
    subject_id = build([record], DAY1).attention[0].id
    in_flight = DigestItem(
        subject_id=subject_id,
        subject_name="TEST-HOST-1",
        finding_key="vulnerability",
        episode=1,
        severity="critical",
        severity_rank=4,
        summary="1 critical vulnerabilities",
        action="Review critical vulnerability",
        link=None,
    )
    outcome, claimed = store.prepare_delivery(
        day=date(2026, 1, 10),
        channel="chat",
        items_json=encode_items([in_flight.to_dict()]),
        now=DAY1,
        lease_seconds=60,
        max_attempts=3,
    )
    assert outcome.name == "SEND" and claimed is not None and claimed.attempts == 1

    # Restart after the lease expires: interrupted send becomes UNCERTAIN, never resent.
    chat3 = _RecordingSender([None])
    res3 = deliver_daily_digest(
        [record],
        DAY1 + timedelta(minutes=5),
        DigestStore(crash_db),
        chat_sender=chat3,
        email_sender=_RecordingSender([None]),
    )
    assert len(chat3.sent) == 0
    assert res3.chat_status == DeliveryState.UNCERTAIN
    assert len(res3.uncertain) == 1
    assert res3.uncertain[0].channel == "chat"


def test_confirmed_failure_respects_retry_bound_and_prunes_old_records(tmp_path: Path):
    # Ticket #108 box 3: bounded retries and bounded delivery record retention.
    db_path = tmp_path / "bounded.sqlite3"
    record = _ok(_obs(updates_critical=1, at=DAY1), at=DAY1)
    chat = _RecordingSender(
        [
            DeliveryError("connection failed", uncertain=False),
            DeliveryError("connection failed", uncertain=False),
            DeliveryError("connection failed", uncertain=False),
            None,
        ]
    )

    for step in range(4):
        deliver_daily_digest(
            [record],
            DAY1 + timedelta(minutes=step),
            DigestStore(db_path),
            chat_sender=chat,
            email_sender=_RecordingSender(),
            max_attempts=3,
        )

    # Stopped after 3 attempts; the 4th call did not invoke the sender.
    assert len(chat.sent) == 3
    [delivery] = _delivery_rows(DigestStore(db_path), date(2026, 1, 10))
    assert delivery.attempts == 3
    assert delivery.state == DeliveryState.FAILED

    # Pruning older than 90 days removes old finalized records while preserving recent ones.
    store = DigestStore(db_path)
    store.prune_deliveries(date(2026, 5, 1), keep_days=90)
    assert _delivery_rows(store, date(2026, 1, 10)) == []


def test_webhook_sender_classifies_confirmed_vs_uncertain_errors(monkeypatch):
    # Ticket #108: classification travels on the error's field, not its text.
    # The sender asks net for the lenient success reading (any 2xx, JSON or not);
    # the collectors keep the strict one.
    from keep import digest as digest_module

    calls: list[dict] = []

    def fake_fetch_json(url, *, headers=None, body=None, trust_pem=None, any_success=False):
        calls.append({"url": url, "body": body, "any_success": any_success})
        return {"ok": True}

    monkeypatch.setattr(digest_module, "fetch_json", fake_fetch_json)
    sender = WebhookSender("https://hooks.example.com/digest")
    msg = DigestMessage(
        day=date(2026, 1, 10),
        channel="chat",
        items=(),
        text="Daily digest",
    )
    sender(msg)
    assert len(calls) == 1
    assert calls[0]["url"] == "https://hooks.example.com/digest"
    assert calls[0]["any_success"] is True

    def raises(error):
        def boom(*a, **kw):
            raise error

        return boom

    # The field decides: known-not-delivered is a confirmed failure, safe to retry.
    monkeypatch.setattr(
        digest_module,
        "fetch_json",
        raises(SourceError("refused: not an https URL", uncertain=False)),
    )
    with pytest.raises(DeliveryError) as exc_info:
        sender(msg)
    assert exc_info.value.uncertain is False

    # The peer may have taken the message: uncertain, never blindly retried.
    monkeypatch.setattr(
        digest_module,
        "fetch_json",
        raises(SourceError("timed out", uncertain=True)),
    )
    with pytest.raises(DeliveryError) as exc_info:
        sender(msg)
    assert exc_info.value.uncertain is True


def test_digest_payload_omits_unsafe_links_and_personal_or_hardware_identifiers(tmp_path: Path):
    # Ticket #108 & v1 contract: safe HTTPS links only and no personal/hardware data.
    store = DigestStore(tmp_path / "safe.sqlite3")
    chat = _RecordingSender()
    email = _RecordingSender()
    bad_link_obs = _obs(
        "TEST-SERVER",
        serial="TEST-SERIAL-9999",
        vulns_critical=2,
        link="javascript:alert(1)",
        at=DAY1,
    )
    deliver_daily_digest(
        [_ok(bad_link_obs, at=DAY1)], DAY1, store, chat_sender=chat, email_sender=email
    )
    payload_text = json.dumps(chat.sent[0].to_payload())
    assert "javascript:" not in payload_text
    assert "TEST-SERIAL-9999" not in payload_text
    assert mac(1) not in payload_text
    assert chat.sent[0].items[0].link is None


def test_the_digest_link_passes_the_allowlist(tmp_path: Path):
    # Ticket #108: the reviewed-host list gates the digest too - one rule, no side door.
    store = DigestStore(tmp_path / "gated.sqlite3")
    chat = _RecordingSender()
    destinations = Destinations(allowed_hosts=frozenset({"console.example.com"}))
    records = [
        _ok(
            _obs(
                "TEST-GATED",
                serial="TEST-SERIAL-0071",
                vulns_critical=1,
                link="https://unlisted.example.net/x",
                at=DAY1,
            ),
            _obs(
                "TEST-KEPT",
                ref="TEST-REF-2",
                serial="TEST-SERIAL-0072",
                vulns_critical=1,
                link="https://console.example.com/device/2",
                at=DAY1,
            ),
            at=DAY1,
        )
    ]
    deliver_daily_digest(
        records,
        DAY1,
        store,
        chat_sender=chat,
        email_sender=email_dummy(),
        destinations=destinations,
    )
    payload_text = json.dumps(chat.sent[0].to_payload())
    assert "unlisted.example.net" not in payload_text
    by_name = {item.subject_name: item for item in chat.sent[0].items}
    # The kept link stands on the message as one whole line, written out the
    # way a person reads it and compared with ==: the digest says exactly this
    # line and nothing more about it.
    kept_line = next(
        line
        for line in chat.sent[0].text.splitlines()
        if line.startswith("- [critical] TEST-KEPT:")
    )
    assert (
        kept_line == "- [critical] TEST-KEPT: 1 critical vulnerabilities"
        " (action: Review critical vulnerability, episode 1)"
        " https://console.example.com/device/2"
    )
    assert by_name["TEST-GATED"].link is None
    assert by_name["TEST-KEPT"].link == "https://console.example.com/device/2"


def email_dummy():
    return _RecordingSender()


def test_a_client_only_device_reaches_the_digest(tmp_path: Path):
    # Ticket #108: every view bucket is walked. A device that is only a network
    # client lands in its own bucket, and its critical vulnerability must not
    # vanish from the digest because of where the view filed it.
    store = DigestStore(tmp_path / "client.sqlite3")
    chat = _RecordingSender()
    observation = Observation(
        source="UniFi",
        ref=mac(7),
        observed_at=DAY1,
        kind=Kind.CLIENT,
        name="TEST-CLIENT-7",
        macs=(mac(7),),
        online=True,
        vulns_critical=2,
        link=None,
    )
    deliver_daily_digest(
        [_ok(observation, name="UniFi", at=DAY1)],
        DAY1,
        store,
        chat_sender=chat,
        email_sender=_RecordingSender(),
    )
    assert len(chat.sent) == 1
    [item] = chat.sent[0].items
    assert item.subject_name == "TEST-CLIENT-7"
    assert (item.finding_key, item.severity) == ("vulnerability", "critical")


def test_an_appliance_finding_reaches_the_digest(tmp_path: Path, monkeypatch):
    # Ticket #108: findings the appliance assessment produces travel through the
    # same digest - they are fields of the view, not a second derivation.
    from test_appliances import _freeze_now, _storage_observation

    _freeze_now(monkeypatch, DAY1)
    store = DigestStore(tmp_path / "appliance.sqlite3")
    chat = _RecordingSender()
    raw = _storage_observation(DAY1 - timedelta(hours=1))
    observation = replace_observation(raw)
    deliver_daily_digest(
        [_ok(observation, name="ApplianceReport", at=DAY1)],
        DAY1,
        store,
        chat_sender=chat,
        email_sender=_RecordingSender(),
    )
    kinds = {item.finding_key for item in chat.sent[0].items}
    assert "storage" in kinds


def replace_observation(raw: Observation) -> Observation:
    from dataclasses import replace

    return replace(raw, link="https://console.example.com/storage")


def test_two_sources_report_the_same_item_whatever_the_record_order(tmp_path: Path):
    # Ticket #108: facts travel in fields, not in order. Two offline readings of
    # one device must yield the same severity and the older reading's exact
    # summary in both record orders. The ages are chosen so the view's summary
    # order ("20 minutes" sorts before "8 hours") contradicts oldest-first, so
    # a position or text shortcut cannot pass this test by accident.
    seen_old = DAY1 - timedelta(hours=8)
    seen_new = DAY1 - timedelta(minutes=20)
    first = _obs(
        "TEST-TWIN",
        source="Action1",
        ref="TEST-REF-A1",
        serial="TEST-SERIAL-0081",
        online=False,
        link="https://z.example.com/a",
        at=DAY1,
    )
    from dataclasses import replace

    second = replace(
        _obs(
            "TEST-TWIN",
            source="UniFi",
            ref="TEST-REF-B2",
            serial="TEST-SERIAL-0081",
            online=False,
            link="https://a.example.com/b",
            at=DAY1,
        ),
        last_seen=seen_new,
    )
    from dataclasses import replace as _replace

    first = _replace(first, last_seen=seen_old)

    items_by_order = []
    for records in (
        [_ok(first, at=DAY1), _ok(second, name="UniFi", at=DAY1)],
        [_ok(second, name="UniFi", at=DAY1), _ok(first, at=DAY1)],
    ):
        store = DigestStore(tmp_path / f"order{len(items_by_order)}.sqlite3")
        chat = _RecordingSender()
        deliver_daily_digest(
            records, DAY1, store, chat_sender=chat, email_sender=_RecordingSender()
        )
        offline = [i for i in chat.sent[0].items if i.finding_key == "offline"]
        assert len(offline) == 1
        items_by_order.append((offline[0].severity, offline[0].summary, offline[0].link))
    assert items_by_order[0] == items_by_order[1]
    assert items_by_order[0][0] == "high"

    # The speaking reading is chosen by fields, not position: at equal severity
    # the oldest sighting tells the story, whatever order the records arrived in.
    solo_store = DigestStore(tmp_path / "order-solo.sqlite3")
    solo_chat = _RecordingSender()
    deliver_daily_digest(
        [_ok(first, at=DAY1)],
        DAY1,
        solo_store,
        chat_sender=solo_chat,
        email_sender=_RecordingSender(),
    )
    [solo_offline] = [i for i in solo_chat.sent[0].items if i.finding_key == "offline"]
    assert items_by_order[0][1] == solo_offline.summary


def test_a_personal_machine_off_for_a_week_is_said_again_as_worse(tmp_path: Path):
    store = DigestStore(tmp_path / "sleeps.sqlite3")
    said = []
    for day in (0, 1, 7, 8):
        now = DAY1 + timedelta(days=day)
        chat = _RecordingSender()
        machine = Observation(
            source="Action1",
            ref="TEST-REF-SLEEPS",
            observed_at=now,
            kind=Kind.COMPUTER,
            name="TEST-DESKTOP",
            detail="Windows 11 (24H2)",
            online=False,
            last_seen=DAY1 - timedelta(hours=2),
        )
        deliver_daily_digest(
            [_ok(machine, at=now)], now, store, chat_sender=chat, email_sender=_RecordingSender()
        )
        said.append([item.severity for message in chat.sent for item in message.items])
    assert said == [["low"], [], ["high"], []]


def test_the_message_text_carries_exactly_its_items(tmp_path: Path):
    # Ticket #108: no phantom counts - the text lists exactly the items it carries.
    store = DigestStore(tmp_path / "text.sqlite3")
    chat = _RecordingSender()
    records = [
        _ok(
            _obs(
                "TEST-TEXT-A",
                serial="TEST-SERIAL-0091",
                vulns_critical=1,
                online=False,
                link=None,
                at=DAY1,
            ),
            at=DAY1,
        )
    ]
    deliver_daily_digest(records, DAY1, store, chat_sender=chat, email_sender=_RecordingSender())
    [message] = chat.sent
    lines = message.text.splitlines()
    assert lines[0] == f"Keep daily digest ({DAY1.date().isoformat()})"
    assert len(lines) - 1 == len(message.items)
    for line, item in zip(lines[1:], message.items, strict=False):
        assert item.summary in line
        assert f"[{item.severity}]" in line


def test_run_from_env_handles_missing_config_and_wired_execution(tmp_path: Path, monkeypatch):
    # Ticket #108: verify CLI entry point wiring and exit codes. Every configured
    # source must have answered recently, so the fake answers for all of them.
    from keep import digest as digest_module

    assert digest_module.run_from_env({}) == 2

    state_db = tmp_path / "state.sqlite3"
    sent_urls: list[str] = []

    def _fresh_records(at: datetime) -> dict:
        return {
            name: _ok(_obs(vulns_critical=1, at=at), name=name, at=at) for name in DIGEST_SOURCES
        }

    class _FakeReadingStore:
        def __init__(self, dsn: str):
            self.dsn = dsn

        def read(self, names):
            assert list(names) == list(DIGEST_SOURCES)
            return _fresh_records(DAY1), []

    def fake_fetch_json(url, *, headers=None, body=None, trust_pem=None, any_success=False):
        sent_urls.append(url)
        return {"ok": True}

    monkeypatch.setattr(digest_module, "ReadingStore", _FakeReadingStore)
    monkeypatch.setattr(digest_module, "fetch_json", fake_fetch_json)

    code = digest_module.run_from_env(
        {
            "KEEP_INVENTORY_DSN": "postgresql://localhost/test",
            "KEEP_DIGEST_STATE_DB": str(state_db),
            "KEEP_DIGEST_CHAT_URL": "https://hooks.example.com/chat",
            "KEEP_DIGEST_EMAIL_URL": "https://hooks.example.com/email",
        },
        now=DAY1,
    )
    assert code == 0
    assert sent_urls == ["https://hooks.example.com/chat", "https://hooks.example.com/email"]


def test_a_channel_address_the_environment_cannot_mean_fails_the_run(tmp_path: Path, monkeypatch):
    # An address read from the environment that the request line cannot
    # carry is refused at start: the run fails with exit code 2 and sends
    # nothing, instead of finding out mid-send and going uncertain.
    sent_urls: list[str] = []

    class _FakeReadingStore:
        def __init__(self, dsn: str):
            self.dsn = dsn

        def read(self, names):
            return {name: _ok(_obs(at=DAY1), name=name, at=DAY1) for name in DIGEST_SOURCES}, []

    def fake_fetch_json(url, *, headers=None, body=None, trust_pem=None, any_success=False):
        sent_urls.append(url)
        return {"ok": True}

    monkeypatch.setattr(digest_module, "ReadingStore", _FakeReadingStore)
    monkeypatch.setattr(digest_module, "fetch_json", fake_fetch_json)
    for bad in (
        "https://hooks.example.com/a b",
        "https://[::1/x",
        "https://hooks.example.com/caf\xe9",
    ):
        code = digest_module.run_from_env(
            {
                "KEEP_INVENTORY_DSN": "postgresql://localhost/test",
                "KEEP_DIGEST_STATE_DB": str(tmp_path / "state.sqlite3"),
                "KEEP_DIGEST_CHAT_URL": bad,
                "KEEP_DIGEST_EMAIL_URL": "https://hooks.example.com/email",
            },
            now=DAY1,
        )
        assert code == 2
    assert sent_urls == []


def test_a_sender_whose_address_the_request_line_cannot_carry_confirms_the_failure(
    monkeypatch,
):
    # Direct senders meet the same refusal, at the same place: the delivery
    # is a confirmed failure, not an uncertainty - nothing may be silenced.
    monkeypatch.setattr(
        net,
        "_verified_socket",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("no socket expected")),
    )
    sender = WebhookSender("https://hooks.example.com/a b")
    message = DigestMessage(day=date(2026, 1, 10), channel="chat", items=(), text="Daily digest")
    with pytest.raises(DeliveryError) as caught:
        sender(message)
    assert caught.value.uncertain is False


def test_a_sender_whose_address_the_request_line_cannot_encode_confirms_the_failure(
    monkeypatch,
):
    # The same refusal through the sender: a letter outside the request line
    # is refused in the gate, so the delivery is a confirmed failure.
    monkeypatch.setattr(
        net,
        "_verified_socket",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("no socket expected")),
    )
    sender = WebhookSender("https://hooks.example.com/caf\xe9")
    message = DigestMessage(day=date(2026, 1, 10), channel="chat", items=(), text="Daily digest")
    with pytest.raises(DeliveryError) as caught:
        sender(message)
    assert caught.value.uncertain is False


def test_a_sender_whose_host_name_only_the_lookup_refuses_confirms_the_failure():
    # A host name the gate lets through can still fail when the name lookup
    # encodes it: the delivery is a confirmed, fixed failure, never a raw
    # encoder error and never an uncertainty.
    sender = WebhookSender("https://" + "\xe9" * 63 + ".example.com/")
    message = DigestMessage(day=date(2026, 1, 10), channel="chat", items=(), text="Daily digest")
    with pytest.raises(DeliveryError) as caught:
        sender(message)
    assert caught.value.uncertain is False
    assert "cannot be encoded" in caught.value.reason


def test_the_documented_channel_tokens_go_out_as_bearer_headers(monkeypatch):
    # The environment documents a bearer token per channel: a configured
    # token travels as the Authorization header on that channel's send. The
    # local listener's certificate is not one the system store trusts, so
    # the socket's context is stood in for; the wire itself is real.
    def trusting_context(trust_pem):
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context

    monkeypatch.setattr(net, "_context", trusting_context)
    server = Server(http(200, b"{}"))
    try:
        sender = WebhookSender(server.url, bearer_token="TEST-CHAT-TOKEN")
        message = DigestMessage(day=date(2026, 1, 10), channel="chat", items=(), text="Digest")
        sender(message)
    finally:
        server.close()
    assert b"Authorization: Bearer TEST-CHAT-TOKEN" in server.received


def test_a_channel_token_never_reaches_a_reason_or_a_log_line(caplog, monkeypatch):
    # A refused or failed send says what happened, never the credential: the
    # token appears in no error reason and in no log line.
    def trusting_context(trust_pem):
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context

    monkeypatch.setattr(net, "_context", trusting_context)
    server = Server(http(500, b"no"))
    try:
        sender = WebhookSender(server.url, bearer_token="TEST-SECRET-TOKEN")
        message = DigestMessage(day=date(2026, 1, 10), channel="chat", items=(), text="Digest")
        with caplog.at_level(logging.DEBUG):
            with pytest.raises(DeliveryError) as caught:
                sender(message)
    finally:
        server.close()
    assert "TEST-SECRET-TOKEN" not in caught.value.reason
    assert "TEST-SECRET-TOKEN" not in caplog.text


def test_the_documented_environment_tokens_reach_the_channel_senders(tmp_path: Path, monkeypatch):
    # The run reads both documented token keys and hands each to its own
    # channel's sender.
    sent: list[tuple[str, dict[str, str] | None]] = []

    class _FakeReadingStore:
        def __init__(self, dsn: str):
            pass

        def read(self, names):
            return {
                name: _ok(
                    _obs(
                        online=False, updates_critical=2, vulns_critical=1, vulns_other=4, at=DAY1
                    ),
                    name=name,
                    at=DAY1,
                )
                for name in DIGEST_SOURCES
            }, []

    def fake_fetch_json(url, *, headers=None, body=None, trust_pem=None, any_success=False):
        sent.append((url, headers))
        return {"ok": True}

    monkeypatch.setattr(digest_module, "ReadingStore", _FakeReadingStore)
    monkeypatch.setattr(digest_module, "fetch_json", fake_fetch_json)
    code = digest_module.run_from_env(
        {
            "KEEP_INVENTORY_DSN": "postgresql://localhost/test",
            "KEEP_DIGEST_STATE_DB": str(tmp_path / "state.sqlite3"),
            "KEEP_DIGEST_CHAT_URL": "https://hooks.example.com/chat",
            "KEEP_DIGEST_CHAT_TOKEN": "TEST-CHAT-TOKEN",
            "KEEP_DIGEST_EMAIL_URL": "https://hooks.example.com/email",
            "KEEP_DIGEST_EMAIL_TOKEN": "TEST-EMAIL-TOKEN",
        },
        now=DAY1,
    )
    assert code == 0
    assert sent[0][1]["Authorization"] == "Bearer TEST-CHAT-TOKEN"
    assert sent[1][1]["Authorization"] == "Bearer TEST-EMAIL-TOKEN"


def _run_with_one_critical(
    tmp_path: Path, monkeypatch, day: datetime = DAY1, sick: Observation | None = None, **settings
):
    """One run from the environment, all sources well, one critical finding.
    Gives the exit code and the (address, headers, body) of every send."""
    sent: list[tuple[str, dict[str, str], dict]] = []

    class _FakeReadingStore:
        def __init__(self, dsn: str):
            pass

        def read(self, names):
            records = {name: _ok(name=name, at=day) for name in DIGEST_SOURCES}
            records["Action1"] = _ok(sick or _obs(vulns_critical=1, at=day), at=day)
            return records, []

    def fake_fetch_json(url, *, headers=None, body=None, trust_pem=None, any_success=False):
        sent.append((url, headers, json.loads(body)))
        return {}

    monkeypatch.setattr(digest_module, "ReadingStore", _FakeReadingStore)
    monkeypatch.setattr(digest_module, "fetch_json", fake_fetch_json)
    code = digest_module.run_from_env(
        {
            "KEEP_INVENTORY_DSN": "postgresql://localhost/test",
            "KEEP_DIGEST_STATE_DB": str(tmp_path / "state.sqlite3"),
            "KEEP_DIGEST_CHAT_URL": "https://hooks.example.com/chat",
            **settings,
        },
        now=day,
    )
    return code, sent


def test_a_discord_channel_gets_one_text_that_can_notify_nobody(tmp_path: Path, monkeypatch):
    code, sent = _run_with_one_critical(
        tmp_path,
        monkeypatch,
        KEEP_DIGEST_CHAT_FORMAT="discord",
        KEEP_DIGEST_EMAIL_URL="off",
        KEEP_ALLOWED_LINK_HOSTS="console.example.com",
    )
    assert code == 0
    [(_, headers, body)] = sent
    assert headers["User-Agent"] == "keep-digest"
    assert body == {
        "content": "Keep daily digest (2026-01-10)\n"
        "- [critical] TEST-HOST-1: 1 critical vulnerabilities"
        " (action: Review critical vulnerability, episode 1)"
        " https://console.example.com/device/1",
        "allowed_mentions": {"parse": []},
        "flags": 4,
    }


def _log_channel(tmp_path: Path, monkeypatch, capsys, day: datetime = DAY1, **more):
    """One run whose chat channel is the job's own log: the lines it printed."""
    code, sent = _run_with_one_critical(
        tmp_path,
        monkeypatch,
        day,
        KEEP_DIGEST_CHAT_URL="log",
        KEEP_DIGEST_EMAIL_URL="off",
        **more,
    )
    assert (code, sent) == (0, [])
    return capsys.readouterr().out.splitlines()


def test_the_log_channel_prints_the_days_list_as_one_line_and_sends_nothing(
    tmp_path: Path, monkeypatch, capsys
):
    [line] = _log_channel(tmp_path, monkeypatch, capsys)
    word, _, told = line.partition(" ")
    assert word == "digest"
    assert json.loads(told) == {
        "day": "2026-01-10",
        "count": 1,
        "worst": "critical",
        "lines": [
            "- [critical] TEST-HOST-1: 1 critical vulnerabilities"
            " (action: Review critical vulnerability, episode 1)"
        ],
    }


def test_the_log_channel_says_a_finding_once(tmp_path: Path, monkeypatch, capsys):
    assert len(_log_channel(tmp_path, monkeypatch, capsys)) == 1
    assert _log_channel(tmp_path, monkeypatch, capsys) == []
    assert _log_channel(tmp_path, monkeypatch, capsys, DAY1 + timedelta(days=1)) == []


def test_the_log_channel_names_no_address_and_stays_one_line(tmp_path: Path, monkeypatch, capsys):
    sick = _obs(mac(1), vulns_critical=1, at=DAY1)
    sick = replace(sick, name=f"nas\n{mac(1)} 192.0.2.7", link="https://192.0.2.1")
    [line] = _log_channel(tmp_path, monkeypatch, capsys, sick=sick)
    assert "192.0.2" not in line
    assert mac(1) not in line


@pytest.mark.parametrize("form", ["", "discord"], ids=["plain", "discord"])
def test_no_address_at_home_leaves_with_a_message(tmp_path: Path, monkeypatch, form):
    sick = _obs(mac(1), vulns_critical=1, at=DAY1)
    sick = replace(sick, link="https://192.0.2.1")
    code, sent = _run_with_one_critical(
        tmp_path,
        monkeypatch,
        sick=sick,
        KEEP_DIGEST_CHAT_FORMAT=form,
        KEEP_DIGEST_EMAIL_URL="https://hooks.example.com/email",
    )
    assert (code, len(sent)) == (0, 2)
    for _, _, body in sent:
        said = json.dumps(body)
        assert "unnamed device" in said
        assert "192.0.2.1" not in said and "00:00:5e" not in said.replace("\\", "")


@pytest.mark.parametrize(
    ("name", "sent"),
    [
        ("192.0.2.15", "unnamed device"),
        ("2001:db8::42", "unnamed device"),
        (mac(2), "unnamed device"),
        (mac(2).replace(":", "-").upper(), "unnamed device"),
        (f"switch-{mac(2)}", "switch"),
        ("gateway (192.0.2.1)", "gateway"),
        ("gateway 192.0.2.1:8443", "gateway"),
        ("gateway_192.0.2.1", "gateway"),
        ("gateway 192.0.2.0/24", "gateway"),
        ("ip-192-0-2-1", "ip"),
        ("gateway [2001:db8::42]:443", "gateway"),
        ("gateway_2001:db8::42", "gateway"),
        ("ap 00-00-50-00-5e-01", "ap"),
        (f"gateway {mac(2)}:0:42", "gateway"),
        (f"switch_{mac(2)}", "switch"),
        (f"ap {mac(2).replace(':', '')}", "ap"),
        (f"ap{mac(2).replace(':', '').upper()}", "ap"),
        ("ap 0000.5e00.5302", "ap"),
        ("nas.example-tailnet.ts.net", "nas"),
        ("TEST-HOST-1", "TEST-HOST-1"),
        ("web-7d9f-abc", "web-7d9f-abc"),
        ("backup 04:59:30", "backup 04:59:30"),
        ("release 24.10.1", "release 24.10.1"),
        ("backup 2026-12-27 04:59", "backup 2026-12-27 04:59"),
        ("vm 7d444840-9dc0-41d1-b245-5ffdce74fad2", "vm 7d444840-9dc0-41d1-b245-5ffdce74fad2"),
    ],
)
def test_a_name_is_sent_without_the_address_in_it(name, sent):
    assert digest_module._without_address(name) == sent


def _sent_item(kind: str, summary: str, link: str | None = None):
    finding = Finding(Severity.HIGH, kind, summary, link)
    return digest_module._item_for("TEST-1", "TEST-HOST-1", kind, finding, 1)


def test_a_link_that_names_an_address_is_not_sent():
    # A template link carries the source's own id, and UniFi's is the address.
    own_id = mac(3)
    for link in (
        "https://ops.example.com/x?ref=" + own_id.replace(":", "%3A"),
        "https://ops.example.com/x?ref=" + own_id.replace(":", "%253A"),
        "https://ops.example.com/device_" + own_id.replace(":", ""),
        "https://192.0.2.1/x",
        "https://192.0.2.1:8443/x",
        "https://[2001:db8::42]:8443/x",
    ):
        assert _sent_item("firmware", "New", link).link is None, link
    for kept in (
        "https://ops.example.com/x?ref=TEST-HOST-1",
        "https://ops.example.com:8443/x/24.10.1",
    ):
        assert _sent_item("firmware", "New", kept).link == kept


def test_a_storage_finding_is_sent_without_the_drive_it_names():
    told = "Storage pool tank is faulted: disk TEST-SERIAL (bay 2) offline (reported 2026-01-01)"
    assert _sent_item("storage", told).summary == (
        "Storage pool tank is faulted (reported 2026-01-01)"
    )
    bare = "Storage pool tank is degraded (reported 2026-01-01)"
    assert _sent_item("storage", bare).summary == bare


def _item(name: str = "TEST-HOST-1", number: int = 1, link: str | None = None):
    return digest_module.DigestItem(
        subject_id=f"TEST-{number}",
        subject_name=name,
        finding_key="vulnerability",
        episode=1,
        severity="critical",
        severity_rank=4,
        summary="1 critical vulnerabilities",
        action="Review critical vulnerability",
        link=link,
    )


def _discord(*items) -> tuple[str, int]:
    """The text of what fits, and how many items that is."""
    day = date(2026, 1, 10)
    told = digest_module.discord_fit(digest_module._format_message(day, "chat", items))
    message = digest_module._format_message(day, "chat", items[:told])
    message = replace(message, waiting=len(items) - told)
    content = digest_module.discord_payload(message)["content"]
    assert len(content.encode("utf-16-le")) // 2 <= 2000
    return content, told


@pytest.mark.parametrize("name", ["TEST-HOST", "\U0001f5a5" * 40], ids=["plain", "wide letters"])
def test_a_long_digest_is_cut_at_whole_lines_and_says_what_is_missing(name):
    content, told = _discord(*(_item(f"{name} {n:03}", n) for n in range(300)))
    header, *kept, last = content.split("\n")
    assert header == "Keep daily digest (2026-01-10)"
    assert len(kept) == told > 5
    assert [f"{name} {n:03}" in line for n, line in enumerate(kept)] == [True] * told
    assert last == f"and {300 - told} more on the Keep page, told here once there is room"


def test_a_link_that_would_fill_the_text_goes_and_the_finding_stays():
    content, told = _discord(_item(link="https://console.example.com/" + "a" * 3000))
    assert told == 1
    assert "TEST-HOST-1" in content and "https" not in content


@pytest.mark.parametrize(
    ("name", "shown"),
    [
        ("[pc](https://phish.example.com)", r"\[pc\](https\://phish.example.com)"),
        ("nas ```", r"nas \`\`\`"),
        ("||b|| **c** __d__ ~~e~~ <@1>", r"\|\|b\|\| \*\*c\*\* \_\_d\_\_ \~\~e\~\~ \<@1\>"),
        ("back\\", r"back\\"),
    ],
)
def test_no_name_makes_a_link_or_changes_the_lines_after_it(name, shown):
    content, _ = _discord(_item(name), _item("TEST-HOST-2", 2, "https://console.example.com/2"))
    assert content.split("\n")[1:] == [
        f"- [critical] {shown}: 1 critical vulnerabilities"
        " (action: Review critical vulnerability, episode 1)",
        "- [critical] TEST-HOST-2: 1 critical vulnerabilities"
        " (action: Review critical vulnerability, episode 1) https://console.example.com/2",
    ]


def test_the_longest_names_still_leave_room_for_one_finding():
    item = replace(_item("*" * 100, link="https://console.example.com/1"), summary="*" * 200)
    assert _discord(item, replace(item, subject_id="TEST-2"))[1] >= 1


CROWD = [f"TEST-HOST-{n:02}" for n in range(25)]  # More than one Discord text holds.


def _crowd_run(store: DigestStore, day: datetime, sick: list[str]):
    """One run with Discord alone switched on; the hosts in ``sick`` have a
    critical finding, the others are read as clean."""
    readings = [
        _obs(ref=host, name=host, serial=host, vulns_critical=int(host in sick), at=day)
        for host in CROWD
    ]
    return deliver_daily_digest(
        [_ok(*readings, at=day)],
        day,
        store,
        chat_sender=WebhookSender(
            "https://hooks.example.com/chat",
            payload=digest_module.discord_payload,
            fit=digest_module.discord_fit,
        ),
        email_sender=digest_module.channel_off,
    )


@pytest.mark.parametrize(
    ("first_send", "still_uncertain"),
    [(None, 0), (SourceError("timed out", uncertain=True), 1), (KeyboardInterrupt(), 1)],
    ids=["arrives", "is uncertain", "dies"],
)
def test_what_had_no_room_is_told_later_however_the_first_send_ends(
    tmp_path: Path, monkeypatch, first_send, still_uncertain
):
    texts: list[str] = []
    ends = [first_send]

    def fake_fetch_json(url, *, headers=None, body=None, trust_pem=None, any_success=False):
        texts.append(json.loads(body)["content"])
        if ends and (error := ends.pop()):
            raise error

    monkeypatch.setattr(digest_module, "fetch_json", fake_fetch_json)
    store = DigestStore(tmp_path / "state.sqlite3")
    with contextlib.suppress(KeyboardInterrupt):
        _crowd_run(store, DAY1, CROWD)
    waited = [host for host in CROWD if host not in texts[0]]
    assert 0 < len(waited) < len(CROWD)
    for later in range(1, 4):
        result = _crowd_run(store, DAY1 + timedelta(days=later), CROWD)
    assert [sum(host in text for text in texts) for host in CROWD] == [1] * len(CROWD)
    # The uncertain send speaks for what it carried, and for nothing else.
    assert len(result.uncertain) == still_uncertain
    assert _crowd_run(store, DAY1 + timedelta(days=4), waited).uncertain == ()


def test_a_channel_switched_off_fails_nothing_and_speaks_once_it_is_on(tmp_path, monkeypatch):
    email = "https://hooks.example.com/email"
    code, sent = _run_with_one_critical(tmp_path, monkeypatch, KEEP_DIGEST_EMAIL_URL="off")
    assert (code, [url for url, _, _ in sent]) == (0, ["https://hooks.example.com/chat"])
    code, sent = _run_with_one_critical(tmp_path, monkeypatch, DAY2, KEEP_DIGEST_EMAIL_URL=email)
    assert (code, [url for url, _, _ in sent]) == (0, [email])


def test_a_channel_switched_off_no_longer_fails_over_an_uncertain_send(tmp_path):
    store = DigestStore(tmp_path / "state.sqlite3")

    def lost(message):
        raise DeliveryError("read timed out", uncertain=True)

    def run(day, email_sender):
        return deliver_daily_digest(
            [_ok(_obs(vulns_critical=1, at=day), at=day)],
            day,
            store,
            chat_sender=lambda message: None,
            email_sender=email_sender,
        )

    assert [r.channel for r in run(DAY1, lost).uncertain] == ["email"]
    assert run(DAY2, digest_module.channel_off).uncertain == ()


def test_a_channel_with_no_address_still_fails_the_run_that_needs_it(tmp_path, monkeypatch):
    code, _ = _run_with_one_critical(tmp_path, monkeypatch)
    assert code == 1


def test_a_form_nobody_knows_is_refused_before_anything_is_sent(tmp_path, monkeypatch, caplog):
    code, sent = _run_with_one_critical(tmp_path, monkeypatch, KEEP_DIGEST_CHAT_FORMAT="dicsord")
    assert (code, sent) == (2, [])
    assert "KEEP_DIGEST_CHAT_FORMAT" in caplog.text


def test_a_refused_channel_address_logs_only_its_own_cause(tmp_path: Path, monkeypatch, caplog):
    # One true line per cause: an address the environment cannot mean is
    # refused with its own log line, and no line claims the two required
    # keys are missing.
    class _FakeReadingStore:
        def __init__(self, dsn: str):
            pass

        def read(self, names):
            return {name: _ok(_obs(at=DAY1), name=name, at=DAY1) for name in DIGEST_SOURCES}, []

    monkeypatch.setattr(digest_module, "ReadingStore", _FakeReadingStore)
    with caplog.at_level(logging.ERROR):
        code = digest_module.run_from_env(
            {
                "KEEP_INVENTORY_DSN": "postgresql://localhost/test",
                "KEEP_DIGEST_STATE_DB": str(tmp_path / "state.sqlite3"),
                "KEEP_DIGEST_CHAT_URL": "https://hooks.example.com/a b",
            },
            now=DAY1,
        )
    assert code == 2
    assert "required" not in caplog.text
    assert "refused" in caplog.text


@pytest.mark.parametrize(
    "dsn",
    [
        "postgresql://keep:TEST-PASSWORD@[bad/keep",
        "postgresql://keep:TEST-PASSWORD@127.0.0.1:1/keep",
    ],
    ids=["not an address", "nobody answers"],
)
def test_an_unreadable_inventory_fails_the_run_and_names_no_address(tmp_path, caplog, dsn):
    code = digest_module.run_from_env(
        {
            "KEEP_INVENTORY_DSN": dsn,
            "KEEP_DIGEST_STATE_DB": str(tmp_path / "state.sqlite3"),
            "KEEP_DIGEST_CHAT_URL": "https://hooks.example.com/chat",
        },
        now=DAY1,
    )
    assert code == 1
    assert "digest_inventory_unreadable" in caplog.text
    assert "TEST-PASSWORD" not in caplog.text and "127.0.0.1" not in caplog.text


def test_a_source_that_stopped_answering_fails_the_run(tmp_path: Path, monkeypatch):
    # Ticket #108: a silence must not look like health. A source with no record,
    # or one whose last attempt is days old, makes the run fail even when the
    # sources that still answer look calm.
    from keep import digest as digest_module

    state_db = tmp_path / "state.sqlite3"

    class _FakeReadingStore:
        def __init__(self, dsn: str):
            self.dsn = dsn

        def read(self, names):
            records = {name: _ok(_obs(at=DAY1), name=name, at=DAY1) for name in DIGEST_SOURCES}
            del records["UniFi"]  # A collector that never reported at all.
            records["Beszel"] = _ok(
                _obs(at=DAY1 - timedelta(days=3)),
                name="Beszel",
                at=DAY1 - timedelta(days=3),
            )  # One that stopped days ago.
            return records, []

    monkeypatch.setattr(digest_module, "ReadingStore", _FakeReadingStore)
    monkeypatch.setattr(
        digest_module,
        "fetch_json",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("no send expected")),
    )

    code = digest_module.run_from_env(
        {
            "KEEP_INVENTORY_DSN": "postgresql://localhost/test",
            "KEEP_DIGEST_STATE_DB": str(state_db),
            "KEEP_DIGEST_CHAT_URL": "https://hooks.example.com/chat",
        },
        now=DAY1,
    )
    assert code == 1


class _FakeResponse:
    """A minimal HTTP response: a status and the body chunks read1 yields."""

    def __init__(self, status: int, chunks: list[bytes]):
        self.status = status
        self.length = 0
        self._chunks = list(chunks)

    def read1(self, n: int) -> bytes:
        return self._chunks.pop(0) if self._chunks else b""


@contextmanager
def _hook_transport(monkeypatch, outcome: object):
    """Patch the webhook transport. `outcome` is a response to return, or an
    exception to raise after the request body was written. Yields the bodies
    that reached the wire."""
    written: list[bytes] = []

    class _Connection:
        def __init__(self, *a, **k):
            pass

        def request(self, method, target, body=None, headers=None):
            written.append(body)

        def getresponse(self):
            if isinstance(outcome, BaseException):
                raise outcome
            return outcome

    class _Tls:
        context = None

    @contextmanager
    def _socket(*a, **k):
        yield _Tls()

    monkeypatch.setattr(net, "_verified_socket", _socket)
    monkeypatch.setattr(net.http.client, "HTTPSConnection", _Connection)
    yield written


@pytest.mark.parametrize(
    ("label", "outcome"),
    [
        ("a 200 whose body is the plain text ok", _FakeResponse(200, [b"ok"])),
        ("an empty 200", _FakeResponse(200, [])),
        ("a 204", _FakeResponse(204, [])),
        ("a 202", _FakeResponse(202, [])),
        ("a connection reset after the body was written", ConnectionResetError()),
    ],
)
def test_a_webhook_that_took_the_message_is_never_sent_again(
    monkeypatch, tmp_path: Path, label: str, outcome: object
):
    # Ticket #108: a send that may have arrived is uncertain, never a confirmed
    # failure. Any 2xx answers a webhook - it owes no JSON - and a reset after
    # the body was written leaves the delivery unknown.
    store = DigestStore(tmp_path / "hook.sqlite3")
    records = [_ok(_obs(vulns_critical=2), at=DAY1)]
    with _hook_transport(monkeypatch, outcome) as written:
        statuses = []
        for hour in range(3):
            result = deliver_daily_digest(
                records,
                DAY1 + timedelta(hours=hour),
                store,
                chat_sender=WebhookSender("https://hooks.example.com/x"),
                email_sender=None,
            )
            statuses.append(result.chat_status)
    assert len(written) == 1, f"{label}: sent {len(written)} times, statuses {statuses}"


def test_a_send_still_in_progress_over_midnight_is_not_sent_under_the_new_day(tmp_path: Path):
    # Ticket #108: a worker holding a live lease at 23:59:50 keeps the new day's
    # worker quiet: the items of a sending record are held for every day.
    store = DigestStore(tmp_path / "midnight.sqlite3")
    late = DAY1.replace(hour=23, minute=59, second=50)
    records = [_ok(_obs(vulns_critical=2), at=DAY1)]
    first: list[DigestMessage] = []
    second = _RecordingSender()

    def slow(message: DigestMessage) -> None:
        first.append(message)
        deliver_daily_digest(
            records,
            late + timedelta(seconds=20),
            store,
            chat_sender=second,
            email_sender=None,
        )

    deliver_daily_digest(records, late, store, chat_sender=slow, email_sender=None)
    assert len(first) == 1
    assert second.sent == []


def test_a_finding_that_got_better_after_an_uncertain_send_stays_quiet(tmp_path: Path):
    # Ticket #108: a held item covers its episode at that severity and below.
    # An uncertain critical send keeps a medium version of the same episode quiet.
    store = DigestStore(tmp_path / "better.sqlite3")
    chat = _RecordingSender([DeliveryError("timed out", uncertain=True)])
    deliver_daily_digest(
        [_ok(_obs(vulns_critical=2), at=DAY1)], DAY1, store, chat_sender=chat, email_sender=None
    )
    deliver_daily_digest(
        [_ok(_obs(vulns_other=2, at=DAY2), at=DAY2)],
        DAY2,
        store,
        chat_sender=chat,
        email_sender=None,
    )
    assert len(chat.sent) == 1


def test_the_day_after_a_bounded_failure_starts_a_fresh_record(tmp_path: Path):
    # Ticket #108: the retry bound is per day and channel; the next day sends
    # what is true then, once.
    store = DigestStore(tmp_path / "fresh-day.sqlite3")
    chat = _RecordingSender([DeliveryError("refused: not an https URL")] * 3)
    for hour in range(4):
        deliver_daily_digest(
            [_ok(_obs(vulns_critical=2), at=DAY1)],
            DAY1 + timedelta(hours=hour),
            store,
            chat_sender=chat,
            email_sender=None,
        )
    result = deliver_daily_digest(
        [_ok(_obs(vulns_critical=2, at=DAY2), at=DAY2)],
        DAY2,
        store,
        chat_sender=chat,
        email_sender=None,
    )
    assert result.chat_status is DeliveryState.SENT


def test_a_device_name_cannot_write_a_line_of_its_own(tmp_path: Path):
    # Ticket #108: every text from a source stays on one line, cut at a sane length.
    store = DigestStore(tmp_path / "one-line.sqlite3")
    chat = _RecordingSender()
    forged = "A\n- [critical] TEST-HOST-9: forged"
    deliver_daily_digest(
        [_ok(_obs(name=forged, updates_other=2), at=DAY1)],
        DAY1,
        store,
        chat_sender=chat,
        email_sender=None,
    )
    assert chat.sent[0].text.count("\n") == 1, chat.sent[0].text
    [item] = chat.sent[0].items
    assert "\n" not in item.subject_name


def test_a_retry_sends_what_is_true_now_and_closes_when_nothing_is_left(tmp_path: Path):
    # Ticket #108: nothing was delivered, so a retry may be made of what is true
    # now; when nothing is left the record closes without a send, one record per
    # channel and day, the attempt bound kept.
    store = DigestStore(tmp_path / "retry.sqlite3")
    chat = _RecordingSender([DeliveryError("refused: not an https URL")])
    deliver_daily_digest(
        [_ok(_obs(vulns_critical=2), at=DAY1)], DAY1, store, chat_sender=chat, email_sender=None
    )
    later = DAY1 + timedelta(hours=2)
    deliver_daily_digest(
        [_ok(_obs(at=later), at=later)], later, store, chat_sender=chat, email_sender=None
    )
    assert len(chat.sent) == 1
    [record] = [d for d in _delivery_rows(store, DAY1.date()) if d.channel == "chat"]
    assert record.state is DeliveryState.CLOSED


def test_an_uncertain_delivery_leaves_when_its_records_age_out(tmp_path: Path):
    # Ticket #108: an uncertain delivery is surfaced, with exit code 1, until its
    # retention ends it - not for ever, and without a resend when it goes.
    store = DigestStore(tmp_path / "settle.sqlite3")
    chat = _RecordingSender([DeliveryError("timed out", uncertain=True)])
    deliver_daily_digest(
        [_ok(_obs(vulns_critical=2), at=DAY1)], DAY1, store, chat_sender=chat, email_sender=None
    )
    result = None
    for n in range(1, 100):
        day = DAY1 + timedelta(days=n)
        result = deliver_daily_digest(
            [_ok(_obs(vulns_critical=2, at=day), at=day)],
            day,
            store,
            chat_sender=chat,
            email_sender=None,
        )
        store.prune_deliveries(day.date())
    assert result is not None
    assert not result.uncertain
    assert len(chat.sent) == 1


def test_an_acknowledged_uncertain_item_is_no_longer_surfaced(tmp_path: Path):
    # Ticket #108: an uncertain delivery stops being surfaced when each of its
    # items is acknowledged or its episode is over. No new command.
    store = DigestStore(tmp_path / "ack-settle.sqlite3")
    chat = _RecordingSender([DeliveryError("timed out", uncertain=True)])
    deliver_daily_digest(
        [_ok(_obs(vulns_critical=2), at=DAY1)], DAY1, store, chat_sender=chat, email_sender=None
    )
    subject_id = build([_ok(_obs(vulns_critical=2), at=DAY1)], DAY1).attention[0].id
    acks = [
        Acknowledgement(
            subject=subject_id,
            finding="vulnerability",
            severity=Severity.CRITICAL,
            acknowledged_on=DAY1.date(),
            episode=1,
        )
    ]
    result = deliver_daily_digest(
        [_ok(_obs(vulns_critical=2, at=DAY2), at=DAY2)],
        DAY2,
        store,
        chat_sender=chat,
        email_sender=None,
        acknowledgements=acks,
    )
    assert not result.uncertain
    assert len(chat.sent) == 1


def test_a_retry_killed_on_its_way_leaves_what_it_really_said_in_the_record(tmp_path: Path):
    # Ticket #108: the retry's fresh items are written by the claim itself,
    # before the send. A worker killed while the retry is on its way leaves a
    # record carrying everything the retry really carried - not the earlier
    # attempt's shorter list.
    store = DigestStore(tmp_path / "killed-retry.sqlite3")
    failing = _RecordingSender([DeliveryError("unexpected HTTP 400")])
    first = deliver_daily_digest(
        [_ok(_obs(updates_other=2), at=DAY1)], DAY1, store, chat_sender=failing, email_sender=None
    )
    assert first.chat_status == DeliveryState.FAILED

    later = DAY1 + timedelta(hours=1)
    sent: list[DigestMessage] = []

    def killed(message: DigestMessage) -> None:
        sent.append(message)
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        deliver_daily_digest(
            [_ok(_obs(updates_other=2, vulns_critical=2, at=later), at=later)],
            later,
            store,
            chat_sender=killed,
            email_sender=None,
        )
    assert {item.finding_key for item in sent[0].items} == {"updates", "vulnerability"}

    chat_record = next(d for d in _delivery_rows(store, DAY1.date()) if d.channel == "chat")
    carried = {raw["finding_key"] for raw in decode_items(chat_record.items_json)}
    assert carried == {"updates", "vulnerability"}


def test_the_day_after_a_killed_retry_nothing_is_sent_again(tmp_path: Path):
    # Ticket #108: what a killed retry may have said stays out of the next
    # day's message - the hold reads the list the claim wrote, not the stale
    # one from the first attempt.
    store = DigestStore(tmp_path / "killed-retry-next-day.sqlite3")
    failing = _RecordingSender([DeliveryError("unexpected HTTP 400")])
    deliver_daily_digest(
        [_ok(_obs(updates_other=2), at=DAY1)], DAY1, store, chat_sender=failing, email_sender=None
    )
    later = DAY1 + timedelta(hours=1)

    def killed(message: DigestMessage) -> None:
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        deliver_daily_digest(
            [_ok(_obs(updates_other=2, vulns_critical=2, at=later), at=later)],
            later,
            store,
            chat_sender=killed,
            email_sender=None,
        )

    again = _RecordingSender()
    deliver_daily_digest(
        [_ok(_obs(updates_other=2, vulns_critical=2, at=DAY2), at=DAY2)],
        DAY2,
        store,
        chat_sender=again,
        email_sender=None,
    )
    assert again.sent == []


def test_an_outcome_that_arrives_after_the_lease_was_lost_changes_nothing(tmp_path: Path):
    # A stalled worker's confirmed refusal may not overwrite the uncertainty
    # another worker recorded when its lease ran out, and the alert must not
    # end closed and unsaid: the row keeps its state and stays surfaced.
    store = DigestStore(tmp_path / "late-outcome.sqlite3")
    records = [_ok(_obs(vulns_critical=2), at=DAY1)]
    entered = threading.Event()
    release = threading.Event()

    def stalled(message: DigestMessage) -> None:
        entered.set()
        release.wait(timeout=5)
        raise DeliveryError("unexpected HTTP 400", uncertain=False)

    def stalled_worker() -> None:
        deliver_daily_digest(
            records,
            DAY1,
            store,
            chat_sender=_RecordingSender(),
            email_sender=stalled,
            lease_seconds=10.0,
        )

    worker = threading.Thread(target=stalled_worker)
    worker.start()
    try:
        assert entered.wait(timeout=5)
        # The lease runs out while the send is stalled: the row becomes
        # uncertain and the reported markers move ahead of it.
        deliver_daily_digest(
            records,
            DAY1 + timedelta(seconds=15),
            store,
            chat_sender=_RecordingSender(),
            email_sender=_RecordingSender(),
            lease_seconds=10.0,
        )
    finally:
        release.set()
        worker.join(timeout=5)

    retry = _RecordingSender()
    res_retry = deliver_daily_digest(
        records,
        DAY1 + timedelta(seconds=25),
        store,
        chat_sender=_RecordingSender(),
        email_sender=retry,
    )
    res_day2 = deliver_daily_digest(
        [_ok(_obs(vulns_critical=2, at=DAY2), at=DAY2)],
        DAY2,
        store,
        chat_sender=_RecordingSender(),
        email_sender=_RecordingSender(),
    )
    surfaced = (
        len(res_retry.uncertain)
        + len(res_retry.failed)
        + len(res_day2.uncertain)
        + len(res_day2.failed)
    )
    assert len(retry.sent) >= 1 or surfaced >= 1


def test_a_row_closed_without_a_send_opens_again_for_new_items(tmp_path: Path):
    # A row closed without a send holds back nothing: a brand-new critical
    # vulnerability later the same day is delivered, though nothing was
    # delivered all day before it.
    store = DigestStore(tmp_path / "reopen.sqlite3")
    host_a = _obs(name="TEST-HOST-A", ref="TEST-REF-A", serial="TEST-SERIAL-A", vulns_critical=1)
    host_a_clean = _obs(
        name="TEST-HOST-A",
        ref="TEST-REF-A",
        serial="TEST-SERIAL-A",
        vulns_critical=0,
        at=DAY1 + timedelta(hours=1),
    )
    host_b = replace(
        _obs(
            name="TEST-HOST-B",
            ref="TEST-REF-B",
            serial="TEST-SERIAL-B",
            vulns_critical=3,
            at=DAY1 + timedelta(hours=2),
        ),
        macs=(mac(2),),
    )
    refused = _RecordingSender([DeliveryError("unexpected HTTP 400", uncertain=False)])
    deliver_daily_digest([_ok(host_a)], DAY1, store, chat_sender=None, email_sender=refused)
    deliver_daily_digest(
        [_ok(host_a_clean, at=DAY1 + timedelta(hours=1))],
        DAY1 + timedelta(hours=1),
        store,
        chat_sender=None,
        email_sender=_RecordingSender(),
    )
    email = _RecordingSender()
    deliver_daily_digest(
        [_ok(host_a_clean, host_b, at=DAY1 + timedelta(hours=2))],
        DAY1 + timedelta(hours=2),
        store,
        chat_sender=None,
        email_sender=email,
    )
    assert len(email.sent) == 1


def test_an_empty_retry_closes_in_the_claim_and_never_consumes_an_attempt(tmp_path: Path):
    # Nothing left to say settles inside the claim's one transaction: the row
    # never goes through sending, no attempt is consumed, and a worker killed
    # anywhere nearby cannot fake an uncertain send out of items that were
    # confirmed refused. What was never taken still speaks the next day.
    store = DigestStore(tmp_path / "empty-retry.sqlite3")
    critical = _obs(vulns_critical=2)
    refused = _RecordingSender([DeliveryError("unexpected HTTP 400", uncertain=False)])
    deliver_daily_digest(
        [_ok(critical)],
        DAY1,
        store,
        chat_sender=_RecordingSender(),
        email_sender=refused,
        lease_seconds=10.0,
    )
    deliver_daily_digest(
        [_failed(critical, at=DAY1 + timedelta(hours=1))],
        DAY1 + timedelta(hours=1),
        store,
        chat_sender=_RecordingSender(),
        email_sender=_RecordingSender(),
        lease_seconds=10.0,
    )
    email_row = next(d for d in _delivery_rows(store, DAY1.date()) if d.channel == "email")
    assert email_row.state is DeliveryState.CLOSED
    assert email_row.attempts == 1
    assert email_row.last_error is not None and "closed without a send" in email_row.last_error

    next_day = _RecordingSender()
    deliver_daily_digest(
        [_ok(_obs(vulns_critical=2, at=DAY2), at=DAY2)],
        DAY2,
        store,
        chat_sender=_RecordingSender(),
        email_sender=next_day,
    )
    assert len(next_day.sent) == 1


def test_another_source_seeing_the_device_cannot_call_a_finding_over(tmp_path: Path):
    # A finding is over only when the source that reported it was read well
    # and no longer reports it. Another source that still sees the device
    # proves nothing about it: while the reporting source fails, the finding
    # stays active, the acknowledgement keeps holding, and no duplicate
    # email goes out when the reporting source returns.
    store = DigestStore(tmp_path / "recovery-proof.sqlite3")
    laptop = Observation(
        source="Action1",
        ref="TEST-REF-1",
        observed_at=DAY1,
        kind=Kind.COMPUTER,
        name="TEST-HOST-1",
        serial=None,
        macs=(mac(1),),
        online=True,
        vulns_critical=2,
    )
    sighting = Observation(
        source="UniFi",
        ref="TEST-REF-9",
        observed_at=DAY1,
        kind=Kind.CLIENT,
        name="TEST-HOST-1",
        serial=None,
        macs=(mac(1),),
        online=True,
    )
    email_day1 = _RecordingSender()
    deliver_daily_digest(
        [_ok(laptop), _ok(sighting, name="UniFi")],
        DAY1,
        store,
        chat_sender=_RecordingSender(),
        email_sender=email_day1,
    )
    assert len(email_day1.sent) == 1
    ack = Acknowledgement(
        subject=email_day1.sent[0].items[0].subject_id,
        finding="vulnerability",
        severity=Severity.CRITICAL,
        acknowledged_on=DAY1.date(),
        episode=1,
    )
    day2_sighting = Observation(
        source="UniFi",
        ref="TEST-REF-9",
        observed_at=DAY2,
        kind=Kind.CLIENT,
        name="TEST-HOST-1",
        serial=None,
        macs=(mac(1),),
        online=True,
    )
    deliver_daily_digest(
        [_failed(at=DAY2), _ok(day2_sighting, name="UniFi", at=DAY2)],
        DAY2,
        store,
        chat_sender=_RecordingSender(),
        email_sender=_RecordingSender(),
        acknowledgements=[ack],
    )
    state = store.list_finding_states()[0]
    assert state.status == "active"

    laptop_day3 = Observation(
        source="Action1",
        ref="TEST-REF-1",
        observed_at=DAY3,
        kind=Kind.COMPUTER,
        name="TEST-HOST-1",
        serial=None,
        macs=(mac(1),),
        online=True,
        vulns_critical=2,
    )
    day3_sighting = Observation(
        source="UniFi",
        ref="TEST-REF-9",
        observed_at=DAY3,
        kind=Kind.CLIENT,
        name="TEST-HOST-1",
        serial=None,
        macs=(mac(1),),
        online=True,
    )
    email_day3 = _RecordingSender()
    deliver_daily_digest(
        [_ok(laptop_day3, at=DAY3), _ok(day3_sighting, name="UniFi", at=DAY3)],
        DAY3,
        store,
        chat_sender=_RecordingSender(),
        email_sender=email_day3,
        acknowledgements=[ack],
    )
    assert email_day3.sent == []


def test_two_workers_over_midnight_send_one_digest_per_channel(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    # Two runs that overlap across UTC midnight hold nothing against each
    # other beforehand, so the claim itself must refuse a channel whose send
    # on another day is still live: one digest and one critical email, no
    # matter how the two runs interleave.
    store = DigestStore(tmp_path / "midnight-race.sqlite3")
    t_before = datetime(2026, 6, 1, 23, 59, 59, tzinfo=UTC)
    t_after = datetime(2026, 6, 2, 0, 0, 1, tzinfo=UTC)
    records_before = [_ok(_obs(vulns_critical=2, at=t_before), at=t_before)]
    records_after = [_ok(_obs(vulns_critical=2, at=t_after), at=t_after)]

    barrier = threading.Barrier(2, timeout=5)
    original_channel = digest_module._deliver_channel

    def synchronized_channel(**kwargs):
        if kwargs["channel"] == "chat":
            barrier.wait()
        return original_channel(**kwargs)

    monkeypatch.setattr(digest_module, "_deliver_channel", synchronized_channel)

    chat: list[DigestMessage] = []
    email: list[DigestMessage] = []
    lock = threading.Lock()

    def count_chat(message: DigestMessage) -> None:
        with lock:
            chat.append(message)

    def count_email(message: DigestMessage) -> None:
        with lock:
            email.append(message)

    def run(records, moment):
        deliver_daily_digest(
            records, moment, store, chat_sender=count_chat, email_sender=count_email
        )

    first = threading.Thread(target=run, args=(records_before, t_before))
    second = threading.Thread(target=run, args=(records_after, t_after))
    first.start()
    second.start()
    first.join(timeout=10)
    second.join(timeout=10)
    assert len(email) == 1
    assert len(chat) == 1


def test_a_2xx_webhook_outliving_its_limit_reports_sent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    # A webhook that answered 2xx is delivered even when the total time limit
    # fires while the rest of its answer is still being read: the run reports
    # the channel sent, not uncertain.
    store = DigestStore(tmp_path / "slow-2xx.sqlite3")
    captured_expired: list[threading.Event] = []

    class Reply:
        status = 200
        length = 10

        def read1(self, size):
            captured_expired[0].set()
            raise ConnectionResetError()

    class Connection:
        def __init__(self, *args, **kwargs):
            pass

        def request(self, *args, **kwargs):
            pass

        def getresponse(self):
            return Reply()

    class Plug:
        context = None

    @contextmanager
    def verified(parts, pem, limits, expired, deadline):
        captured_expired.append(expired)
        yield Plug()

    monkeypatch.setattr(net, "_verified_socket", verified)
    monkeypatch.setattr(net.http.client, "HTTPSConnection", Connection)
    result = deliver_daily_digest(
        [_ok(_obs(vulns_critical=2))],
        DAY1,
        store,
        chat_sender=WebhookSender("https://hooks.example.com/chat"),
        email_sender=None,
    )
    assert result.chat_status is DeliveryState.SENT


def _storage_item(episode: int = 1) -> DigestItem:
    return DigestItem(
        subject_id="TEST-HOST-1",
        subject_name="TEST-HOST-1",
        finding_key="storage",
        episode=episode,
        severity="high",
        severity_rank=3,
        summary="pool degraded",
        action="check the pool",
        link=None,
    )


def _delivery_rows(store: DigestStore, day: date) -> list:
    """Every delivery record for one day, read through the shipped state reader."""
    rows: list = []
    for state in DeliveryState:
        rows.extend(record for record in store.list_deliveries_in_state(state) if record.day == day)
    return sorted(rows, key=lambda record: record.channel)


def test_a_derived_finding_that_one_source_failed_to_read_is_not_over(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    # A finding the assessment derived names no source, so it is over only
    # when every source of the run was read well. Gone while one source
    # failed means not over: the episode stays, and its return the next day
    # is the same episode nobody is told about again.
    found = {
        1: {("host", "storage"): Finding(Severity.HIGH, "storage", "pool degraded", None)},
        2: {},
    }
    found[3] = found[1]
    store = DigestStore(tmp_path / "derived-failed.sqlite3")
    chat = _RecordingSender()
    for day in (1, 2, 3):
        now = DAY1 + timedelta(days=day - 1)
        monkeypatch.setattr(
            digest_module,
            "_confirmed_findings",
            lambda *_a, d=day: (found[d], {"host": "Host"}, {"host"}),
        )
        if day == 2:
            records = [_failed(name="ApplianceReport", at=now)]
        else:
            records = [_ok(name="ApplianceReport", at=now)]
        deliver_daily_digest(
            records,
            now,
            store,
            chat_sender=chat,
            email_sender=_RecordingSender(),
        )
    assert len(chat.sent) == 1


def test_a_source_that_is_not_configured_does_not_hold_a_derived_finding_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    # A source that is not configured was not asked: it reads nothing and
    # proves nothing, so it must not count against "every source of the run
    # was read well". A derived finding is over once the sources that were
    # asked all read well - an optional collector that was never set up
    # holds nothing open. A configured source that failed still does.
    found = {
        1: {("host", "storage"): Finding(Severity.HIGH, "storage", "pool degraded", None)},
        2: {},
    }
    found[3] = found[1]
    store = DigestStore(tmp_path / "derived-unconfigured.sqlite3")
    chat = _RecordingSender()
    for day in (1, 2, 3):
        now = DAY1 + timedelta(days=day - 1)
        monkeypatch.setattr(
            digest_module,
            "_confirmed_findings",
            lambda *_a, d=day: (found[d], {"host": "Host"}, {"host"}),
        )
        records = [_ok(name="ApplianceReport", at=now)]
        if day == 2:
            records.append(_unconfigured(name="Beszel", at=now))
        deliver_daily_digest(
            records,
            now,
            store,
            chat_sender=chat,
            email_sender=_RecordingSender(),
        )
    # Day 2 calls the finding over; its return on day 3 is a new episode,
    # told again.
    assert len(chat.sent) == 2


def test_a_source_that_read_well_and_dropped_the_device_calls_its_finding_over(tmp_path: Path):
    # The rule the README states: a finding is over when the source that
    # reported it was read well this run and no longer reports it. Another
    # source still seeing the device proves nothing in either direction -
    # it cannot call the finding over, and it cannot hold it open.
    store = DigestStore(tmp_path / "dropped.sqlite3")
    laptop = _obs(name="TEST-LAPTOP", ref="TEST-REF-L", serial="TEST-SERIAL-L", vulns_critical=2)
    client = _obs(
        name="TEST-LAPTOP",
        ref="TEST-REF-L",
        serial="TEST-SERIAL-L",
        source="UniFi",
        kind=Kind.CLIENT,
        at=DAY2,
    )
    other = _obs(name="TEST-OTHER", ref="TEST-REF-O", serial="TEST-SERIAL-O", at=DAY2)
    email = _RecordingSender()
    deliver_daily_digest(
        [_ok(laptop)],
        DAY1,
        store,
        chat_sender=_RecordingSender(),
        email_sender=email,
    )
    assert len(email.sent) == 1
    # Day 2: the reporting source read OK and no longer lists the device;
    # the network source still sees it as a clean client.
    deliver_daily_digest(
        [_ok(other), _ok(client, name="UniFi", at=DAY2)],
        DAY2,
        store,
        chat_sender=_RecordingSender(),
        email_sender=email,
    )
    # Day 3: the vulnerability is back, so a new episode is told again.
    deliver_daily_digest(
        [_ok(replace(laptop, vulns_critical=2, observed_at=DAY3))],
        DAY3,
        store,
        chat_sender=_RecordingSender(),
        email_sender=email,
    )
    assert len(email.sent) == 2


def test_a_source_whose_report_lists_no_device_calls_its_finding_over(tmp_path: Path):
    # The README rule holds also when the device is gone from the view: the
    # source read well this run and no longer names the device - an empty
    # report is a reading, not a silence - so the finding is over, and its
    # return the next day starts a new episode that is told again.
    store = DigestStore(tmp_path / "empty-report.sqlite3")
    chat = _RecordingSender()
    email = _RecordingSender()
    deliver_daily_digest(
        [_ok(_obs(online=False, at=DAY1), at=DAY1)],
        DAY1,
        store,
        chat_sender=chat,
        email_sender=email,
    )
    assert len(chat.sent) == 1
    res2 = deliver_daily_digest([_ok(at=DAY2)], DAY2, store, chat_sender=chat, email_sender=email)
    assert res2.chat_status is None
    [state] = store.list_finding_states()
    assert (state.finding_key, state.status) == ("offline", "recovered")
    res3 = deliver_daily_digest(
        [_ok(_obs(online=False, at=DAY3), at=DAY3)],
        DAY3,
        store,
        chat_sender=chat,
        email_sender=email,
    )
    assert res3.chat_status == DeliveryState.SENT
    [state] = store.list_finding_states()
    assert state.episode == 2


def test_a_failed_read_with_the_device_gone_from_the_view_is_never_over(tmp_path: Path):
    # Gone from the view is over only when the reporting source read well:
    # a failed read that lists nothing is a silence, not an empty report.
    store = DigestStore(tmp_path / "gone-failed.sqlite3")
    chat = _RecordingSender()
    email = _RecordingSender()
    deliver_daily_digest(
        [_ok(_obs(online=False, at=DAY1), at=DAY1)],
        DAY1,
        store,
        chat_sender=chat,
        email_sender=email,
    )
    res2 = deliver_daily_digest(
        [_failed(at=DAY2)], DAY2, store, chat_sender=chat, email_sender=email
    )
    assert res2.chat_status is None
    [state] = store.list_finding_states()
    assert (state.finding_key, state.status) == ("offline", "active")


def test_a_derived_finding_is_over_when_the_run_read_everything_and_the_view_is_empty(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    # A derived finding names no source, so an empty view proves it over only
    # when every source of the run was read well - the same rule the run
    # applies when the device is still there.
    found = {
        1: {("host", "storage"): Finding(Severity.HIGH, "storage", "pool degraded", None)},
        2: {},
    }
    store = DigestStore(tmp_path / "derived-empty.sqlite3")
    chat = _RecordingSender()
    for day in (1, 2):
        now = DAY1 + timedelta(days=day - 1)
        monkeypatch.setattr(
            digest_module,
            "_confirmed_findings",
            lambda *_a, d=day: (found[d], {} if d == 2 else {"host": "Host"}, set()),
        )
        deliver_daily_digest(
            [_ok(name="ApplianceReport", at=now)],
            now,
            store,
            chat_sender=chat,
            email_sender=_RecordingSender(),
        )
    [state] = store.list_finding_states()
    assert (state.finding_key, state.status) == ("storage", "recovered")


def test_a_close_without_a_send_gives_its_attempt_back(tmp_path: Path):
    # A claim that closes without sending spent nothing: the attempt comes
    # back, so later items the very same day can still claim the row. With
    # an attempt bound of one, a refund-less close would lock the day out.
    store = DigestStore(tmp_path / "refund.sqlite3")
    day = DAY1.date()
    outcome, record = store.prepare_delivery(
        day=day,
        channel="email",
        items_json=encode_items([_storage_item().to_dict()]),
        now=DAY1,
        lease_seconds=60.0,
        max_attempts=1,
        sayable_filter=lambda channel, items: [],
    )
    assert outcome.name == "SETTLED" and record is not None
    assert record.state is DeliveryState.CLOSED
    assert record.attempts == 0
    outcome, record = store.prepare_delivery(
        day=day,
        channel="email",
        items_json=encode_items([_storage_item().to_dict()]),
        now=DAY1 + timedelta(hours=1),
        lease_seconds=60.0,
        max_attempts=1,
    )
    assert outcome.name == "SEND" and record is not None and record.attempts == 1


def test_an_ordinary_error_is_stored_exactly_as_reported(tmp_path: Path):
    # The error washer only flattens whitespace and trims the length; ordinary
    # text - a bare pipe, a letter, a colon - is not markup and comes back
    # out of the record exactly as it went in.
    store = DigestStore(tmp_path / "clean.sqlite3")
    day = DAY1.date()
    outcome, _ = store.prepare_delivery(
        day=day,
        channel="chat",
        items_json=encode_items([_storage_item().to_dict()]),
        now=DAY1,
        lease_seconds=60.0,
    )
    assert outcome.name == "SEND"
    store.mark_outcome(
        day=day,
        channel="chat",
        state=DeliveryState.FAILED,
        error="send failed | code 42: a|b|c",
        now=DAY1 + timedelta(seconds=1),
        attempts=1,
    )
    [row] = _delivery_rows(store, day)
    assert row.state is DeliveryState.FAILED
    assert row.last_error == "send failed | code 42: a|b|c"


def test_the_record_holds_exactly_what_the_claim_will_send(tmp_path: Path):
    # The narrowing runs inside the claim's own transaction, so the record
    # is written already narrowed: what the record keeps is what will be
    # sent. An uncertainty later advances the markers for exactly those
    # items and no others, so nothing said by another worker can keep
    # this row's uncertainty alive.
    store = DigestStore(tmp_path / "narrowed.sqlite3")
    day = DAY1.date()
    said = _storage_item()
    fresh = replace(_storage_item(), subject_id="TEST-HOST-2", subject_name="TEST-HOST-2")
    outcome, _ = store.prepare_delivery(
        day=day,
        channel="email",
        items_json=encode_items([said.to_dict()]),
        now=DAY1,
        lease_seconds=60.0,
    )
    assert outcome.name == "SEND"
    store.mark_sent(
        day=day,
        channel="email",
        now=DAY1,
        reported=[(said.subject_id, said.finding_key, said.episode, said.severity_rank)],
        attempts=1,
    )
    outcome, record = store.prepare_delivery(
        day=DAY2.date(),
        channel="email",
        items_json=encode_items([said.to_dict(), fresh.to_dict()]),
        now=DAY2,
        lease_seconds=60.0,
        sayable_filter=lambda channel, items: [
            raw for raw in items if raw["subject_id"] == "TEST-HOST-2"
        ],
    )
    assert outcome.name == "SEND" and record is not None
    assert [raw["subject_id"] for raw in decode_items(record.items_json)] == ["TEST-HOST-2"]


def test_seen_subjects_takes_no_default():
    # A caller that omits the day's device list would end the finding of
    # every device the run did not prove. The store refuses such a call
    # outright instead of guessing an empty day.
    parameters = inspect.signature(DigestStore.sync_episodes).parameters
    assert parameters["seen_subjects"].default is inspect.Parameter.empty


_SCAN_DIGEST = "sha256:" + "c" * 64


def _workload_obs(name="checkout", digest=_SCAN_DIGEST, at=DAY1) -> Observation:
    # What the Kubernetes collector gives for a ready workload: a digest,
    # an online state, and no vulnerability counts.
    return Observation(
        source="Kubernetes",
        ref="TEST-POD-UID-9",
        observed_at=at,
        kind=Kind.WORKLOAD,
        name=name,
        detail="container app in namespace test",
        image_digest=digest,
        online=True,
    )


def _scan_match(advisory, severity="critical") -> VulnerabilityMatch:
    return VulnerabilityMatch(advisory, "openssl", "1.2.3", severity, "2.0.1", None)


def _scan_obs(digest=_SCAN_DIGEST, matches=(), at=DAY1) -> Observation:
    report = ImageScanReport(
        digest,
        "ok",
        at - timedelta(hours=1),
        at - timedelta(hours=2),
        "grype",
        matches,
        None,
    )
    return Observation(
        "ImageScan",
        digest,
        at,
        Kind.WORKLOAD,
        digest,
        image_digest=digest,
        image_scan=report,
    )


def _scan_day(*observations, at=DAY1, name="Kubernetes"):
    return _ok(*observations, name=name, at=at)


def test_the_digest_line_says_how_many_more_critical_findings_there_are():
    # The digest tells one line per device and kind. A second critical
    # advisory on the same image must not vanish behind the first: the line
    # names the one that speaks and says how many more of its level sit
    # behind it. A lower finding does not count into that number.
    records = [
        _scan_day(_workload_obs(at=DAY1), at=DAY1),
        _scan_day(
            _scan_obs(
                matches=(
                    _scan_match("CVE-2026-0201"),
                    _scan_match("CVE-2026-0202"),
                    _scan_match("CVE-2026-0203", "medium"),
                ),
                at=DAY1,
            ),
            at=DAY1,
            name="ImageScan",
        ),
    ]
    observed, names, _confirmed = digest_module._confirmed_findings(records, DAY1, None)
    key = next(id_ for id_, name_ in names.items() if name_ == "checkout")
    representative = observed[(key, "vulnerability")]
    # The extra count is anchored to the scan's own matches, not to the
    # formatter's prose: two critical advisories went in, one speaks, so
    # one more sits behind it - and the lower finding stays out of it.
    criticals_in = {"CVE-2026-0201", "CVE-2026-0202"}
    extra = len(criticals_in) - 1
    assert "CVE-2026-0201" in representative.summary, representative.summary
    assert f"{extra} more critical finding" in representative.summary, representative.summary
    assert f"{extra + 1} more critical findings" not in representative.summary


def test_a_recovered_workload_finding_ends_in_the_digest(tmp_path: Path):
    # A workload finding can end on a day whose proof is a clean, current
    # scan: the collector reports no counts, the scan is the evidence, the
    # day is confirmed because no gap stands - and the finding's return the
    # next day starts a new episode that is told again.
    store = DigestStore(tmp_path / "workload-recover.sqlite3")
    chat = _RecordingSender()
    email = _RecordingSender()
    res1 = deliver_daily_digest(
        [
            _scan_day(_workload_obs(at=DAY1), at=DAY1),
            _scan_day(
                _scan_obs(matches=(_scan_match("CVE-2026-0204"),), at=DAY1),
                at=DAY1,
                name="ImageScan",
            ),
        ],
        DAY1,
        store,
        chat_sender=chat,
        email_sender=email,
    )
    assert res1.chat_status == DeliveryState.SENT
    assert res1.email_status == DeliveryState.SENT
    res2 = deliver_daily_digest(
        [
            _scan_day(_workload_obs(at=DAY2), at=DAY2),
            _scan_day(_scan_obs(at=DAY2), at=DAY2, name="ImageScan"),
        ],
        DAY2,
        store,
        chat_sender=chat,
        email_sender=email,
    )
    assert res2.chat_status is None
    [state] = store.list_finding_states()
    assert (state.finding_key, state.status) == ("vulnerability", "recovered")
    res3 = deliver_daily_digest(
        [
            _scan_day(_workload_obs(at=DAY3), at=DAY3),
            _scan_day(
                _scan_obs(matches=(_scan_match("CVE-2026-0204"),), at=DAY3),
                at=DAY3,
                name="ImageScan",
            ),
        ],
        DAY3,
        store,
        chat_sender=chat,
        email_sender=email,
    )
    assert res3.chat_status == DeliveryState.SENT
    [state] = store.list_finding_states()
    assert state.episode == 2


def _evidence_env(tmp_path: Path) -> dict[str, str]:
    lifecycle = tmp_path / "lifecycle.json"
    entry = {
        "edition": "TEST-OS",
        "release": "1",
        "end_of_support_on": "2020-01-01",
        "published_on": "2019-01-01",
        "source": "TEST-PUBLISHER",
    }
    lifecycle.write_text(json.dumps({"entries": [entry]}), encoding="utf-8")
    notices = tmp_path / "security.sqlite3"
    with contextlib.closing(sqlite3.connect(notices)) as db, db:
        db.executescript(SCHEMA.read_text(encoding="utf-8"))
        db.execute(
            "INSERT INTO products (id, name, version_scheme)"
            " VALUES (1, 'managed-connector', 'dotted')"
        )
        db.execute(
            "INSERT INTO product_notices (product_id, publisher, reference, min_safe_version,"
            " severity, action, revised_on) VALUES (1, 'TEST-VENDOR', 'TEST-1', '2.6.0', 'high',"
            " 'Upgrade connector', '2026-01-01')"
        )
    return {
        "KEEP_INVENTORY_DSN": "postgresql://localhost/test",
        "KEEP_DIGEST_STATE_DB": str(tmp_path / "state.sqlite3"),
        "KEEP_DIGEST_CHAT_URL": "https://hooks.example.com/chat",
        "KEEP_OS_LIFECYCLE_PATH": str(lifecycle),
        "KEEP_SECURITY_DB": str(notices),
    }


def _run_with_evidence(env: dict[str, str], monkeypatch) -> tuple[int, list[str]]:
    old_system = replace(
        _obs(name="old-system.example", serial="TEST-SERIAL-0301"),
        os_edition="TEST-OS",
        os_release="1",
    )
    connector = replace(
        _obs(name="connector.example", ref="TEST-REF-2", serial="TEST-SERIAL-0302"),
        macs=(mac(2),),
        connector=ConnectorBuildReport(
            product="managed-connector",
            enrollment_ref="TEST-ENR-1",
            installed_build="2.5.0",
            reported_at=DAY1 - timedelta(minutes=5),
        ),
    )
    records = {name: _ok(name=name, at=DAY1) for name in DIGEST_SOURCES}
    records["Action1"] = _ok(old_system, connector, at=DAY1)
    sent: list[str] = []

    class _Store:
        def __init__(self, dsn: str):
            pass

        def read(self, names):
            return records, []

    def fake_fetch_json(url, *, headers=None, body=None, **_):
        sent.append(body if isinstance(body, str) else json.dumps(body, default=str))
        return {"ok": True}

    monkeypatch.setattr(digest_module, "ReadingStore", _Store)
    monkeypatch.setattr(digest_module, "fetch_json", fake_fetch_json)
    return digest_module.run_from_env(env, now=DAY1), sent


def test_the_digest_judges_by_the_same_evidence_as_the_pages(tmp_path: Path, monkeypatch):
    code, sent = _run_with_evidence(_evidence_env(tmp_path), monkeypatch)
    assert code == 0
    (message,) = sent
    assert "Operating system end of support" in message
    assert "connector.example" in message


def test_evidence_that_cannot_be_read_fails_the_run_and_sends_nothing(
    tmp_path: Path, monkeypatch, caplog
):
    env = _evidence_env(tmp_path)
    Path(env["KEEP_OS_LIFECYCLE_PATH"]).write_text("{", encoding="utf-8")
    assert _run_with_evidence(env, monkeypatch) == (1, [])
    assert "digest_evidence_unreadable" in caplog.text
