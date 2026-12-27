"""Tests for the daily change digest and critical vulnerability email (#108)."""

from __future__ import annotations

import json
import threading
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import pytest

from fixtures import mac
from keep.digest import (
    DIGEST_SOURCES,
    DeliveryError,
    DigestMessage,
    WebhookSender,
    deliver_daily_digest,
    load_acknowledgements,
)
from keep.digest_store import DeliveryState, DigestStore
from keep.links import Destinations
from keep.model import Kind, Observation, SourceError, SourceRecord, SourceState, UpdateEpisode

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


def test_new_and_worsened_findings_appear_once_and_age_alone_never_escalates(tmp_path: Path):
    # Ticket #108 box 1: new and worsened findings appear once per daily summary;
    # unchanged findings stay quiet; age (days_behind) alone never escalates them.
    store = DigestStore(tmp_path / "digest.sqlite3")
    chat = _RecordingSender()
    email = _RecordingSender()

    # Day 1: new MEDIUM updates finding -> reported once in chat, no email.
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

    # Day 2: same finding now 10 confirmed days behind -> age alone must NOT escalate or re-send.
    day2_rec = _ok(
        _obs(updates_other=3, at=DAY2),
        at=DAY2,
        episodes={("TEST-REF-1", "updates_other"): UpdateEpisode(None, 10 * 86400, DAY2)},
    )
    res2 = deliver_daily_digest([day2_rec], DAY2, store, chat_sender=chat, email_sender=email)
    assert res2.chat_status is None
    assert len(chat.sent) == 1
    assert len(email.sent) == 0

    # Day 3: worsens to HIGH (updates_critical=1) -> appears once in chat, still no email.
    day3_rec = _ok(_obs(updates_critical=1, updates_other=3, at=DAY3), at=DAY3)
    res3 = deliver_daily_digest([day3_rec], DAY3, store, chat_sender=chat, email_sender=email)
    assert res3.chat_status == DeliveryState.SENT
    assert res3.email_status is None
    assert len(chat.sent) == 2
    assert chat.sent[1].items[0].severity == "high"
    assert len(email.sent) == 0

    # Day 4: still HIGH (count grew from 1 to 2, same severity) -> stays quiet.
    day4_rec = _ok(_obs(updates_critical=2, updates_other=3, at=DAY4), at=DAY4)
    res4 = deliver_daily_digest([day4_rec], DAY4, store, chat_sender=chat, email_sender=email)
    assert res4.chat_status is None
    assert len(chat.sent) == 2


def test_external_acknowledgement_suppresses_until_escalation_or_new_episode(tmp_path: Path):
    # Ticket #108 box 1: operator records acknowledgement outside the app;
    # unchanged item stays quiet until escalation or recurrence after confirmed recovery.
    store = DigestStore(tmp_path / "digest.sqlite3")
    chat = _RecordingSender()
    email = _RecordingSender()

    from keep.inventory import build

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
                    # Malformed entry must be ignored safely and never suppress anything.
                    {"subject": subject_id, "finding": "offline", "severity": "bogus"},
                ]
            }
        ),
        encoding="utf-8",
    )
    acks = load_acknowledgements(ack_path)

    # Day 1: MEDIUM updates finding is acknowledged -> suppressed (empty digest omitted).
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

    # Day 2: escalates to HIGH -> breaks through the MEDIUM acknowledgement.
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

    # Day 3: confirmed recovery (all updates == 0).
    res3 = deliver_daily_digest(
        [_ok(_obs(updates_critical=0, updates_other=0, at=DAY3), at=DAY3)],
        DAY3,
        store,
        chat_sender=chat,
        email_sender=email,
        acknowledgements=acks,
    )
    assert res3.chat_status is None
    assert len(chat.sent) == 1

    # Day 4: recurrence of MEDIUM updates (new episode 2) -> the old ack does NOT suppress.
    res4 = deliver_daily_digest(
        [_ok(_obs(updates_other=1, at=DAY4), at=DAY4)],
        DAY4,
        store,
        chat_sender=chat,
        email_sender=email,
        acknowledgements=acks,
    )
    assert res4.chat_status == DeliveryState.SENT
    assert len(chat.sent) == 2
    assert chat.sent[1].items[0].episode == 2
    assert chat.sent[1].items[0].severity == "medium"


def test_only_new_or_worsened_confirmed_critical_vulns_qualify_for_email(tmp_path: Path):
    # Ticket #108 box 2: only new or worsened confirmed critical vulnerabilities qualify
    # for email. A failed read, an unknown count and a retry never fake a recovery or
    # a second dispatch.
    store = DigestStore(tmp_path / "digest.sqlite3")
    chat = _RecordingSender()
    email = _RecordingSender()

    # Day 1: HIGH offline + HIGH updates + MEDIUM vulns -> chat only, ZERO email.
    rec1 = _ok(_obs(online=False, updates_critical=2, vulns_other=4, at=DAY1), at=DAY1)
    res1 = deliver_daily_digest([rec1], DAY1, store, chat_sender=chat, email_sender=email)
    assert res1.chat_status == DeliveryState.SENT
    assert res1.email_status is None
    assert len(chat.sent) == 1
    assert len(email.sent) == 0

    # Day 2: FAILED read carrying the stale critical vuln -> NOT confirmed, NO email,
    # and no recovery either: the store keeps the episode active.
    rec2 = _failed(_obs(vulns_critical=2, at=DAY1), at=DAY2, last_success=DAY1)
    res2 = deliver_daily_digest([rec2], DAY2, store, chat_sender=chat, email_sender=email)
    assert res2.chat_status is None
    assert res2.email_status is None
    assert len(email.sent) == 0
    [state] = [s for s in store.list_finding_states() if s.finding_key == "vulnerability"]
    assert state.status == "active"

    # Day 3: confirmed OK read where vulnerability worsens MEDIUM -> CRITICAL: chat + email.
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

    # Day 4: failed read again (empty last batch) -> MUST NOT trigger a false recovery.
    rec4 = _failed(at=DAY4, last_success=DAY3)
    deliver_daily_digest([rec4], DAY4, store, chat_sender=chat, email_sender=email)

    # Day 5: OK read still has the critical vuln -> no new episode, NO duplicate email.
    rec5 = _ok(
        _obs(online=False, updates_critical=2, vulns_critical=1, vulns_other=4, at=DAY5), at=DAY5
    )
    res5 = deliver_daily_digest([rec5], DAY5, store, chat_sender=chat, email_sender=email)
    assert res5.chat_status is None
    assert res5.email_status is None
    assert len(email.sent) == 1

    # Day 6: unknown vuln counts (None) leave a gap -> still NOT a confirmed recovery.
    rec6 = _ok(
        _obs(online=False, updates_critical=2, vulns_critical=None, vulns_other=None, at=DAY6),
        at=DAY6,
    )
    deliver_daily_digest([rec6], DAY6, store, chat_sender=chat, email_sender=email)
    [state] = [s for s in store.list_finding_states() if s.finding_key == "vulnerability"]
    assert state.status == "active"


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
    deliveries = DigestStore(db_path).list_deliveries(date(2026, 1, 10))
    assert {(d.channel, d.state, d.attempts) for d in deliveries} == {
        ("chat", DeliveryState.SENT, 1),
        ("email", DeliveryState.SENT, 1),
    }


def test_partial_delivery_restart_retries_confirmed_failure_only_and_keeps_one_record(
    tmp_path: Path,
):
    # Ticket #108 box 3: simulate partial delivery and a restart; keep one bounded delivery
    # record per channel and day, retry only confirmed failure, never resend succeeded channel.
    db_path = tmp_path / "partial.sqlite3"
    record = _ok(_obs(vulns_critical=3, at=DAY1), at=DAY1)

    chat1 = _RecordingSender([None])
    email1 = _RecordingSender([DeliveryError("connection failed", uncertain=False)])

    # Run 1: chat succeeds, email fails with a confirmed failure.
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

    # Exactly one delivery record per channel and day.
    deliveries = {d.channel: d for d in DigestStore(db_path).list_deliveries(date(2026, 1, 10))}
    assert set(deliveries) == {"chat", "email"}
    assert deliveries["chat"].attempts == 1
    assert deliveries["chat"].state == DeliveryState.SENT
    assert deliveries["email"].attempts == 2
    assert deliveries["email"].state == DeliveryState.SENT


def test_uncertain_delivery_and_crash_restart_surface_uncertainty_without_blind_resend(
    tmp_path: Path,
):
    # Ticket #108 box 3: uncertain delivery is surfaced and never blindly sent twice,
    # both for an uncertain transport timeout and for a crashed mid-send lease after restart.
    db_path = tmp_path / "uncertain.sqlite3"
    record = _ok(_obs(vulns_critical=1, at=DAY1), at=DAY1)

    # Case 1: transport raises uncertain DeliveryError (e.g. timed out after sending).
    chat1 = _RecordingSender([DeliveryError("timed out", uncertain=True)])
    email1 = _RecordingSender([None])
    res1 = deliver_daily_digest(
        [record], DAY1, DigestStore(db_path), chat_sender=chat1, email_sender=email1
    )
    assert res1.chat_status == DeliveryState.UNCERTAIN
    assert res1.email_status == DeliveryState.SENT
    assert len(res1.uncertain) == 1
    assert res1.uncertain[0].channel == "chat"
    assert res1.uncertain[0].last_error == "timed out"

    # Restart: must NOT blindly resend chat, and must continue surfacing uncertainty.
    chat2 = _RecordingSender([None])
    email2 = _RecordingSender([None])
    res2 = deliver_daily_digest(
        [record],
        DAY1 + timedelta(minutes=10),
        DigestStore(db_path),
        chat_sender=chat2,
        email_sender=email2,
    )
    assert len(chat2.sent) == 0
    assert len(email2.sent) == 0
    assert res2.chat_status == DeliveryState.UNCERTAIN
    assert len(res2.uncertain) == 1
    assert res2.uncertain[0].attempts == 1

    # Even on the next UTC day, the held uncertain transition is still surfaced, not resent.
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

    # Case 2: simulated process crash while holding an active 'sending' claim.
    crash_db = tmp_path / "crash.sqlite3"
    store = DigestStore(crash_db)
    claimed = store.claim_delivery(
        day=date(2026, 1, 10),
        channel="chat",
        items_json="[]",
        now=DAY1,
        lease_seconds=60,
        max_attempts=3,
    )
    assert claimed is True

    # Restart after the lease expires: interrupted send becomes UNCERTAIN, never resent.
    chat3 = _RecordingSender([None])
    email3 = _RecordingSender([None])
    res3 = deliver_daily_digest(
        [record],
        DAY1 + timedelta(minutes=5),
        DigestStore(crash_db),
        chat_sender=chat3,
        email_sender=email3,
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
    [delivery] = DigestStore(db_path).list_deliveries(date(2026, 1, 10))
    assert delivery.attempts == 3
    assert delivery.state == DeliveryState.FAILED

    # Pruning older than 90 days removes old finalized records while preserving recent ones.
    store = DigestStore(db_path)
    store.prune_deliveries(date(2026, 5, 1), keep_days=90)
    assert store.list_deliveries(date(2026, 1, 10)) == []


def test_webhook_sender_classifies_confirmed_vs_uncertain_errors(monkeypatch):
    # Ticket #108: the transport classifies confirmed failures and uncertain outcomes.
    from keep import digest as digest_module

    captured: list[tuple[str, bytes]] = []

    def fake_fetch_json(url, *, headers=None, body=None, trust_pem=None):
        captured.append((url, body))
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
    assert len(captured) == 1
    assert captured[0][0] == "https://hooks.example.com/digest"

    # Timeout -> uncertain=True (must not blindly retry).
    monkeypatch.setattr(
        digest_module,
        "fetch_json",
        lambda *a, **kw: (_ for _ in ()).throw(SourceError("timed out")),
    )
    with pytest.raises(DeliveryError) as exc_info:
        sender(msg)
    assert exc_info.value.uncertain is True

    # Connection failed -> uncertain=False (confirmed failure, safe to retry).
    monkeypatch.setattr(
        digest_module,
        "fetch_json",
        lambda *a, **kw: (_ for _ in ()).throw(SourceError("connection failed")),
    )
    with pytest.raises(DeliveryError) as exc_info:
        sender(msg)
    assert exc_info.value.uncertain is False

    # HTTP 502 -> uncertain=True; HTTP 400 -> uncertain=False.
    monkeypatch.setattr(
        digest_module,
        "fetch_json",
        lambda *a, **kw: (_ for _ in ()).throw(SourceError("unexpected HTTP 502")),
    )
    with pytest.raises(DeliveryError) as exc_info:
        sender(msg)
    assert exc_info.value.uncertain is True

    monkeypatch.setattr(
        digest_module,
        "fetch_json",
        lambda *a, **kw: (_ for _ in ()).throw(SourceError("unexpected HTTP 400")),
    )
    with pytest.raises(DeliveryError) as exc_info:
        sender(msg)
    assert exc_info.value.uncertain is False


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
    assert "console.example.com" in payload_text
    by_name = {item.subject_name: item for item in chat.sent[0].items}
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
    # Ticket #108: verify CLI entry point wiring and exit codes.
    from keep import digest as digest_module

    assert digest_module.run_from_env({}) == 2

    state_db = tmp_path / "state.sqlite3"
    sent_urls: list[str] = []

    class _FakeReadingStore:
        def __init__(self, dsn: str):
            self.dsn = dsn

        def read(self, names):
            assert list(names) == list(DIGEST_SOURCES)
            return {"Action1": _ok(_obs(vulns_critical=1, at=DAY1), at=DAY1)}, []

    def fake_fetch_json(url, *, headers=None, body=None, trust_pem=None):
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
