from datetime import timedelta

from keep import digest
from keep.digest_store import DigestStore
from keep.inventory import Finding, Severity
from test_digest import DAY1, _ok, _RecordingSender


def test_a_finding_an_assessment_derived_is_over_and_told_again_when_it_returns(
    tmp_path, monkeypatch
):
    """Storage, protection, support and connector findings are made in _to_findings
    and name no source. Gone on day 2 with every source read well, back on day 3."""
    found = {
        1: {("host", "storage"): Finding(Severity.HIGH, "storage", "pool degraded", None)},
        2: {},
    }
    found[3] = found[1]
    store = DigestStore(tmp_path / "d.sqlite3")
    chat = _RecordingSender()
    for day in (1, 2, 3):
        now = DAY1 + timedelta(days=day - 1)
        monkeypatch.setattr(
            digest, "_confirmed_findings", lambda *_a, d=day: (found[d], {"host": "Host"}, {"host"})
        )
        digest.deliver_daily_digest(
            [_ok(name="ApplianceReport", at=now)],
            now,
            store,
            chat_sender=chat,
            email_sender=_RecordingSender(),
        )
    assert len(chat.sent) == 2
