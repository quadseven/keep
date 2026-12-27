import shutil
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from fixtures import mac
from keep import inventory, security
from keep import web as web_module
from keep.model import Kind, SourceRecord, SourceState
from test_web import HEADERS, NOW, client, obs, ok_record

SCHEMA = Path(__file__).resolve().parents[1] / "src/keep/security.sql"


@pytest.fixture(scope="module")
def _security_db_template(tmp_path_factory):
    path = tmp_path_factory.mktemp("security_db") / "security.sqlite3"
    with closing(sqlite3.connect(path)) as db:
        db.execute("PRAGMA synchronous = OFF")
        db.executescript(SCHEMA.read_text(encoding="ascii"))
        db.executescript("""
            INSERT INTO people (id, name) VALUES (1, 'TEST-ADULT <b>'), (2, 'TEST-SECOND');
            UPDATE people SET breach_count = 2, latest_breach_on = '2026-01-01',
                passwords_involved = 1, breach_checked_on = '2026-01-02' WHERE id = 1;
            INSERT INTO controls (person_id, control, status, checked_on)
                VALUES (1, 'equifax_freeze', 'in place', '2026-01-03');
        """)
    return path


@pytest.fixture
def security_db(tmp_path, _security_db_template):
    path = tmp_path / "security.sqlite3"
    shutil.copyfile(_security_db_template, path)
    return path


def test_security_is_linked_and_read_only():
    web = client([])
    assert 'href="/security"' in web.get("/", headers=HEADERS).text
    assert "Security database is not configured" in web.get("/security", headers=HEADERS).text
    assert web.get("/api/v1/security", headers=HEADERS).json() == {
        "configured": False,
        "people": [],
        "incidents": [],
        "notices": [],
        "notices_table": True,
    }
    for path in ("/security", "/api/v1/security"):
        assert web.post(path, headers=HEADERS).status_code == 405


@pytest.mark.parametrize("path", ["/security", "/api/v1/security"])
def test_security_responses_are_not_cached(security_db, path):
    response = client([], security_db=security_db).get(path, headers=HEADERS)
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"


def test_security_api_shows_dated_verified_posture_and_unknowns(security_db):
    web = client([], security_db=security_db)
    response = web.get("/api/v1/security", headers=HEADERS)
    payload = response.json()
    assert payload["configured"] is True
    adult, second = payload["people"]
    assert adult["breach"] == {
        "count": 2,
        "latest_breach_name": None,
        "latest_breach_on": "2026-01-01",
        "passwords_involved": True,
        "checked_on": "2026-01-02",
    }
    assert second["breach"] == dict.fromkeys(adult["breach"])
    assert [control["label"] for control in adult["controls"]] == [
        "Equifax credit freeze",
        "Experian credit freeze",
        "TransUnion credit freeze",
        "IRS Identity Protection PIN",
        "SSA account lock",
        "E-Verify Self Lock",
        "Primary email passkey or 2FA",
        "Password manager Watchtower review",
    ]
    assert [(control["status"], control["checked_on"]) for control in adult["controls"][:2]] == [
        ("in place", "2026-01-03"),
        ("unknown", None),
    ]
    assert adult["devices"] == []


def test_security_page_shows_dated_verified_posture_and_unknowns(security_db):
    page = client([], security_db=security_db).get("/security", headers=HEADERS).text
    assert "TEST-ADULT &lt;b&gt;" in page and "TEST-ADULT <b>" not in page
    assert "TEST-SECOND" in page
    assert "Breach count: 2" in page and "Passwords involved: Yes" in page
    assert 'Last checked: <time datetime="2026-01-02">2026-01-02</time>' in page
    assert (
        'Equifax credit freeze: <span class="state ok">In place</span> '
        '(checked <time datetime="2026-01-03">2026-01-03</time>)' in page
    )
    assert (
        'Experian credit freeze: <span class="state wait">Unknown</span> (check date unknown)'
        in page
    )
    assert "Breach count: Unknown" in page


def test_breach_summary_names_the_latest_notice_and_preserves_confirmed_zero(security_db):
    with closing(sqlite3.connect(security_db)) as db:
        db.executescript("""
            UPDATE people SET latest_breach_name = 'TEST-BREACH <b>' WHERE id = 1;
            UPDATE people SET breach_count = 0, passwords_involved = 0,
                breach_checked_on = '2026-01-04' WHERE id = 2;
        """)
    web = client([], security_db=security_db)
    adult, second = web.get("/api/v1/security", headers=HEADERS).json()["people"]
    assert adult["breach"]["latest_breach_name"] == "TEST-BREACH <b>"
    assert second["breach"]["count"] == 0 and second["breach"]["passwords_involved"] is False
    page = web.get("/security", headers=HEADERS).text
    assert (
        'Most recent breach: TEST-BREACH &lt;b&gt; (<time datetime="2026-01-01">2026-01-01</time>)'
        in page
    )
    assert "Most recent breach: None reported" in page
    assert "Passwords involved: No" in page


def test_security_refuses_unauthenticated_requests_before_reading_database(tmp_path):
    path = tmp_path / "missing.sqlite3"
    web = client([], security_db=path)
    for route in ("/security", "/api/v1/security"):
        assert web.get(route).status_code == 403
        response = web.get(route, headers=HEADERS)
        assert response.status_code == 503
        assert "Security database unavailable" in response.text
        assert path.name not in response.text
    assert not path.exists()


def test_a_claimed_control_or_breach_status_requires_a_valid_date(security_db):
    with closing(sqlite3.connect(security_db)) as db:
        with pytest.raises(sqlite3.IntegrityError):
            db.execute("UPDATE people SET breach_count = 0 WHERE id = 2")
        with pytest.raises(sqlite3.IntegrityError):
            db.execute("UPDATE controls SET checked_on = '2026-02-30'")


@pytest.fixture
def security_with_devices(security_db):
    with closing(sqlite3.connect(security_db)) as db, db:
        db.execute("PRAGMA synchronous = OFF")
        db.execute(
            """
            INSERT INTO device_owners (person_id, source, source_ref, label) VALUES
                (1, 'Action1', 'TEST-ENDPOINT-1', 'TEST-LABEL-1'),
                (1, 'UniFi', ?, 'TEST-LABEL-1'),
                (1, 'UniFi', ?, 'TEST-LABEL-2'),
                (1, 'Action1', 'TEST-ENDPOINT-4', 'TEST-UNREAD'),
                (2, 'Action1', 'TEST-ENDPOINT-3', 'TEST-LABEL-3');
        """,
            (
                mac(1),
                mac(2),
            ),
        )
    worst = obs(
        "TEST-WORST <i>",
        ref="TEST-ENDPOINT-1",
        macs=(mac(1),),
        updates_critical=4,
        updates_other=None,
    )
    other = obs("TEST-OTHER", ref="TEST-ENDPOINT-3", vulns_critical=0)
    network = SourceRecord(
        "UniFi",
        SourceState.OK,
        observations=[
            obs("TEST-JOINED", source="UniFi", kind=Kind.CLIENT, ref=mac(1), macs=(mac(1),)),
            obs(
                "TEST-SWITCH",
                source="UniFi",
                kind=Kind.NETWORK_DEVICE,
                ref=mac(2),
                macs=(mac(2),),
                firmware_pending=True,
                vulns_critical=None,
            ),
        ],
    )
    return client([network, ok_record(other, worst)], security_db=security_db)


def test_security_api_groups_devices_by_owner_in_worst_first_order(security_with_devices):
    adult, second = security_with_devices.get("/api/v1/security", headers=HEADERS).json()["people"]
    assert [item["name"] for item in adult["devices"]] == [
        "TEST-WORST <i>",
        "TEST-SWITCH",
        "TEST-UNREAD",
    ]
    assert [item["name"] for item in second["devices"]] == ["TEST-OTHER"]


def test_security_api_shows_current_device_readings(security_with_devices):
    adult, _ = security_with_devices.get("/api/v1/security", headers=HEADERS).json()["people"]
    device = adult["devices"][0]
    assert device["av_status"] is None and device["os_support"] is None
    readings = {item["source"]: item for item in device["readings"]}
    assert readings["Action1"]["updates_critical"] == 4
    assert readings["Action1"]["updates_other"] is None
    assert readings["Action1"]["observed_at"] == NOW.isoformat()
    assert adult["devices"][1]["readings"][0]["firmware_pending"] is True
    assert adult["devices"][2]["readings"] == []


def test_security_page_shows_device_readings_in_worst_first_order(security_with_devices):
    page = security_with_devices.get("/security", headers=HEADERS).text
    assert (
        page.index("TEST-WORST &lt;i&gt;") < page.index("TEST-SWITCH") < page.index("TEST-UNREAD")
    )
    assert "Critical patches pending: 4" in page
    assert "Other patches pending: Unknown" in page
    assert "Firmware update pending: Yes" in page
    assert "Antivirus: Unknown" in page and "OS support: Unknown" in page
    assert "No device reading available" in page


def test_failed_source_never_reports_old_patch_or_firmware_values_as_current(security_db):
    with closing(sqlite3.connect(security_db)) as db:
        db.executescript("""
            INSERT INTO device_owners (person_id, source, source_ref, label) VALUES
                (1, 'Action1', 'TEST-ENDPOINT', 'TEST-STALE');
        """)
    stale = SourceRecord(
        "Action1",
        SourceState.FAILED,
        reason="timed out",
        last_success=NOW,
        observations=[obs("TEST-STALE", ref="TEST-ENDPOINT", updates_critical=0, updates_other=5)],
    )
    web = client([stale], security_db=security_db)
    reading = web.get("/api/v1/security", headers=HEADERS).json()["people"][0]["devices"][0][
        "readings"
    ][0]
    assert reading["source_state"] == "failed"
    assert reading["updates_critical"] is None and reading["updates_other"] is None
    page = web.get("/security", headers=HEADERS).text
    assert "Critical patches pending: Unknown" in page
    assert "Action1 (failed)" in page


@pytest.fixture
def security_with_incidents(security_db):
    with closing(sqlite3.connect(security_db)) as db:
        db.execute("PRAGMA synchronous = OFF")
        db.executescript("""
            PRAGMA foreign_keys = ON;
            INSERT INTO services (id, name) VALUES
                (1, 'TEST-SERVICE'), (2, 'TEST-UNUSED');
            INSERT INTO service_accounts (person_id, service_id) VALUES (1, 1), (2, 1);
            INSERT INTO incidents (id, kind, service_id, person_id, title, severity, action,
                                   reported_on, state, state_checked_on) VALUES
                (1, 'vendor', 1, NULL, 'TEST-VENDOR', 'high', 'Update <version>',
                 '2026-02-01', 'open', '2026-02-01'),
                (2, 'breach', 1, 1, 'TEST-BREACH', 'critical', 'Review account sign-ins',
                 '2026-02-02', 'done', '2026-02-03'),
                (3, 'vendor', 1, NULL, 'TEST-DISMISSED', 'low', 'Review notice',
                 '2026-02-02', 'dismissed', '2026-02-03'),
                (4, 'vendor', 2, NULL, 'TEST-UNMATCHED', 'critical', 'Review notice',
                 '2026-02-02', 'open', '2026-02-02'),
                (5, 'breach', NULL, 2, 'TEST-OTHER-BREACH', 'low', 'Review notice',
                 '2026-02-01', 'dismissed', '2026-02-02');
        """)
    return security_db


def test_incident_feed_matches_services_and_keeps_dated_states(security_with_incidents):
    web = client([], security_db=security_with_incidents)
    feed = web.get("/api/v1/security", headers=HEADERS).json()["incidents"]
    assert [item["title"] for item in feed] == [
        "TEST-VENDOR",
        "TEST-BREACH",
        "TEST-DISMISSED",
        "TEST-OTHER-BREACH",
    ]
    assert feed[0] == {
        "id": 1,
        "kind": "vendor",
        "service": "TEST-SERVICE",
        "title": "TEST-VENDOR",
        "severity": "high",
        "action": "Update <version>",
        "reported_on": "2026-02-01",
        "state": "open",
        "state_checked_on": "2026-02-01",
        "affected_people": ["TEST-ADULT <b>", "TEST-SECOND"],
    }
    assert feed[1]["affected_people"] == ["TEST-ADULT <b>"]
    assert feed[1]["state"] == "done" and feed[1]["state_checked_on"] == "2026-02-03"
    assert feed[2]["state"] == "dismissed"
    assert feed[3]["service"] is None and feed[3]["affected_people"] == ["TEST-SECOND"]


def test_security_page_shows_matching_incidents_and_dated_states(security_with_incidents):
    web = client([], security_db=security_with_incidents)
    page = web.get("/security", headers=HEADERS).text
    assert "TEST-VENDOR" in page and "Action: Update &lt;version&gt;" in page
    assert "TEST-UNMATCHED" not in page
    assert "Affected: TEST-ADULT &lt;b&gt;, TEST-SECOND" in page
    assert 'State: Done (checked <time datetime="2026-02-03">2026-02-03</time>)' in page
    assert 'State: Dismissed (checked <time datetime="2026-02-03">2026-02-03</time>)' in page


def test_incident_feed_reads_updated_state_from_database(security_with_incidents):
    web = client([], security_db=security_with_incidents)
    feed = web.get("/api/v1/security", headers=HEADERS).json()["incidents"]
    assert feed[0]["state"] == "open"
    with closing(sqlite3.connect(security_with_incidents)) as db, db:
        db.execute(
            "UPDATE incidents SET state = 'done', state_checked_on = '2026-02-04' WHERE id=1"
        )
    feed = web.get("/api/v1/security", headers=HEADERS).json()["incidents"]
    vendor = next(item for item in feed if item["id"] == 1)
    assert vendor["state"] == "done" and vendor["state_checked_on"] == "2026-02-04"


@pytest.fixture
def security_with_custodial_accounts(security_db):
    with closing(sqlite3.connect(security_db)) as db:
        db.execute("PRAGMA synchronous = OFF")
        db.executescript("""
            PRAGMA foreign_keys = ON;
            INSERT INTO services (id, name) VALUES
                (1, 'TEST-CUSTODY <b>'), (2, 'TEST-OTHER-CUSTODY'), (3, 'TEST-REGULAR');
            INSERT INTO service_accounts (person_id, service_id) VALUES
                (1, 1), (1, 3), (2, 2);
            INSERT INTO crypto_accounts (person_id, service_id, mfa_status, mfa_checked_on,
                                         withdrawal_status, withdrawal_checked_on) VALUES
                (1, 1, 'in place', '2026-01-04', 'not offered', '2026-01-05');
            INSERT INTO crypto_accounts (person_id, service_id) VALUES (2, 2);
        """)
    return security_db


def test_claimed_withdrawal_controls_require_a_check_date(security_with_custodial_accounts):
    with closing(sqlite3.connect(security_with_custodial_accounts)) as db:
        with pytest.raises(sqlite3.IntegrityError):
            db.execute(
                "UPDATE crypto_accounts SET withdrawal_status = 'in place' WHERE person_id=2"
            )


def test_custodial_account_controls_show_verified_and_unknown_states(
    security_with_custodial_accounts,
):
    web = client([], security_db=security_with_custodial_accounts)
    adult, second = web.get("/api/v1/security", headers=HEADERS).json()["people"]
    assert [account["service"] for account in adult["crypto_accounts"]] == ["TEST-CUSTODY <b>"]
    assert adult["crypto_accounts"][0]["controls"] == [
        {"key": "mfa", "label": "Passkey or 2FA", "status": "in place", "checked_on": "2026-01-04"},
        {
            "key": "withdrawal",
            "label": "Withdrawal controls",
            "status": "not offered",
            "checked_on": "2026-01-05",
        },
    ]
    assert [account["service"] for account in second["crypto_accounts"]] == ["TEST-OTHER-CUSTODY"]
    controls = second["crypto_accounts"][0]["controls"]
    assert [(control["status"], control["checked_on"]) for control in controls] == [
        ("unknown", None),
        ("unknown", None),
    ]


def test_security_page_shows_custodial_control_states(security_with_custodial_accounts):
    web = client([], security_db=security_with_custodial_accounts)
    page = web.get("/security", headers=HEADERS).text
    assert "TEST-CUSTODY &lt;b&gt;" in page and "TEST-REGULAR" not in page
    assert (
        'Passkey or 2FA: <span class="state ok">In place</span> '
        '(checked <time datetime="2026-01-04">2026-01-04</time>)' in page
    )
    assert (
        'Withdrawal controls: <span class="meta">Not offered</span> '
        '(checked <time datetime="2026-01-05">2026-01-05</time>)' in page
    )
    assert (
        'Withdrawal controls: <span class="state wait">Unknown</span> (check date unknown)' in page
    )


def test_security_page_folds_resolved_and_dismissed_incidents(security_with_incidents):
    web = client([], security_db=security_with_incidents)
    page = web.get("/security", headers=HEADERS).text
    feed_start = page.index("<h2>Incident feed</h2>")
    details_start = page.index("<details><summary>Resolved and dismissed incidents: 3</summary>")
    details_end = page.index("</details>", details_start)
    open_section = page[feed_start:details_start]
    closed_section = page[details_start:details_end]
    assert "TEST-VENDOR" in open_section
    assert "TEST-BREACH" not in open_section
    assert "TEST-DISMISSED" not in open_section
    assert "TEST-OTHER-BREACH" not in open_section
    assert "TEST-BREACH" in closed_section
    assert "TEST-DISMISSED" in closed_section
    assert "TEST-OTHER-BREACH" in closed_section
    assert "No open incidents." not in open_section


def test_security_page_incident_feed_edge_cases(security_with_incidents):
    with closing(sqlite3.connect(security_with_incidents)) as db, db:
        db.execute(
            "UPDATE incidents SET state = 'done', state_checked_on = '2026-02-04' WHERE id = 1"
        )
    all_closed = (
        client([], security_db=security_with_incidents).get("/security", headers=HEADERS).text
    )
    assert "No open incidents." in all_closed
    assert '<b>Open incidents</b> <span class="state ok">0</span>' in all_closed
    assert "<details><summary>Resolved and dismissed incidents: 4</summary>" in all_closed

    with closing(sqlite3.connect(security_with_incidents)) as db, db:
        db.execute("DELETE FROM incidents WHERE id != 1")
        db.execute(
            "UPDATE incidents SET state = 'open', state_checked_on = '2026-02-05' WHERE id = 1"
        )
    only_open = (
        client([], security_db=security_with_incidents).get("/security", headers=HEADERS).text
    )
    assert "TEST-VENDOR" in only_open
    assert "<details>" not in only_open

    with closing(sqlite3.connect(security_with_incidents)) as db, db:
        db.execute("DELETE FROM incidents")
    empty_page = (
        client([], security_db=security_with_incidents).get("/security", headers=HEADERS).text
    )
    assert "No matched incidents recorded." in empty_page
    assert "<details>" not in empty_page


def test_security_page_shows_triage_summary_and_control_status_styles(
    security_with_incidents, tmp_path
):
    with closing(sqlite3.connect(security_with_incidents)) as db, db:
        db.executescript("""
            INSERT INTO controls (person_id, control, status, checked_on)
                VALUES (1, 'experian_freeze', 'missing', '2026-01-04');
            INSERT INTO crypto_accounts (person_id, service_id, mfa_status, mfa_checked_on,
                                         withdrawal_status, withdrawal_checked_on)
                VALUES (1, 1, 'missing', '2026-01-05', 'not offered', '2026-01-05');
        """)
    page = client([], security_db=security_with_incidents).get("/security", headers=HEADERS).text
    assert 'aria-label="Security triage summary"' in page
    assert page.index('aria-label="Security triage summary"') < page.index("TEST-ADULT &lt;b&gt;")
    assert '<b>Open incidents</b> <span class="state bad">1</span>' in page
    assert '<b>Missing controls</b> <span class="state bad">2</span>' in page
    assert '<b>Unknown controls</b> <span class="state wait">14</span>' in page
    assert (
        'Experian credit freeze: <span class="state bad">Missing</span> '
        '(checked <time datetime="2026-01-04">2026-01-04</time>)' in page
    )
    assert (
        'Passkey or 2FA: <span class="state bad">Missing</span> '
        '(checked <time datetime="2026-01-05">2026-01-05</time>)' in page
    )
    assert (
        'Withdrawal controls: <span class="meta">Not offered</span> '
        '(checked <time datetime="2026-01-05">2026-01-05</time>)' in page
    )

    unconfigured = client([]).get("/security", headers=HEADERS).text
    assert 'aria-label="Security triage summary"' not in unconfigured
    unavailable = client([], security_db=tmp_path / "missing.sqlite3").get(
        "/security", headers=HEADERS
    )
    assert unavailable.status_code == 503
    assert 'aria-label="Security triage summary"' not in unavailable.text


def test_security_routes_keep_household_data_behind_sign_in(security_db):
    web = client([], security_db=security_db)
    for route in ("/security", "/api/v1/security"):
        response = web.get(route)
        assert response.status_code == 403
        assert "TEST-ADULT" not in response.text


def test_vendor_incident_join_uses_service_accounts_index(security_with_incidents):
    with closing(sqlite3.connect(security_with_incidents)) as db:
        plan = "\n".join(
            row[3]
            for row in db.execute("""
                EXPLAIN QUERY PLAN
                SELECT i.id, p.name
                FROM incidents i
                LEFT JOIN service_accounts a
                    ON i.kind = 'vendor' AND a.service_id = i.service_id
                JOIN people p ON p.id = coalesce(i.person_id, a.person_id)
            """)
        )
    assert "idx_service_accounts_service_id" in plan


def test_load_returns_unconfigured_security_when_path_is_none(monkeypatch):
    def fail_build(*args, **kwargs):
        raise AssertionError("inventory.build should not run when path is None")

    monkeypatch.setattr(security, "build", fail_build)

    empty_result = security.load(None, [], NOW)
    assert empty_result == security.Security(configured=False)
    assert empty_result.configured is False
    assert empty_result.people == []
    assert empty_result.incidents == []

    indexed_result = security.load(
        None,
        [ok_record(obs("TEST-HOST", ref="TEST-ENDPOINT-1"))],
        NOW,
        device_index={},
    )
    assert indexed_result == security.Security(configured=False)
    assert indexed_result.people == []
    assert indexed_result.incidents == []


def test_load_reuses_supplied_device_index_and_matches_standalone_output(monkeypatch, security_db):
    with closing(sqlite3.connect(security_db)) as db:
        db.executescript("""
            INSERT INTO device_owners (person_id, source, source_ref, label) VALUES
                (1, 'Action1', 'TEST-ENDPOINT-1', 'TEST-LABEL-1'),
                (1, 'Action1', 'TEST-ENDPOINT-MISSING', 'TEST-UNREAD');
        """)
    records = [ok_record(obs("TEST-HOST", ref="TEST-ENDPOINT-1", updates_critical=3))]

    standalone = security.load(security_db, records, NOW)
    precomputed = security.index_devices(inventory.build(records, NOW))

    def fail_build(*args, **kwargs):
        raise AssertionError("inventory.build should not run when device_index is supplied")

    monkeypatch.setattr(security, "build", fail_build)
    reused = security.load(security_db, records, NOW, device_index=precomputed)

    assert reused == standalone
    assert [device.name for device in reused.people[0].devices] == ["TEST-HOST", "TEST-UNREAD"]


def test_device_owners_match_case_insensitive_source_ref_and_normalized_macs(security_db):
    # RFC 7042 documentation range (00:00:5E:00:53:xx); hyphenated literals are
    # hyphen-formatted variants of 00:00:5E:00:53:xx to test normalization.
    with closing(sqlite3.connect(security_db)) as db, db:
        db.execute(
            """
            INSERT INTO device_owners (person_id, source, source_ref, label) VALUES
                (1, 'action1', '  test-endpoint-1  ', 'TEST-LABEL-1'),
                -- RFC 7042 documentation range (00:00:5E:00:53:xx), hyphen-formatted variant
                (1, 'UNIFI', '00-00-5E-00-53-01', 'TEST-LABEL-1'),
                -- RFC 7042 documentation range (00:00:5E:00:53:xx)
                (1, '  UniFi  ', ?, 'TEST-LABEL-2');
        """,
            (mac(2).upper(),),
        )
    computer = obs(
        "TEST-JOINED-HOST",
        ref="TEST-ENDPOINT-1",
        # RFC 7042 documentation range (00:00:5E:00:53:xx), hyphen-formatted variant
        # of the first fixture to test normalization.
        macs=("00-00-5E-00-53-01",),
        updates_critical=3,
    )
    network = SourceRecord(
        "UniFi",
        SourceState.OK,
        observations=[
            obs(
                "TEST-JOINED-CLIENT",
                source="UniFi",
                kind=Kind.CLIENT,
                # RFC 7042 documentation range (00:00:5E:00:53:xx)
                ref=mac(1),
                macs=(mac(1),),
            ),
            obs(
                "TEST-SWITCH",
                source="UniFi",
                kind=Kind.NETWORK_DEVICE,
                # RFC 7042 documentation range (00:00:5E:00:53:xx), hyphen-formatted variant
                # of the second fixture to test normalization.
                ref="00-00-5e-00-53-02",
                macs=("00-00-5e-00-53-02",),
                firmware_pending=True,
                vulns_critical=None,
            ),
        ],
    )
    web = client([network, ok_record(computer)], security_db=security_db)
    adult, _ = web.get("/api/v1/security", headers=HEADERS).json()["people"]
    assert [item["name"] for item in adult["devices"]] == ["TEST-JOINED-HOST", "TEST-SWITCH"]
    readings = {item["source"]: item for item in adult["devices"][0]["readings"]}
    assert set(readings) == {"Action1", "UniFi"}
    assert readings["Action1"]["updates_critical"] == 3
    assert adult["devices"][1]["readings"][0]["firmware_pending"] is True


def test_device_owners_deduplicate_equivalent_unmatched_keys_and_ignore_blank_keys(security_db):
    with closing(sqlite3.connect(security_db)) as db, db:
        db.execute(
            """
            INSERT INTO device_owners (person_id, source, source_ref, label) VALUES
                (1, 'UniFi', ?, 'TEST-OFFLINE-A'),
                (1, 'unifi', '00-00-5e-00-53-09', 'TEST-OFFLINE-B'),
                (1, '   ', '   ', 'TEST-BLANK-OWNER');
        """,
            (mac(9).upper(),),
        )
    blank_record = SourceRecord(
        "   ",
        SourceState.OK,
        observations=[obs("TEST-BLANK-DEVICE", source="   ", ref="   ")],
    )
    web = client([blank_record], security_db=security_db)
    adult, _ = web.get("/api/v1/security", headers=HEADERS).json()["people"]
    assert adult["devices"] == [
        {
            "name": "TEST-BLANK-OWNER",
            "readings": [],
            "av_status": None,
            "os_support": None,
            "status": "unknown",
            "worst": None,
            "findings": [],
            "unknown": [],
            "protection": None,
            "support": None,
        },
        {
            "name": "TEST-OFFLINE-A",
            "readings": [],
            "av_status": None,
            "os_support": None,
            "status": "unknown",
            "worst": None,
            "findings": [],
            "unknown": [],
            "protection": None,
            "support": None,
        },
    ]


def _seed_owners(security_db: Path, rows: list[tuple[int, str, str, str]]) -> None:
    with closing(sqlite3.connect(security_db)) as db:
        db.executemany(
            "INSERT INTO device_owners (person_id, source, source_ref, label) VALUES (?, ?, ?, ?)",
            rows,
        )
        db.commit()


def _freeze_web_now(monkeypatch: pytest.MonkeyPatch) -> None:
    class FixedDatetime(datetime):
        @classmethod
        def now(cls, tz=None):
            return NOW

    monkeypatch.setattr(web_module, "datetime", FixedDatetime)


def _posture_client(security_db: Path, monkeypatch: pytest.MonkeyPatch):
    _seed_owners(
        security_db,
        [
            (1, "TEST-SOURCE-A", "TEST-REF-ATTN", "TEST-LABEL-ATTN"),
            (1, "TEST-SOURCE-A", "TEST-REF-UNK", "TEST-LABEL-UNK"),
            (1, "TEST-SOURCE-A", "TEST-REF-OK", "TEST-LABEL-OK"),
            (1, "TEST-SOURCE-B", mac(0x44), "TEST-LABEL-CLIENT"),
            (1, "TEST-SOURCE-A", "TEST-REF-NONE", "TEST-UNMATCHED"),
        ],
    )
    _freeze_web_now(monkeypatch)
    records = [
        ok_record(
            obs(
                "TEST-ATTN",
                source="TEST-SOURCE-A",
                ref="TEST-REF-ATTN",
                vulns_critical=2,
                reboot_required=True,
                updates_other=None,
                link="https://console.example.com/attn",
            ),
            obs(
                "TEST-UNK",
                source="TEST-SOURCE-A",
                ref="TEST-REF-UNK",
                vulns_critical=0,
                reboot_required=None,
            ),
            obs(
                "TEST-OK",
                source="TEST-SOURCE-A",
                ref="TEST-REF-OK",
                vulns_critical=0,
            ),
            name="TEST-SOURCE-A",
        ),
        ok_record(
            obs(
                "TEST-CLIENT",
                source="TEST-SOURCE-B",
                kind=Kind.CLIENT,
                ref=mac(0x44),
                macs=(mac(0x44),),
                vulns_critical=None,
            ),
            name="TEST-SOURCE-B",
        ),
    ]
    return client(records, security_db=security_db)


def test_security_page_renders_findings_pills_and_https_links(security_db, monkeypatch):
    _seed_owners(security_db, [(1, "TEST-SOURCE-A", "TEST-REF-1", "TEST-LABEL-1")])
    _freeze_web_now(monkeypatch)
    compromised = obs(
        "TEST-WORKSTATION",
        source="TEST-SOURCE-A",
        ref="TEST-REF-1",
        observed_at=NOW,
        online=False,
        last_seen=NOW - timedelta(minutes=15),
        vulns_critical=3,
        reboot_required=True,
        link="https://console.example.com/endpoint?id=1&tab=vulns",
    )
    records = [ok_record(compromised, name="TEST-SOURCE-A")]
    response = client(records, security_db=security_db).get("/security", headers=HEADERS)
    assert response.status_code == 200
    assert (
        response.headers["content-security-policy"]
        == "default-src 'none'; style-src 'unsafe-inline'"
    )
    assert response.headers["cache-control"] == "no-store"
    html = response.text
    assert "<script" not in html.lower()

    href = 'href="https://console.example.com/endpoint?id=1&amp;tab=vulns" rel="noreferrer"'
    assert (
        f'<li><span class="pill critical">critical</span> '
        f'<a {href} aria-label="3 critical vulnerabilities for TEST-WORKSTATION">'
        "3 critical vulnerabilities</a></li>"
    ) in html
    seen = NOW - timedelta(minutes=15)
    assert (
        f'<li><span class="pill high">high</span> '
        f'<a {href} aria-label="Offline, last seen 15 minutes ago for TEST-WORKSTATION">'
        f'Offline, last seen <time datetime="{seen.isoformat().replace("+00:00", "Z")}">'
        "15 minutes ago</time></a></li>"
    ) in html
    assert (
        f'<li><span class="pill low">low</span> '
        f'<a {href} aria-label="Reboot required for TEST-WORKSTATION">Reboot required</a></li>'
    ) in html


def test_security_page_omits_non_https_finding_links(security_db, monkeypatch):
    _seed_owners(
        security_db,
        [
            (1, "TEST-SOURCE-B", "TEST-REF-2", "TEST-LABEL-2"),
            (1, "TEST-SOURCE-B", "TEST-REF-3", "TEST-LABEL-3"),
        ],
    )
    _freeze_web_now(monkeypatch)
    http_only = obs(
        "TEST-HTTP-HOST",
        source="TEST-SOURCE-B",
        ref="TEST-REF-2",
        observed_at=NOW,
        vulns_critical=0,
        updates_other=2,
        link="http://console.example.com/endpoint/2",
    )
    js_link = obs(
        "TEST-JS-HOST",
        source="TEST-SOURCE-B",
        ref="TEST-REF-3",
        observed_at=NOW,
        vulns_critical=0,
        reboot_required=True,
        link="javascript:alert(1)",
    )
    records = [ok_record(http_only, js_link, name="TEST-SOURCE-B")]
    html = client(records, security_db=security_db).get("/security", headers=HEADERS).text
    assert '<li><span class="pill medium">medium</span> 2 other updates missing</li>' in html
    assert "http://console.example.com" not in html
    assert '<li><span class="pill low">low</span> Reboot required</li>' in html
    assert "javascript:alert(1)" not in html


def test_security_page_formats_device_reading_timestamps_as_relative_ages(security_db, monkeypatch):
    _seed_owners(
        security_db,
        [
            (1, "TEST-SOURCE-A", "TEST-REF-NOW", "TEST-LABEL-NOW"),
            (1, "TEST-SOURCE-A", "TEST-REF-5M", "TEST-LABEL-5M"),
        ],
    )
    _freeze_web_now(monkeypatch)
    recent = NOW - timedelta(seconds=20)
    five_min = NOW - timedelta(minutes=5)
    records = [
        ok_record(
            obs("TEST-NOW-HOST", source="TEST-SOURCE-A", ref="TEST-REF-NOW", observed_at=recent),
            obs("TEST-5M-HOST", source="TEST-SOURCE-A", ref="TEST-REF-5M", observed_at=five_min),
            name="TEST-SOURCE-A",
        )
    ]
    html = client(records, security_db=security_db).get("/security", headers=HEADERS).text
    assert 'TEST-SOURCE-A (ok), read <time datetime="2026-01-01T23:59:40Z">just now</time>' in html
    assert (
        'TEST-SOURCE-A (ok), read <time datetime="2026-01-01T23:55:00Z">5 minutes ago</time>'
        in html
    )
    assert recent.isoformat() not in html
    assert five_min.isoformat() not in html


def test_failed_source_device_surfaces_stale_gap_and_never_appears_healthy(security_db):
    _seed_owners(security_db, [(1, "TEST-SOURCE-A", "TEST-REF-STALE", "TEST-STALE-CLEAN")])
    stale = SourceRecord(
        "TEST-SOURCE-A",
        SourceState.FAILED,
        reason="timed out",
        last_success=NOW,
        observations=[
            obs(
                "TEST-STALE-CLEAN",
                source="TEST-SOURCE-A",
                ref="TEST-REF-STALE",
                vulns_critical=0,
                updates_critical=0,
                updates_other=0,
            )
        ],
    )
    web = client([stale], security_db=security_db)
    device = web.get("/api/v1/security", headers=HEADERS).json()["people"][0]["devices"][0]
    assert {
        "status": device["status"],
        "worst": device["worst"],
        "findings": device["findings"],
        "updates_critical": device["readings"][0]["updates_critical"],
        "updates_other": device["readings"][0]["updates_other"],
    } == {
        "status": "unknown",
        "worst": None,
        "findings": [],
        "updates_critical": None,
        "updates_other": None,
    }
    assert "TEST-SOURCE-A reading is stale: timed out" in device["unknown"]

    html = web.get("/security", headers=HEADERS).text
    assert "Critical patches pending: Unknown" in html
    assert "Other patches pending: Unknown" in html
    assert '<li class="meta">Unknown: TEST-SOURCE-A reading is stale: timed out</li>' in html


def test_security_api_exposes_posture_statuses_and_unmatched_order(security_db, monkeypatch):
    web = _posture_client(security_db, monkeypatch)
    devices = web.get("/api/v1/security", headers=HEADERS).json()["people"][0]["devices"]
    assert [(d["name"], d["status"], d["worst"]) for d in devices] == [
        ("TEST-ATTN", "attention", "critical"),
        ("TEST-UNK", "unknown", None),
        ("TEST-OK", "healthy", None),
        ("TEST-CLIENT", "client", None),
        ("TEST-UNMATCHED", "unknown", None),
    ]
    assert (devices[2]["findings"], devices[2]["unknown"]) == ([], [])
    assert (devices[4]["readings"], devices[4]["findings"], devices[4]["unknown"]) == ([], [], [])


def test_security_api_exposes_findings_and_unknown_gaps(security_db, monkeypatch):
    web = _posture_client(security_db, monkeypatch)
    devices = web.get("/api/v1/security", headers=HEADERS).json()["people"][0]["devices"]
    assert devices[0]["findings"] == [
        {
            "severity": "critical",
            "kind": "vulnerability",
            "summary": "2 critical vulnerabilities",
            "link": "https://console.example.com/attn",
        },
        {
            "severity": "low",
            "kind": "reboot",
            "summary": "Reboot required",
            "link": "https://console.example.com/attn",
        },
    ]
    assert devices[0]["unknown"] == ["TEST-SOURCE-A did not report other updates"]
    assert devices[0]["av_status"] is None
    assert devices[0]["os_support"] is None
    assert len(devices[0]["readings"]) == 1
    assert devices[1]["unknown"] == ["TEST-SOURCE-A did not report reboot state"]


def test_security_page_renders_unknown_gaps_and_unmatched_placeholder(security_db, monkeypatch):
    web = _posture_client(security_db, monkeypatch)
    html = web.get("/security", headers=HEADERS).text
    assert '<li class="meta">Unknown: TEST-SOURCE-A did not report other updates</li>' in html
    assert '<li class="meta">Unknown: TEST-SOURCE-A did not report reboot state</li>' in html
    assert "No device reading available." in html


def _seed_products(security_db: Path, script: str) -> None:
    with closing(sqlite3.connect(security_db)) as db:
        db.execute("PRAGMA synchronous = OFF")
        db.executescript("PRAGMA foreign_keys = ON;\n" + script)


def _notice_rows(security_db: Path) -> list[dict]:
    payload = client([], security_db=security_db).get("/api/v1/security", headers=HEADERS).json()
    return payload["notices"]


TWO_AFFECTED_PRODUCTS = """
    INSERT INTO products (id, name, version_scheme, installed_version, version_checked_on)
        VALUES (1, 'TEST-PRODUCT-A', 'dotted', '2.3.0', '2026-03-01'),
               (2, 'TEST-PRODUCT-B', 'dotted', '2.3.0', '2026-03-01');
    INSERT INTO product_notices (id, product_id, publisher, reference, min_safe_version,
                                 severity, action, link, revised_on) VALUES
        (1, 1, 'TEST-VENDOR', 'TEST-ADV-1', '2.3.4', 'high', 'Update to 2.3.4 or later',
         'https://advisories.example.com/TEST-ADV-1', '2026-03-02'),
        (2, 2, 'TEST-VENDOR', 'TEST-ADV-1', '2.3.4', 'high', 'Update to 2.3.4 or later',
         'https://advisories.example.com/TEST-ADV-1', '2026-03-02');
"""

REVISE_NOTICE_1 = """
    INSERT INTO product_notices (id, product_id, publisher, reference, min_safe_version,
                                 severity, action, link, revised_on) VALUES
        (1, 1, 'TEST-VENDOR', 'TEST-ADV-1', '2.3.5', 'critical',
         'Update to 2.3.5 or later', 'https://advisories.example.com/TEST-ADV-1',
         '2026-03-03')
    ON CONFLICT (product_id, publisher, reference) DO UPDATE SET
        min_safe_version = excluded.min_safe_version,
        severity = excluded.severity,
        action = excluded.action,
        revised_on = excluded.revised_on
"""


def test_a_notice_matches_each_affected_product_exactly_once(security_db):
    _seed_products(security_db, TWO_AFFECTED_PRODUCTS)
    rows = {row["product"]: row for row in _notice_rows(security_db)}
    assert list(rows) == ["TEST-PRODUCT-A", "TEST-PRODUCT-B"]
    for row in rows.values():
        assert row["status"] == "affected"
        assert row["floor"] == "2.3.4"
        assert len(row["notices"]) == 1
        assert row["unknown"] == []
    assert rows["TEST-PRODUCT-A"]["notices"][0] == {
        "id": 1,
        "publisher": "TEST-VENDOR",
        "reference": "TEST-ADV-1",
        "min_safe_version": "2.3.4",
        "severity": "high",
        "action": "Update to 2.3.4 or later",
        "link": "https://advisories.example.com/TEST-ADV-1",
        "revised_on": "2026-03-02",
        "comparison": "older",
    }


def test_a_duplicate_notice_row_for_one_product_is_refused(security_db):
    _seed_products(security_db, TWO_AFFECTED_PRODUCTS)
    with closing(sqlite3.connect(security_db)) as db:
        # A complete duplicate row (all nine columns, new id) must fail on the
        # UNIQUE (product_id, publisher, reference) identity, not slip in.
        with pytest.raises(sqlite3.IntegrityError, match="UNIQUE constraint failed"):
            db.execute(
                """
                INSERT INTO product_notices (id, product_id, publisher, reference,
                                             min_safe_version, severity, action, link,
                                             revised_on)
                VALUES (7, 1, 'TEST-VENDOR', 'TEST-ADV-1', '9.9.9', 'low', 'Duplicate',
                        'https://advisories.example.com/TEST-ADV-1', '2026-03-04')
                """
            )
    assert _notice_rows(security_db)[0]["notices"][0]["severity"] == "high"


def test_a_notice_revision_keeps_its_identity(security_db):
    _seed_products(security_db, TWO_AFFECTED_PRODUCTS)
    with closing(sqlite3.connect(security_db)) as db, db:
        db.execute(REVISE_NOTICE_1)
    rows = {row["product"]: row for row in _notice_rows(security_db)}
    revised = rows["TEST-PRODUCT-A"]["notices"]
    assert len(revised) == 1
    assert revised[0]["id"] == 1
    assert revised[0]["min_safe_version"] == "2.3.5"
    assert revised[0]["severity"] == "critical"
    assert revised[0]["comparison"] == "older"
    assert rows["TEST-PRODUCT-A"]["floor"] == "2.3.5"
    assert rows["TEST-PRODUCT-B"]["notices"][0]["id"] == 2
    assert rows["TEST-PRODUCT-B"]["notices"][0]["min_safe_version"] == "2.3.4"


FLOOR_PRODUCTS = """
    INSERT INTO products (id, name, version_scheme, installed_version) VALUES
        (1, 'TEST-OLDER', 'dotted', '2.2.0'),
        (2, 'TEST-EQUAL', 'dotted', '2.3.4'),
        (3, 'TEST-NEWER', 'dotted', '2.4.0');
    INSERT INTO product_notices (id, product_id, publisher, reference, min_safe_version,
                                 severity, action, revised_on) VALUES
        (1, 1, 'TEST-VENDOR', 'TEST-FLOOR-210', '2.1.0', 'low', 'Review notice',
         '2026-03-02'),
        (2, 1, 'TEST-VENDOR', 'TEST-FLOOR-234', '2.3.4', 'high', 'Review notice',
         '2026-03-02'),
        (3, 2, 'TEST-VENDOR', 'TEST-FLOOR-234', '2.3.4', 'high', 'Review notice',
         '2026-03-02'),
        (4, 3, 'TEST-VENDOR', 'TEST-FLOOR-210', '2.1.0', 'low', 'Review notice',
         '2026-03-02'),
        (5, 3, 'TEST-VENDOR', 'TEST-FLOOR-234', '2.3.4', 'high', 'Review notice',
         '2026-03-02');
"""


def test_an_older_release_matches_the_highest_applicable_floor(security_db):
    _seed_products(security_db, FLOOR_PRODUCTS)
    assert [row["product"] for row in _notice_rows(security_db)] == [
        "TEST-OLDER",
        "TEST-EQUAL",
        "TEST-NEWER",
    ]
    rows = {row["product"]: row for row in _notice_rows(security_db)}
    older = rows["TEST-OLDER"]
    assert older["status"] == "affected"
    assert older["floor"] == "2.3.4"
    assert [(item["reference"], item["comparison"]) for item in older["notices"]] == [
        ("TEST-FLOOR-210", "newer"),
        ("TEST-FLOOR-234", "older"),
    ]


def test_equal_and_newer_releases_meet_the_highest_floor(security_db):
    _seed_products(security_db, FLOOR_PRODUCTS)
    rows = {row["product"]: row for row in _notice_rows(security_db)}
    assert rows["TEST-EQUAL"]["status"] == "safe"
    assert rows["TEST-EQUAL"]["floor"] == "2.3.4"
    assert rows["TEST-EQUAL"]["notices"][0]["comparison"] == "equal"
    assert rows["TEST-NEWER"]["status"] == "safe"
    assert rows["TEST-NEWER"]["floor"] == "2.3.4"
    assert [(item["reference"], item["comparison"]) for item in rows["TEST-NEWER"]["notices"]] == [
        ("TEST-FLOOR-210", "newer"),
        ("TEST-FLOOR-234", "newer"),
    ]


def test_a_newer_available_release_alone_is_no_safety_floor(security_db):
    _seed_products(
        security_db,
        """
        INSERT INTO products (id, name, version_scheme, installed_version, available_version)
            VALUES (1, 'TEST-UNREVIEWED', 'dotted', '2.9.0', '3.0.0');
    """,
    )
    row = _notice_rows(security_db)[0]
    assert row["status"] == "unknown" and row["floor"] is None
    assert row["installed"] == "2.9.0" and row["available"] == "3.0.0"
    assert row["notices"] == [] and row["unknown"] == ["No reviewed notices for this product."]


def test_incomparable_and_missing_releases_stay_unknown_with_named_gaps(security_db):
    _seed_products(
        security_db,
        """
        INSERT INTO products (id, name, version_scheme, installed_version) VALUES
            (1, 'TEST-INCOMPARABLE', 'dotted', 'TEST-BETA'),
            (2, 'TEST-MISSING', 'dotted', NULL);
        INSERT INTO product_notices (id, product_id, publisher, reference, min_safe_version,
                                     severity, action, revised_on) VALUES
            (1, 1, 'TEST-VENDOR', 'TEST-ADV-BETA', '2.3.4', 'high', 'Review notice',
             '2026-03-02'),
            (2, 2, 'TEST-VENDOR', 'TEST-ADV-MISSING', '2.3.4', 'high', 'Review notice',
             '2026-03-02');
    """,
    )
    rows = {row["product"]: row for row in _notice_rows(security_db)}
    beta = rows["TEST-INCOMPARABLE"]
    assert beta["status"] == "unknown" and beta["floor"] is None
    assert beta["notices"][0]["comparison"] is None
    assert beta["unknown"] == [
        "TEST-VENDOR TEST-ADV-BETA: installed release TEST-BETA does not compare with minimum"
        " safe version 2.3.4 under the dotted scheme"
    ]
    missing = rows["TEST-MISSING"]
    assert missing["status"] == "unknown" and missing["installed"] is None
    assert missing["notices"][0]["comparison"] is None
    assert missing["unknown"] == ["TEST-VENDOR TEST-ADV-MISSING: no installed release recorded"]


def test_invalid_notice_input_cannot_clear_a_prior_finding(security_db):
    _seed_products(
        security_db,
        """
        INSERT INTO products (id, name, version_scheme, installed_version) VALUES
            (1, 'TEST-PRODUCT', 'dotted', '2.3.0');
        INSERT INTO product_notices (id, product_id, publisher, reference, min_safe_version,
                                     severity, action, revised_on) VALUES
            (1, 1, 'TEST-VENDOR', 'TEST-ADV-1', '2.3.4', 'high', 'Update to 2.3.4 or later',
             '2026-03-02');
    """,
    )
    assert _notice_rows(security_db)[0]["status"] == "affected"
    with closing(sqlite3.connect(security_db)) as db, db:
        db.execute("UPDATE product_notices SET min_safe_version = 'not-a-release' WHERE id = 1")
    row = _notice_rows(security_db)[0]
    assert row["status"] == "unknown" and row["floor"] is None
    assert row["notices"][0]["comparison"] is None
    assert row["notices"][0]["min_safe_version"] == "not-a-release"
    assert row["unknown"] == [
        "TEST-VENDOR TEST-ADV-1: installed release 2.3.0 does not compare with minimum"
        " safe version not-a-release under the dotted scheme"
    ]
    page = client([], security_db=security_db).get("/security", headers=HEADERS).text
    assert "TEST-ADV-1" in page
    assert "Update to 2.3.4 or later" in page
    assert "does not compare" in page


def test_product_notices_never_alter_recorded_incidents(security_with_incidents):
    _seed_products(
        security_with_incidents,
        """
        INSERT INTO products (id, name, version_scheme, installed_version) VALUES
            (1, 'TEST-SERVICE', 'dotted', '1.0.0');
        INSERT INTO product_notices (id, product_id, publisher, reference, min_safe_version,
                                     severity, action, revised_on) VALUES
            (1, 1, 'TEST-VENDOR', 'TEST-ADV-1', '2.0.0', 'critical', 'Update the service',
             '2026-03-02');
    """,
    )
    web = client([], security_db=security_with_incidents)
    with_notices = web.get("/api/v1/security", headers=HEADERS).json()["incidents"]
    with closing(sqlite3.connect(security_with_incidents)) as db, db:
        db.execute("DELETE FROM product_notices")
        db.execute("DELETE FROM products")
    without = web.get("/api/v1/security", headers=HEADERS).json()["incidents"]
    assert with_notices == without
    assert len(with_notices) == 4


NOTICES_PAGE_PRODUCTS = """
    INSERT INTO products (id, name, version_scheme, installed_version, version_checked_on)
        VALUES
            (1, 'TEST-AFFECTED <i>', 'dotted', '2.3.0', '2026-03-01'),
            (2, 'TEST-SAFE', 'dotted', '2.5.0', '2026-03-01'),
            (3, 'TEST-NO-NOTICE', 'dotted', '1.0.0', NULL),
            (4, 'TEST-HTTP-LINK', 'dotted', '2.0.0', NULL),
            (5, 'TEST-JS-LINK', 'dotted', '2.0.0', NULL);
    INSERT INTO product_notices (id, product_id, publisher, reference, min_safe_version,
                                 severity, action, link, revised_on) VALUES
        (1, 1, 'TEST-VENDOR', 'TEST-ADV-1', '2.3.4', 'high', 'Update <version> or later',
         'https://advisories.example.com/TEST-ADV-1', '2026-03-02'),
        (2, 2, 'TEST-VENDOR', 'TEST-FLOOR-234', '2.3.4', 'medium', 'Review notice',
         'https://advisories.example.com/TEST-FLOOR-234', '2026-03-02'),
        (3, 2, 'TEST-VENDOR', 'TEST-FLOOR-210', '2.1.0', 'low', 'Review notice',
         'https://advisories.example.com/TEST-FLOOR-210', '2026-03-02'),
        (4, 4, 'TEST-VENDOR', 'TEST-ADV-HTTP', '2.3.4', 'high', 'Review notice',
         'http://advisories.example.com/TEST-ADV-HTTP', '2026-03-02'),
        (5, 5, 'TEST-VENDOR', 'TEST-ADV-JS', '2.3.4', 'high', 'Review notice',
         'javascript:alert(1)', '2026-03-02');
"""


def _notice_page(security_db: Path) -> str:
    return client([], security_db=security_db).get("/security", headers=HEADERS).text


def test_security_page_shows_notice_evidence_and_safe_links(security_db):
    _seed_products(security_db, NOTICES_PAGE_PRODUCTS)
    page = _notice_page(security_db)
    assert page.index("<h2>Product notices</h2>") < page.index("<h2>Incident feed</h2>")
    assert "TEST-AFFECTED &lt;i&gt;" in page
    assert "TEST-AFFECTED <i>" not in page
    assert '<span class="pill high">high</span>' in page
    assert 'Installed 2.3.0 (checked <time datetime="2026-03-01">2026-03-01</time>)' in page
    assert "Minimum safe version: 2.3.4 (installed 2.3.0 is older)" in page
    assert "Action: Update &lt;version&gt; or later" in page
    assert (
        'href="https://advisories.example.com/TEST-ADV-1" rel="noreferrer">TEST-VENDOR TEST-ADV-1'
        in page
    )
    assert '(revised <time datetime="2026-03-02">2026-03-02</time>)' in page


def test_security_page_omits_unsafe_notice_links(security_db):
    _seed_products(security_db, NOTICES_PAGE_PRODUCTS)
    page = _notice_page(security_db)
    assert "http://advisories.example.com" not in page
    assert "javascript:alert(1)" not in page
    assert "TEST-ADV-HTTP" in page
    assert "TEST-ADV-JS" in page


def test_security_page_shows_safe_unknown_products_and_triage_count(security_db):
    assert "No product notices recorded." in _notice_page(security_db)
    _seed_products(security_db, NOTICES_PAGE_PRODUCTS)
    page = _notice_page(security_db)
    assert '<span class="state ok">Safe</span>' in page
    assert "Meets minimum safe version: 2.3.4 (highest applicable)" in page
    assert '<span class="state wait">Unknown</span>' in page
    assert '<li class="meta">Unknown: No reviewed notices for this product.</li>' in page
    assert '<b>Affected products</b> <span class="state bad">3</span>' in page


@pytest.fixture
def old_schema_db(security_db):
    """A file made with the schema that shipped before the notices work: the
    two notices tables and their index are absent, while the operator rows the
    template recorded (two people, one control) and one incident remain."""
    with closing(sqlite3.connect(security_db)) as db:
        db.executescript("""
            DROP INDEX IF EXISTS idx_product_notices_product_id;
            DROP TABLE IF EXISTS product_notices;
            DROP TABLE IF EXISTS products;
            INSERT INTO services (id, name) VALUES (1, 'TEST-SERVICE');
            INSERT INTO service_accounts (person_id, service_id) VALUES (1, 1), (2, 1);
            INSERT INTO incidents (id, kind, service_id, person_id, title, severity, action,
                                   reported_on, state, state_checked_on) VALUES
                (1, 'vendor', 1, NULL, 'TEST-VENDOR', 'high', 'Update the service',
                 '2026-02-01', 'open', '2026-02-01');
        """)
    return security_db


def test_a_file_without_the_notices_tables_still_shows_people_and_incidents(old_schema_db):
    data = security.load(old_schema_db, [], NOW)
    assert data.configured is True
    assert data.notices_table is False
    assert data.notices == []
    # The names and titles come from the fixture's rows, not from any verdict.
    assert [person.name for person in data.people] == ["TEST-ADULT <b>", "TEST-SECOND"]
    assert [incident.title for incident in data.incidents] == ["TEST-VENDOR"]


def test_the_api_marks_a_missing_notices_table(old_schema_db):
    payload = client([], security_db=old_schema_db).get("/api/v1/security", headers=HEADERS).json()
    assert payload["configured"] is True
    assert payload["notices_table"] is False
    assert payload["notices"] == []
    assert [person["name"] for person in payload["people"]] == ["TEST-ADULT <b>", "TEST-SECOND"]
    assert [incident["title"] for incident in payload["incidents"]] == ["TEST-VENDOR"]


def test_the_page_names_the_missing_table_instead_of_claiming_safety(old_schema_db):
    page = client([], security_db=old_schema_db).get("/security", headers=HEADERS).text
    assert "The security file has no product notices table yet." in page
    assert "No product notices recorded." not in page
    assert '<span class="state ok">Safe</span>' not in page
    assert "TEST-ADULT &lt;b&gt;" in page
    assert "TEST-VENDOR" in page
    assert '<b>Affected products</b> <span class="state wait">Unknown</span>' in page


def test_rerunning_the_init_adds_the_notices_tables_and_touches_no_other_rows(old_schema_db):
    def snapshot(db):
        # Literal queries only: the table names are fixed, nothing is built.
        return (
            db.execute("SELECT * FROM people").fetchall(),
            db.execute("SELECT * FROM controls").fetchall(),
            db.execute("SELECT * FROM services").fetchall(),
            db.execute("SELECT * FROM service_accounts").fetchall(),
            db.execute("SELECT * FROM incidents").fetchall(),
        )

    with closing(sqlite3.connect(old_schema_db)) as db:
        before = snapshot(db)
        db.executescript(SCHEMA.read_text(encoding="ascii"))
        after = snapshot(db)
        tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master")}
    assert before == after
    assert {"products", "product_notices"} <= tables


def test_a_file_with_only_the_products_table_still_reads_as_no_table(tmp_path):
    path = tmp_path / "partial.sqlite3"
    with closing(sqlite3.connect(path)) as db:
        db.executescript(SCHEMA.read_text(encoding="ascii"))
        db.executescript("DROP INDEX idx_product_notices_product_id; DROP TABLE product_notices;")
    data = security.load(path, [], NOW)
    assert data.notices_table is False and data.notices == []
