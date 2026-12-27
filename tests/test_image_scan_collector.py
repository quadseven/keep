"""Tests for the image vulnerability scan report collector (#4/#105).

Every report shape comes from ``fixture_image_scan_report.REPORT``, the
scanner's own golden shape at a present release - no fixture is bent to
fit the reader here.
"""

from __future__ import annotations

from copy import deepcopy
from datetime import UTC, datetime

import pytest

from fixture_image_scan_report import REPORT
from keep.model import Kind, SourceError, SourceState

BUILT_AT = datetime(2026, 12, 27, 2, 30, tzinfo=UTC)
SCANNED_AT = datetime(2026, 12, 27, 8, 0, tzinfo=UTC)
MANIFEST = "sha256:" + "1" * 64
IMAGE_ID = "sha256:" + "2" * 64
REPO_DIGEST = "sha256:" + "a" * 64


def _entry() -> dict:
    # One scan entry exactly as the scanner writes it at a present release;
    # each test bends the one field it is about.
    return deepcopy(REPORT)


def _without_image_digests(entry: dict) -> dict:
    target = entry["source"]["target"]
    del target["manifestDigest"]
    del target["imageID"]
    del target["repoDigests"]
    return entry


def _document(entries: list[dict] | object) -> dict:
    return {"scans": list(entries) if isinstance(entries, list) else entries}


def _fetch_returning(document: object):
    def fake(url, *, headers=None, trust_pem=None, limits=None):
        return document

    return fake


def _collect(document: object):
    from keep.collectors.image_scan import ImageScanCollector

    collector = ImageScanCollector(
        "https://scanner.example.test/reports.json", fetch=_fetch_returning(_document(document))
    )
    return collector.collect()


def _assert_report_level(report) -> None:
    # The report the collector hands over, at its own level: the times are
    # the scan's own and the database build time, the scanner names itself.
    assert report.status == "ok"
    assert report.digest == MANIFEST
    assert report.scanner == "grype"
    assert report.scanned_at == SCANNED_AT
    assert report.feed_updated_at == BUILT_AT


def _assert_mapped_match(match) -> None:
    # One affected row mapped as the matcher reads it: the fix is the
    # scanner's own suggested version for the installed branch.
    assert match.advisory == "CVE-2026-1001"
    assert match.package == "libexample"
    assert match.installed == "2.0.0"
    assert match.severity == "Critical"
    assert match.fixed_version == "3.1.0"
    assert match.link == "https://advisories.example.test/CVE-2026-1001"


def _observation_for(observations, digest: str):
    keyed = [obs for obs in observations if obs.image_digest == digest]
    assert len(keyed) == 1
    return keyed[0]


def test_a_present_release_report_reads_ok() -> None:
    # A report in the shape the scanner writes today (database time under
    # descriptor.db.status.built) reads as a real scan: the advisory, the
    # severity, the scanner's suggested fix and the feed time come through.
    observations = _collect([_entry()])
    obs = _observation_for(observations, MANIFEST)
    assert obs.source == "ImageScan"
    assert obs.kind is Kind.WORKLOAD
    assert obs.ref == MANIFEST
    report = obs.image_scan
    assert report is not None
    _assert_report_level(report)
    (match,) = report.matches
    _assert_mapped_match(match)


def test_the_scan_stands_for_every_digest_it_carries() -> None:
    # One scan speaks for the manifest it scanned, the image config and the
    # repository digest - the cluster names the repository digest for a
    # multi-platform image, so the report is keyed under each of them, and
    # it is still ONE scan: one report object behind every digest.
    observations = _collect([_entry()])
    assert sorted(obs.image_digest for obs in observations) == sorted(
        [MANIFEST, IMAGE_ID, REPO_DIGEST]
    )
    reports = [obs.image_scan for obs in observations]
    assert all(report is reports[0] for report in reports)
    assert all(obs.ref == obs.image_digest for obs in observations)
    assert reports[0].status == "ok"


def test_a_v5_report_with_a_flat_lowercase_built_still_reads() -> None:
    # Older reports carry the database build time directly under
    # descriptor.db, lowercase: those still read.
    entry = _entry()
    entry["descriptor"]["db"] = {
        "built": "2026-12-27T02:30:00Z",
        "schemaVersion": "5.1.0",
        "checksum": "sha256:" + "c" * 64,
    }
    report = _observation_for(_collect([entry]), MANIFEST).image_scan
    assert report is not None
    assert report.status == "ok"
    assert report.feed_updated_at == BUILT_AT


def test_a_database_marked_invalid_is_unknown() -> None:
    # A database that reports itself invalid cannot stand under any row of
    # the scan: the scan is unknown, with the reason, never clean.
    entry = _entry()
    entry["descriptor"]["db"]["status"]["valid"] = False
    report = _observation_for(_collect([entry]), MANIFEST).image_scan
    assert report is not None
    assert report.status == "unknown"
    assert report.reason == "vulnerability database is marked invalid"


def test_an_unknown_scan_still_stands_for_every_digest_it_carries() -> None:
    # Doubt is recorded where the image can find it: a scan that cannot be
    # read is unknown under EVERY digest it carries, one shared report, so
    # the workload naming the repository digest reads the reason too.
    entry = _entry()
    entry["descriptor"]["db"]["status"]["valid"] = False
    observations = _collect([entry])
    assert sorted(obs.image_digest for obs in observations) == sorted(
        [MANIFEST, IMAGE_ID, REPO_DIGEST]
    )
    assert all(
        obs.image_scan is observations[0].image_scan
        and obs.image_scan.status == "unknown"
        and obs.image_scan.digest == MANIFEST
        for obs in observations
    )


def test_a_database_reporting_an_error_is_unknown() -> None:
    # Same for a database status that carries an error.
    entry = _entry()
    entry["descriptor"]["db"]["status"]["error"] = "checksum mismatch"
    report = _observation_for(_collect([entry]), MANIFEST).image_scan
    assert report is not None
    assert report.status == "unknown"
    assert report.reason == "vulnerability database reports an error"


def test_an_entry_without_a_database_time_is_unknown() -> None:
    # A scan whose vulnerability database time is missing cannot prove its
    # data is current: that one scan is unknown, with the reason.
    entry = _entry()
    del entry["descriptor"]["db"]["status"]["built"]
    report = _observation_for(_collect([entry]), MANIFEST).image_scan
    assert report is not None
    assert report.status == "unknown"
    assert report.reason == "scan has no database time"


def test_an_entry_without_a_digest_is_unknown_not_clean() -> None:
    # Doubt never calls an image protected: an entry that names no digest at
    # all is one unknown scan, with the reason, and the rest of the batch
    # stands.
    entry = _without_image_digests(_entry())
    observations = _collect([entry])
    assert len(observations) == 1
    report = observations[0].image_scan
    assert report is not None
    assert report.status == "unknown"
    assert report.digest is None
    assert report.reason == "scan has no image digest"


def test_the_fix_names_every_branch_without_a_suggested_version() -> None:
    # When the scanner does not suggest a fix for the installed branch, the
    # reader names every fixed branch it published - not just the first.
    entry = _entry()
    del entry["matches"][0]["matchDetails"][0]["fix"]
    report = _observation_for(_collect([entry]), MANIFEST).image_scan
    assert report is not None
    (match,) = report.matches
    assert match.fixed_version == "2.0.1 or 3.1.0"


def test_an_entry_that_does_not_read_is_unknown() -> None:
    # A report whose shape the collector cannot read stays an unknown scan,
    # and it still carries the digests it names - one unknown observation
    # per digest - so it never becomes, nor hides behind, a clean bill.
    entry = _entry()
    entry["matches"] = "no"
    observations = _collect([entry])
    assert len(observations) == 3
    report = observations[0].image_scan
    assert report is not None
    assert report.status == "unknown"
    assert report.reason == "scan does not read"
    assert report.digests == (MANIFEST, IMAGE_ID, REPO_DIGEST)
    assert all(o.image_scan is report for o in observations)
    assert [o.image_digest for o in observations] == [MANIFEST, IMAGE_ID, REPO_DIGEST]


def test_a_short_list_fails_the_source() -> None:
    # The list cut short: the whole document must read as a bounded list of
    # scan entries; anything else fails the source and the last good batch
    # stays.
    with pytest.raises(SourceError):
        _collect("no")
    with pytest.raises(SourceError):
        _collect([_entry(), 5])


def test_a_failed_fetch_never_yields_a_clean_bill() -> None:
    # When the fetch itself fails, the collector has nothing to say: the
    # error carries out of collect() and the runner fails the source - no
    # clean bill is ever handed over.
    from keep.collectors.image_scan import ImageScanCollector

    def failing_fetch(url, *, headers=None, trust_pem=None, limits=None):
        raise TimeoutError("cannot reach the source")

    collector = ImageScanCollector("https://scanner.example.test/reports.json", fetch=failing_fetch)
    with pytest.raises(TimeoutError):
        collector.collect()


def test_too_many_scans_fail_the_source() -> None:
    # The feed is bounded like every sibling feed.
    from keep.collectors.image_scan import MAX_SCANS

    with pytest.raises(SourceError):
        _collect([_entry() for _ in range(MAX_SCANS + 1)])


def test_not_configured_names_the_scan_url() -> None:
    # Not configured: the collector says so exactly like its siblings do.
    from keep.collectors.image_scan import ImageScanCollector

    assert ImageScanCollector(None).missing() == ["KEEP_IMAGE_SCAN_REPORT_URL"]
    assert ImageScanCollector("https://scanner.example.test/reports.json").missing() == []


def test_the_runner_records_not_configured_when_no_scan_address_is_set() -> None:
    # With no scan address in the environment the poll still writes the
    # source's state, so the digest can see the source answered.
    from datetime import datetime

    from keep.collectors.image_scan import ImageScanCollector

    now = datetime(2026, 12, 27, 12, 0, tzinfo=UTC)
    record = Runner_read_one(ImageScanCollector(None), now)
    assert record.name == "ImageScan"
    assert record.state is SourceState.NOT_CONFIGURED
    assert record.reason == "missing KEEP_IMAGE_SCAN_REPORT_URL"
    assert record.last_attempt == now


def Runner_read_one(collector, now):
    from keep.runner import Runner

    return Runner._read_one(collector, now)


def test_an_unknown_scan_survives_the_state_round_trip(tmp_path) -> None:
    # The digest-less scan the collector writes is stored with the batch and
    # must load back: doubt stays readable, it never breaks the state file.
    from keep.runner import Runner

    entry = _without_image_digests(_entry())

    class _Collector:
        name = "ImageScan"

        def missing(self):
            return []

        def collect(self):
            return _collect([entry])

    cache = tmp_path / "snapshot.json"
    Runner([_Collector()], 60.0, cache_path=cache).collect_once()  # type: ignore[list-item]
    records, _ = Runner([_Collector()], 60.0, cache_path=cache).snapshot()  # type: ignore[list-item]
    report = records[0].observations[0].image_scan
    assert report is not None and report.status == "unknown"
    assert report.digest is None
    assert report.reason == "scan has no image digest"


def test_the_collector_is_registered_with_the_other_collectors(monkeypatch) -> None:
    from keep.web import collectors_from_env

    monkeypatch.setenv("KEEP_IMAGE_SCAN_REPORT_URL", "https://scanner.example.test/reports.json")
    monkeypatch.setenv("KEEP_IMAGE_SCAN_REPORT_TOKEN", "TEST-SCAN-TOKEN")
    collectors = collectors_from_env()
    scan = [c for c in collectors if c.name == "ImageScan"]
    assert len(scan) == 1
    assert scan[0].report_url == "https://scanner.example.test/reports.json"


def test_run_from_env_with_no_scan_address_set_ends_zero(tmp_path, monkeypatch) -> None:
    # The proof the draft needs: "ImageScan" is a digest source, and with no
    # scan address set the collector still writes its state each poll - so a
    # daily run that finds nothing to say ends 0, not 1.

    from keep import digest as digest_module
    from keep.digest import DIGEST_SOURCES
    from keep.model import Observation, SourceRecord

    at = datetime(2026, 12, 27, 12, 0, tzinfo=UTC)

    def _device_record(name: str):
        return SourceRecord(
            name,
            SourceState.OK,
            last_attempt=at,
            last_success=at,
            observations=[
                Observation(
                    name,
                    "TEST-REF",
                    at,
                    Kind.COMPUTER,
                    "TEST-DEVICE",
                    serial="TEST-SERIAL-1",
                )
            ],
        )

    records = {name: _device_record(name) for name in DIGEST_SOURCES if name != "ImageScan"}
    # The state the runner writes when the scan source has no address:
    records["ImageScan"] = SourceRecord(
        "ImageScan", SourceState.NOT_CONFIGURED, "missing KEEP_IMAGE_SCAN_REPORT_URL", at
    )

    class _FakeReadingStore:
        def __init__(self, dsn: str):
            self.dsn = dsn

        def read(self, names):
            assert list(names) == list(DIGEST_SOURCES)
            return records, []

    monkeypatch.setattr(digest_module, "ReadingStore", _FakeReadingStore)

    code = digest_module.run_from_env(
        {
            "KEEP_INVENTORY_DSN": "postgresql://localhost/test",
            "KEEP_DIGEST_STATE_DB": str(tmp_path / "state.sqlite3"),
            "KEEP_DIGEST_CHAT_URL": "https://hooks.example.com/chat",
            "KEEP_DIGEST_EMAIL_URL": "https://hooks.example.com/email",
        },
        now=at,
    )
    assert code == 0


def test_the_run_fails_while_the_scan_source_has_no_record(tmp_path, monkeypatch) -> None:
    # And the other side of the same proof: today, with no collector behind
    # the source, "ImageScan" never writes a record and the run ends 1 -
    # this is what registering the collector mends.

    from keep import digest as digest_module
    from keep.digest import DIGEST_SOURCES
    from keep.model import Observation, SourceRecord

    at = datetime(2026, 12, 27, 12, 0, tzinfo=UTC)

    def _device_record(name: str):
        return SourceRecord(
            name,
            SourceState.OK,
            last_attempt=at,
            last_success=at,
            observations=[
                Observation(
                    name, "TEST-REF", at, Kind.COMPUTER, "TEST-DEVICE", serial="TEST-SERIAL-1"
                )
            ],
        )

    records = {name: _device_record(name) for name in DIGEST_SOURCES if name != "ImageScan"}

    class _FakeReadingStore:
        def __init__(self, dsn: str):
            self.dsn = dsn

        def read(self, names):
            return records, []

    monkeypatch.setattr(digest_module, "ReadingStore", _FakeReadingStore)

    code = digest_module.run_from_env(
        {
            "KEEP_INVENTORY_DSN": "postgresql://localhost/test",
            "KEEP_DIGEST_STATE_DB": str(tmp_path / "state.sqlite3"),
            "KEEP_DIGEST_CHAT_URL": "https://hooks.example.com/chat",
            "KEEP_DIGEST_EMAIL_URL": "https://hooks.example.com/email",
        },
        now=at,
    )
    assert code == 1
