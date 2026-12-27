"""Tests for the image vulnerability scan report collector (#4/#105)."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from keep.model import Kind, SourceError, SourceState

NOW = datetime(2026, 12, 27, 12, 0, tzinfo=UTC)
FEED_BUILT = "2026-12-27T02:30:00Z"
DIGEST_A = "sha256:" + "a" * 64


def _grype_entry(
    *,
    digest: str = DIGEST_A,
    built: object = FEED_BUILT,
    timestamp: str = "2026-12-27T08:00:00Z",
    matches: object | None = None,
) -> dict:
    """One scan entry exactly as the scanner writes it (schema read from its
    own repository: matches, source.target, distro, descriptor)."""
    if matches is None:
        matches = [
            {
                "vulnerability": {
                    "id": "CVE-2026-1111",
                    "dataSource": "https://security.example.test/vuln/CVE-2026-1111",
                    "severity": "High",
                    "urls": [],
                    "description": "A made-up flaw in a made-up package.",
                    "cvss": [],
                    "fix": {"versions": ["2.0.0"], "state": "fixed"},
                    "advisories": [],
                    "risk": 12.5,
                },
                "relatedVulnerabilities": [],
                "matchDetails": [{"type": "exact-direct-match", "matcher": "dpkg-matcher"}],
                "artifact": {
                    "id": "pkg-1",
                    "name": "libmadeup",
                    "version": "1.2.3",
                    "type": "deb",
                    "locations": [],
                    "language": "",
                    "licenses": [],
                    "cpes": [],
                    "purl": "pkg:deb/libmadeup@1.2.3",
                    "upstreams": [],
                },
            }
        ]
    entry = {
        "matches": matches,
        "relatedVulnerabilities": [],
        "source": {
            "type": "image",
            "target": {
                "userInput": "registry.example.test/team/app:1.0",
                "imageID": "sha256:" + "b" * 64,
                "manifestDigest": digest,
                "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
                "tags": [],
                "imageSize": 65,
                "layers": [],
                "manifest": None,
                "config": None,
                "repoDigests": [],
                "architecture": "amd64",
                "os": "linux",
            },
        },
        "distro": {"name": "bookworm", "version": "12", "idLike": ["debian"]},
        "descriptor": {
            "name": "grype",
            "version": "0.87.0",
            "db": {"Built": built, "SchemaVersion": 5, "Checksum": "sha256:deadbeef"},
            "timestamp": timestamp,
        },
    }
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


def test_a_scan_document_becomes_digest_keyed_observations() -> None:
    # Ticket #4/#105: the collector turns each scan entry the scanner wrote
    # into one digest-keyed observation with the advisory, severity, fix and
    # the feed time the database itself carries.
    observations = _collect([_grype_entry()])
    assert len(observations) == 1
    obs = observations[0]
    assert obs.source == "ImageScan"
    assert obs.image_digest == DIGEST_A
    assert obs.kind is Kind.WORKLOAD
    report = obs.image_scan
    assert report is not None
    assert report.status == "ok"
    assert report.digest == DIGEST_A
    assert report.scanner == "grype"
    assert report.scanned_at == datetime(2026, 12, 27, 8, 0, tzinfo=UTC)
    assert report.feed_updated_at == datetime(2026, 12, 27, 2, 30, tzinfo=UTC)
    (match,) = report.matches
    assert match.advisory == "CVE-2026-1111"
    assert match.package == "libmadeup"
    assert match.installed == "1.2.3"
    assert match.severity == "High"
    assert match.fixed_version == "2.0.0"
    assert match.link == "https://security.example.test/vuln/CVE-2026-1111"


def test_an_entry_without_a_digest_is_unknown_not_clean() -> None:
    # Doubt never calls an image protected: an entry that names no digest is
    # one unknown scan, with the reason, and the rest of the batch stands.
    entry = _grype_entry()
    entry["source"]["target"]["manifestDigest"] = None
    entry["source"]["target"]["imageID"] = "not-a-digest"
    observations = _collect([entry])
    assert len(observations) == 1
    report = observations[0].image_scan
    assert report is not None
    assert report.status == "unknown"
    assert report.reason == "scan has no image digest"


def test_an_entry_without_a_database_time_is_unknown() -> None:
    # A scan whose vulnerability database time is missing cannot prove its
    # data is current: that one scan is unknown, with the reason.
    entry = _grype_entry(built=None)
    entry["descriptor"]["timestamp"] = ""
    observations = _collect([entry])
    report = observations[0].image_scan
    assert report is not None
    assert report.status == "unknown"
    assert report.reason == "scan has no database time"


def test_an_entry_that_does_not_read_is_unknown() -> None:
    # A report whose shape the collector cannot read stays one unknown scan;
    # it never becomes a clean bill of health.
    entry = _grype_entry()
    entry["matches"] = "no"
    observations = _collect([entry])
    report = observations[0].image_scan
    assert report is not None
    assert report.status == "unknown"
    assert report.reason == "scan does not read"


def test_a_short_list_fails_the_source() -> None:
    # The list cut short: the whole document must read as a bounded list of
    # scan entries; anything else fails the source and the last good batch
    # stays.
    with pytest.raises(SourceError):
        _collect("no")
    with pytest.raises(SourceError):
        _collect([_grype_entry(), 5])


def test_too_many_scans_fail_the_source() -> None:
    # The feed is bounded like every sibling feed.
    from keep.collectors.image_scan import MAX_SCANS

    with pytest.raises(SourceError):
        _collect([_grype_entry() for _ in range(MAX_SCANS + 1)])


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

    entry = _grype_entry()
    entry["source"]["target"]["manifestDigest"] = None
    entry["source"]["target"]["imageID"] = "not-a-digest"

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
