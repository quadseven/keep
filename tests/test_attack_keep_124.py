"""Attack tests for ticket 105's pull request, round 7, kept from the
round-2 trim: the reader must not throw away what it knows - an unknown
report still carries the digests and the scan's own time, a scan whose
time does not read stores no time, never the poll clock - a manifest's
key is the normalised digest, the scanner's own severity word stays with
the row until the text is made once, and a zone-less timestamp breaks no
stored batch. The order tests moved into the round-2 property
(test_attack_keep_124_r2.py); these cover what it cannot reach.
"""

from __future__ import annotations

import copy
import json
from datetime import UTC, datetime, timedelta

import pytest

from fixture_image_scan_report import REPORT
from keep.collectors.image_scan import ImageScanCollector
from keep.inventory import build
from keep.model import (
    ImageScanReport,
    Kind,
    Observation,
    SourceRecord,
    SourceState,
    VulnerabilityMatch,
)
from keep.runner import _deserialize_observation, _serialize_observation

NOW = datetime(2026, 12, 27, 14, 0, tzinfo=UTC)
INDEX = "sha256:" + "a" * 64
MANIFEST_A = "sha256:" + "1" * 64
CONFIG_A = "sha256:" + "2" * 64
MANIFEST_B = "sha256:" + "b" * 64
CONFIG_B = "sha256:" + "c" * 64


def _entry(
    *,
    manifest: str = MANIFEST_A,
    config: str = CONFIG_A,
    index: str = INDEX,
    scanned: str | None = "2026-12-27T10:00:00Z",
    built: str | None = "2026-12-27T02:30:00Z",
    clean: bool = False,
    severity: str = "Critical",
    advisory: str = "CVE-2026-1001",
    valid: object = True,
) -> dict:
    doc = copy.deepcopy(REPORT)
    doc["source"]["target"]["manifestDigest"] = manifest
    doc["source"]["target"]["imageID"] = config
    doc["source"]["target"]["repoDigests"] = [f"registry.example.test/team/service@{index}"]
    if scanned is None:
        doc["descriptor"].pop("timestamp", None)
    else:
        doc["descriptor"]["timestamp"] = scanned
    doc["descriptor"]["db"]["status"]["valid"] = valid
    if built is None:
        doc["descriptor"]["db"]["status"].pop("built", None)
    else:
        doc["descriptor"]["db"]["status"]["built"] = built
    if clean:
        doc["matches"] = []
    else:
        doc["matches"][0]["vulnerability"]["id"] = advisory
        doc["matches"][0]["vulnerability"]["severity"] = severity
    return doc


def _collect_records(scans: list[dict], *, now: datetime = NOW) -> list[SourceRecord]:
    collector = ImageScanCollector(
        "https://scans.example.test/report.json",
        fetch=lambda *args, **kwargs: {"scans": scans},
    )
    scan_obs = collector.collect()
    scan_record = SourceRecord(
        name="ImageScan",
        state=SourceState.OK,
        last_attempt=now,
        last_success=now,
        observations=scan_obs,
    )
    workload = Observation(
        source="Kubernetes",
        ref="default/web/app",
        observed_at=now,
        kind=Kind.WORKLOAD,
        name="web/app",
        serial="TEST-WL-1",
        online=True,
        image_digest=f"registry.example.test/team/service@{INDEX}",
    )
    kube_record = SourceRecord(
        name="Kubernetes",
        state=SourceState.OK,
        last_attempt=now,
        last_success=now,
        observations=[workload],
    )
    return [kube_record, scan_record]


def _only_device(records: list[SourceRecord], *, now: datetime = NOW):
    view = build(records, now)
    devices = view.attention + view.unknown + view.healthy + view.clients
    assert len(devices) == 1
    return devices[0]


def test_an_unreadable_platform_scan_under_the_index_digest_still_drops_protection() -> None:
    """One platform's scan under a shared index digest has a non-list
    `matches` field. The report must still carry the digests it names, so
    the unreadable platform lands under the index digest and its unknown
    verdict speaks - the clean sibling platform may not declare the
    workload clean, healthy and protected."""
    clean_plat = _entry(manifest=MANIFEST_A, config=CONFIG_A, clean=True)
    unreadable_plat = _entry(manifest=MANIFEST_B, config=CONFIG_B, clean=True)
    unreadable_plat["matches"] = None
    device = _only_device(_collect_records([clean_plat, unreadable_plat]))
    assert device.vulnerability_scan is not None
    assert device.vulnerability_scan.status != "clean", (
        f"Unreadable sibling platform scan was ignored under shared index digest; "
        f"status={device.vulnerability_scan.status!r}, protection={device.protection.status!r}"
    )
    assert device.protection.status != "protected"


@pytest.mark.parametrize(
    "bad_timestamp",
    [None, "", "not-a-timestamp"],
    ids=["missing", "empty", "malformed"],
)
def test_a_scan_with_no_readable_time_is_unknown_and_never_the_poll_clock(
    bad_timestamp: str | None,
) -> None:
    """A scan whose descriptor.timestamp is missing, empty or unparseable
    must store no time - never the poll clock, which would satisfy the
    24-hour limit forever and call the workload clean and protected."""
    wall = datetime.now(UTC)
    build_now = wall + timedelta(seconds=5)
    scan = _entry(
        manifest=MANIFEST_A,
        config=CONFIG_A,
        scanned=bad_timestamp,
        built=(wall - timedelta(hours=30)).isoformat().replace("+00:00", "Z"),
        clean=True,
    )
    device = _only_device(_collect_records([scan], now=build_now), now=build_now)
    assert device.vulnerability_scan is not None
    assert device.vulnerability_scan.status == "unknown", (
        f"Scan with {bad_timestamp!r} timestamp was stamped as now and accepted as "
        f"{device.vulnerability_scan.status!r} (protection={device.protection.status!r})"
    )
    assert device.protection.status != "protected"


def test_the_manifest_key_is_the_normalised_digest_so_a_newer_clean_scan_supersedes() -> None:
    """An older affected scan stored with a repository-prefixed digest (and
    no digest set) and a newer clean scan of the exact same bare manifest
    digest are one manifest. The newer clean scan must supersede the older
    affected verdict, not sit beside it forever."""
    old_affected = ImageScanReport(
        digest=f"registry.example.test/team/service@{MANIFEST_A}",
        status="ok",
        scanned_at=NOW - timedelta(hours=6),
        feed_updated_at=NOW - timedelta(hours=10),
        scanner="grype",
        matches=(
            VulnerabilityMatch(
                advisory="CVE-2026-1001",
                package="libexample",
                installed="2.0.0",
                severity="critical",
                fixed_version="3.1.0",
            ),
        ),
        digests=(),
    )
    new_clean = ImageScanReport(
        digest=MANIFEST_A,
        status="ok",
        scanned_at=NOW - timedelta(hours=1),
        feed_updated_at=NOW - timedelta(hours=2),
        scanner="grype",
        matches=(),
        digests=(MANIFEST_A,),
    )

    def _scan_obs(ref: str, report: ImageScanReport) -> Observation:
        return Observation(
            source="ImageScan",
            ref=ref,
            observed_at=NOW,
            kind=Kind.WORKLOAD,
            name=ref,
            image_digest=MANIFEST_A,
            image_scan=report,
        )

    scan_record = SourceRecord(
        name="ImageScan",
        state=SourceState.OK,
        last_attempt=NOW,
        last_success=NOW,
        observations=[_scan_obs("old", old_affected), _scan_obs("new", new_clean)],
    )
    kube_record = SourceRecord(
        name="Kubernetes",
        state=SourceState.OK,
        last_attempt=NOW,
        last_success=NOW,
        observations=[
            Observation(
                source="Kubernetes",
                ref="default/web/app",
                observed_at=NOW,
                kind=Kind.WORKLOAD,
                name="web/app",
                serial="TEST-WL-1",
                online=True,
                image_digest=MANIFEST_A,
            )
        ],
    )
    device = _only_device([kube_record, scan_record])
    assert device.vulnerability_scan.status == "clean", (
        "Newer clean scan of the exact same manifest failed to supersede older "
        f"affected scan with repo-prefixed digest: status={device.vulnerability_scan.status!r}"
    )


def test_an_unknown_severity_word_survives_the_merge() -> None:
    """The scanner's own severity word goes with the row until the text is
    made: with and without a second platform under the same index digest,
    the finding must carry ' (severity urgent)'."""
    affected_urgent = _entry(manifest=MANIFEST_A, config=CONFIG_A, severity="urgent", clean=False)
    clean_sibling = _entry(manifest=MANIFEST_B, config=CONFIG_B, clean=True)
    single_dev = _only_device(_collect_records([affected_urgent]))
    merged_dev = _only_device(_collect_records([affected_urgent, clean_sibling]))
    assert "(severity urgent)" in single_dev.findings[0].summary
    assert "(severity urgent)" in merged_dev.findings[0].summary, (
        "Multi-platform merge stripped '(severity urgent)' from finding summary: "
        f"single={single_dev.findings[0].summary!r}, merged={merged_dev.findings[0].summary!r}"
    )


def test_a_zone_less_timestamp_in_one_scan_does_not_break_the_stored_batch() -> None:
    """One scan with a zone-less ISO timestamp must leave the scan unknown
    with no time - not become a naive datetime whose round trip through
    the persisted snapshot format rejects the whole ImageScan batch."""
    naive_scan = _entry(
        manifest=MANIFEST_A,
        config=CONFIG_A,
        scanned="2026-12-27T10:00:00",
        built="2026-12-27T02:30:00Z",
        clean=True,
    )
    collector = ImageScanCollector(
        "https://scans.example.test/report.json",
        fetch=lambda *args, **kwargs: {"scans": [naive_scan]},
    )
    observations = collector.collect()
    serialized = [json.loads(json.dumps(_serialize_observation(o))) for o in observations]
    roundtripped = [_deserialize_observation(raw, "ImageScan") for raw in serialized]
    assert len(roundtripped) == len(observations)
    report = roundtripped[0].image_scan
    assert report is not None and report.status == "unknown" and report.scanned_at is None
