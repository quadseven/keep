"""Round-2 adversarial tests for the pull request's mend at f9a682b, adapted
from burn-agy-6's attack: the collector reads a time once, the protection
speaks the uniform word, and one property stands in for the single-order
tests - every permutation of one handful of scans of two manifests gives
the same verdict, and a critical that is newest or unplaced is never
hidden. Faults it cannot reach keep their own test."""

from __future__ import annotations

import copy
import json
from datetime import UTC, datetime
from itertools import permutations

import pytest

from fixture_image_scan_report import REPORT
from keep.collectors.image_scan import ImageScanCollector
from keep.inventory import build
from keep.model import Kind, Observation, SourceRecord, SourceState
from keep.runner import _deserialize_observation, _serialize_observation
from keep.vuln_matching import assess_workload_vulnerability, index_image_scans

NOW = datetime(2026, 12, 27, 14, 0, tzinfo=UTC)
INDEX = "sha256:" + "a" * 64
MANIFEST_A = "sha256:" + "1" * 64
CONFIG_A = "sha256:" + "2" * 64
MANIFEST_B = "sha256:" + "b" * 64
CONFIG_B = "sha256:" + "c" * 64
LINK = "https://advisories.example.test/CVE-2026-1001"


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
    link: str | None = LINK,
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
        doc["matches"][0]["vulnerability"]["dataSource"] = link
    return doc


def _only_device(scans: list[dict], *, now: datetime = NOW):
    collector = ImageScanCollector(
        "https://scans.example.test/report.json",
        fetch=lambda *args, **kwargs: {"scans": scans},
    )
    scan_record = SourceRecord(
        name="ImageScan",
        state=SourceState.OK,
        last_attempt=now,
        last_success=now,
        observations=collector.collect(),
    )
    kube_record = SourceRecord(
        name="Kubernetes",
        state=SourceState.OK,
        last_attempt=now,
        last_success=now,
        observations=[
            Observation(
                source="Kubernetes",
                ref="default/web/app",
                observed_at=now,
                kind=Kind.WORKLOAD,
                name="web/app",
                serial="TEST-WL-1",
                online=True,
                image_digest=f"registry.example.test/team/service@{INDEX}",
            )
        ],
    )
    view = build([kube_record, scan_record], now)
    devices = view.attention + view.unknown + view.healthy + view.clients
    assert len(devices) == 1
    return devices[0]


@pytest.mark.parametrize("shape", ["v6-status", "v5-flat"])
def test_a_zone_less_database_time_is_no_time_and_stands_not_in_the_way(shape: str) -> None:
    """One scan whose database build time carries no zone is unknown - one
    helper reads every time, and no zone is no time - so the stored batch
    still round-trips instead of crashing its deserialization."""
    scan = _entry(built="2026-12-27T02:30:00", clean=True)
    if shape == "v5-flat":
        scan["descriptor"]["db"] = {"built": "2026-12-27T02:30:00"}
    collector = ImageScanCollector(
        "https://scans.example.test/report.json",
        fetch=lambda *args, **kwargs: {"scans": [scan]},
    )
    observations = collector.collect()
    serialized = [json.loads(json.dumps(_serialize_observation(o))) for o in observations]
    roundtripped = [_deserialize_observation(raw, "ImageScan") for raw in serialized]
    assert len(roundtripped) == len(observations)
    assert all(o.image_scan.status == "unknown" for o in roundtripped)


@pytest.mark.parametrize(
    ("raw_severity", "expected_uniform"),
    [("Critical", "critical"), ("Negligible", "low"), ("urgent", "high")],
)
def test_the_protection_speaks_the_uniform_word_too(
    raw_severity: str, expected_uniform: str
) -> None:
    """The uniform word is made before both the protection and the return:
    protection.reason must not publish the scanner's own capital or alien
    word while findings and matches publish the uniform one."""
    device = _only_device([_entry(severity=raw_severity, clean=False, advisory="CVE-2026-1001")])
    assert device.vulnerability_scan.matches[0].severity == expected_uniform
    assert device.protection.reason == f"{expected_uniform} vulnerability match", (
        f"protection.reason leaked a raw word: {device.protection.reason!r}"
    )


def test_a_clean_scan_never_beats_a_broken_one_at_the_same_time() -> None:
    """At equal scanned_at the clean scan and the invalid-database scan are
    both kept and judged, and the worst speaks - a clean bill may not stand
    beside an unreadable database and call the workload protected."""
    clean = _entry(manifest=MANIFEST_A, config=CONFIG_A, clean=True)
    invalid_db = _entry(manifest=MANIFEST_A, config=CONFIG_A, valid=False, clean=True)
    device = _only_device([invalid_db, clean])
    assert device.vulnerability_scan.status != "clean", (
        f"A clean scan beat a broken one at the same time: "
        f"status={device.vulnerability_scan.status!r}, protection={device.protection.status!r}"
    )


def test_two_unknowns_at_the_same_time_name_their_reason_alike() -> None:
    """Two platforms that fail at the same time sort by one total key that
    holds the reason, so the order of the feed cannot flip which reason is
    published."""
    plat_a = _entry(manifest=MANIFEST_A, config=CONFIG_A, valid=False, clean=True)
    plat_b = _entry(manifest=MANIFEST_B, config=CONFIG_B, clean=True)
    plat_b["matches"] = None
    dev_ab = _only_device([plat_a, plat_b])
    dev_ba = _only_device([plat_b, plat_a])
    assert dev_ab.vulnerability_scan.reason == dev_ba.vulnerability_scan.reason, (
        f"Platform order flipped the unknown reason: "
        f"[A,B]={dev_ab.vulnerability_scan.reason!r}, [B,A]={dev_ba.vulnerability_scan.reason!r}"
    )


def test_an_equal_row_lends_its_link_whatever_the_order() -> None:
    """Two platforms report the same advisory, package and installed version
    at equal severity, only one carrying a link: the row keeps the first
    link in sorted order of the equal rows, not the first that came in."""
    no_link = _entry(manifest=MANIFEST_A, config=CONFIG_A, link=None)
    with_link = _entry(manifest=MANIFEST_B, config=CONFIG_B)
    dev_ab = _only_device([no_link, with_link])
    dev_ba = _only_device([with_link, no_link])
    assert dev_ba.vulnerability_scan.matches[0].link == LINK
    assert dev_ab.vulnerability_scan.matches[0].link == LINK, (
        f"Platform order dropped the advisory link: {dev_ab.vulnerability_scan.matches[0].link!r}"
    )


def _judged(
    order: tuple[str, ...],
    names: list[str],
    groups: list[list[Observation]],
    kube_record: SourceRecord,
) -> tuple:
    # One permutation rebuilt as records and judged, nothing pinned yet.
    permuted = [o for name in order for o in groups[names.index(name)]]
    records = [
        kube_record,
        SourceRecord(
            name="ImageScan",
            state=SourceState.OK,
            last_attempt=NOW,
            last_success=NOW,
            observations=permuted,
        ),
    ]
    by_digest, rejected, has_source = index_image_scans(records)
    observations = [o for record in records for o in record.observations]
    return assess_workload_vulnerability(
        observations, {Kind.WORKLOAD}, by_digest, rejected, has_source, NOW, {}
    )


def _checked_verdict(
    order: tuple[str, ...],
    names: list[str],
    groups: list[list[Observation]],
    kube_record: SourceRecord,
) -> tuple:
    # What one order must give: a critical that is the newest of its manifest
    # is never hidden, the oldest affected feed day shows on every finding,
    # and the older affected scan counts for nothing.
    scan, protection, findings, gaps = _judged(order, names, groups, kube_record)
    assert scan.status == "affected", f"order {order}: status {scan.status!r}"
    assert scan.matches[0].severity == "critical", f"order {order}"
    assert any("CVE-2026-9999" in text for _s, _k, text, _l in findings), f"order {order}"
    assert not any("CVE-2026-0002" in text for _s, _k, text, _l in findings), f"order {order}"
    assert "feed 2026-12-26" in findings[-1][2], f"order {order}"
    return (
        scan.status,
        scan.reason,
        tuple(findings),
        tuple(gaps),
        protection.status,
        protection.reason,
    )


def test_every_feed_order_of_one_handful_reads_the_same() -> None:
    """One property for the whole picking: eight scans of two manifests -
    clean, an invalid database, no time, critical twice, low, a future
    stamp and an older affected one - judged in every permutation give the
    same status, reason, findings, gaps and protection, the critical scans,
    the newest of their manifest, are never hidden, and the older affected
    scan of a manifest counts for nothing."""
    specs = [
        ("clean", dict(manifest=MANIFEST_A, config=CONFIG_A, clean=True)),
        ("baddb", dict(manifest=MANIFEST_A, config=CONFIG_A, valid=False, clean=True)),
        ("notime", dict(manifest=MANIFEST_A, config=CONFIG_A, scanned=None)),
        (
            "critical",
            dict(
                manifest=MANIFEST_B,
                config=CONFIG_B,
                advisory="CVE-2026-9999",
                severity="Critical",
            ),
        ),
        (
            "critical2",
            dict(
                manifest=MANIFEST_B,
                config=CONFIG_B,
                advisory="CVE-2026-8888",
                severity="Critical",
            ),
        ),
        (
            "low",
            dict(
                manifest=MANIFEST_B,
                config=CONFIG_B,
                advisory="CVE-2026-0001",
                severity="Low",
                built="2026-12-26T23:30:00Z",
                link=None,
            ),
        ),
        (
            "future",
            dict(manifest=MANIFEST_B, config=CONFIG_B, scanned="2026-12-27T16:00:00Z", clean=True),
        ),
        (
            "old",
            dict(
                manifest=MANIFEST_B,
                config=CONFIG_B,
                scanned="2026-12-27T06:00:00Z",
                advisory="CVE-2026-0002",
                severity="Medium",
            ),
        ),
    ]
    names = [name for name, _spec in specs]
    kube_record, scan_obs = _scan_observations([_entry(**spec) for _name, spec in specs])
    groups = [scan_obs[i : i + 3] for i in range(0, len(scan_obs), 3)]
    first = None
    for order in permutations(names):
        signature = _checked_verdict(order, names, groups, kube_record)
        if first is None:
            first = signature
        else:
            assert signature == first, f"order {order} changed the verdict"


def _checked_two(
    order: tuple[str, ...],
    names: list[str],
    groups: list[list[Observation]],
    kube_record: SourceRecord,
) -> tuple:
    # What one order must give here: the real affected scan speaks over a
    # clean bill whose database time is in the future, the equal-rank
    # severity word kept is the first in sorted order, the oldest affected
    # feed day shows, and the future-dated scan's doubt stands beside as a gap.
    scan, protection, findings, gaps = _judged(order, names, groups, kube_record)
    assert scan.status == "affected", f"order {order}: status {scan.status!r}"
    assert any("CVE-2026-9999" in text for _s, _k, text, _l in findings), f"order {order}"
    assert not any("(severity" in text for _s, _k, text, _l in findings), f"order {order}"
    assert "feed 2026-12-26" in findings[-1][2], f"order {order}"
    assert any("vulnerability feed timestamp is in the future" in gap for gap in gaps), (
        f"order {order}"
    )
    return (
        scan.status,
        scan.reason,
        tuple(findings),
        tuple(gaps),
        protection.status,
        protection.reason,
    )


def test_a_future_database_time_and_equal_rank_words_read_the_same() -> None:
    """Two more shapes in the same property: a clean scan whose database
    time is in the future cannot be placed newest over a real affected scan
    of its manifest, and at equal rank the severity word kept is the first
    in sorted order - High beside urgent - whatever the order."""
    specs = [
        (
            "affected",
            dict(
                manifest=MANIFEST_A,
                config=CONFIG_A,
                advisory="CVE-2026-9999",
                severity="Critical",
            ),
        ),
        (
            "futuredb",
            dict(
                manifest=MANIFEST_A,
                config=CONFIG_A,
                scanned="2026-12-27T12:00:00Z",
                built="2026-12-28T12:00:00Z",
                clean=True,
            ),
        ),
        (
            "high",
            dict(
                manifest=MANIFEST_B,
                config=CONFIG_B,
                advisory="CVE-2026-0001",
                severity="High",
                built="2026-12-26T23:30:00Z",
                link=None,
            ),
        ),
        (
            "urgent",
            dict(
                manifest=MANIFEST_B,
                config=CONFIG_B,
                advisory="CVE-2026-0001",
                severity="urgent",
                built="2026-12-26T23:30:00Z",
            ),
        ),
    ]
    names = [name for name, _spec in specs]
    kube_record, scan_obs = _scan_observations([_entry(**spec) for _name, spec in specs])
    groups = [scan_obs[i : i + 3] for i in range(0, len(scan_obs), 3)]
    first = None
    for order in permutations(names):
        signature = _checked_two(order, names, groups, kube_record)
        if first is None:
            first = signature
        else:
            assert signature == first, f"order {order} changed the verdict"


def _scan_observations(scans: list[dict]) -> tuple[SourceRecord, list[Observation]]:
    collector = ImageScanCollector(
        "https://scans.example.test/report.json",
        fetch=lambda *args, **kwargs: {"scans": scans},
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
                image_digest=f"registry.example.test/team/service@{INDEX}",
            )
        ],
    )
    return kube_record, collector.collect()
