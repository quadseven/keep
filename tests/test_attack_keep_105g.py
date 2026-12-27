"""Attack tests for ticket 105, round 6: one scan under several digests.

Every report comes from ``fixture_image_scan_report.REPORT`` (the scanner's
own golden shape at tag v0.124.0), with made-up names and digests. The red
tests each pin one fault burn-go-1 found in the round-5 code: a newer clean
scan of another platform must not hide an affected one, findings must be
counted from the merged rows so every surface agrees, a database that does
not prove itself valid cannot stand under a row, and a fix word is read
from stripped text, every branch named once in a fixed order. The held
tests keep checks the mends must not break.
"""

from __future__ import annotations

import json
import re
from copy import deepcopy
from datetime import UTC, datetime

import pytest

from fixture_image_scan_report import REPORT
from keep import digest as digest_module
from keep import web as keep_web
from keep.collectors.image_scan import ImageScanCollector
from keep.inventory import Severity, build
from keep.model import Kind, Observation, SourceRecord, SourceState
from test_web import HEADERS, client

NOW = datetime(2026, 12, 27, 12, 0, tzinfo=UTC)
MANIFEST_A = "sha256:" + "1" * 64
CONFIG_A = "sha256:" + "2" * 64
MANIFEST_B = "sha256:" + "3" * 64
CONFIG_B = "sha256:" + "4" * 64
INDEX = "sha256:" + "a" * 64
CVE = "CVE-2026-1001"


def _entry(
    *,
    manifest: str = MANIFEST_A,
    image_id: str = CONFIG_A,
    repo: str = INDEX,
    timestamp: str = "2026-12-27T08:00:00Z",
    built: str = "2026-12-27T02:30:00Z",
    matches: list[dict] | None = None,
) -> dict:
    entry = deepcopy(REPORT)
    target = entry["source"]["target"]
    target["manifestDigest"] = manifest
    target["imageID"] = image_id
    target["repoDigests"] = ["registry.example.test/team/service@" + repo]
    entry["descriptor"]["timestamp"] = timestamp
    entry["descriptor"]["db"]["status"]["built"] = built
    if matches is not None:
        entry["matches"] = matches
    return entry


def _collect(*entries: dict) -> list[Observation]:
    document = {"scans": list(entries)}
    return ImageScanCollector(
        "https://scanner.example.test/reports.json",
        fetch=lambda *_a, **_k: document,
    ).collect()


def _obs_for(observations: list[Observation], digest: str) -> Observation:
    found = [o for o in observations if o.image_digest == digest]
    assert len(found) == 1, [o.image_digest for o in found]
    return found[0]


def _ok(name: str, items: list[Observation], *, at: datetime = NOW) -> SourceRecord:
    return SourceRecord(name, SourceState.OK, last_attempt=at, last_success=at, observations=items)


def _wl(
    ref: str,
    digest: str,
    *,
    name: str = "checkout",
    serial: str | None = None,
) -> Observation:
    return Observation(
        source="Kubernetes",
        ref=ref,
        observed_at=NOW,
        kind=Kind.WORKLOAD,
        name=name,
        detail="app:v1",
        image_digest=digest,
        online=True,
        vulns_critical=None,
        vulns_other=None,
        serial=serial,
    )


def _device(view, name: str = "checkout"):
    found = [d for d in view.attention + view.unknown + view.healthy if d.name == name]
    assert len(found) == 1, [d.name for d in found]
    return found[0]


def _freeze(monkeypatch: pytest.MonkeyPatch, moment: datetime) -> None:
    class _Frozen(datetime):
        @classmethod
        def now(cls, tz=None):
            return moment if tz is None else moment.astimezone(tz)

    monkeypatch.setattr(keep_web, "datetime", _Frozen)


def _critical_counts(
    records: list[SourceRecord], monkeypatch: pytest.MonkeyPatch
) -> tuple[int, int, int, int]:
    """Critical vulnerability findings as the page, the read API's findings,
    the read API's scan matches and the daily digest each count them."""
    _freeze(monkeypatch, NOW)
    app = client(records)
    device = next(
        d
        for d in app.get("/api/v1/devices", headers=HEADERS).json()["devices"]
        if d["name"] == "checkout"
    )
    api_findings = sum(
        1
        for f in device["findings"]
        if f["kind"] == "vulnerability" and f["severity"] == "critical"
    )
    api_matches = sum(
        1 for m in device["vulnerability_scan"]["matches"] if m["severity"] == "critical"
    )
    html = app.get("/", headers=HEADERS).text
    page = html.count('<span class="pill critical">')
    _observed, names, _confirmed = digest_module._confirmed_findings(records, NOW, None)
    key = next(id_ for id_, name in names.items() if name == "checkout")
    representative = _observed.get((key, "vulnerability"))
    if representative is None or representative.severity is not Severity.CRITICAL:
        digest = 0
    else:
        extra = re.search(r"; (\d+) more critical finding", representative.summary)
        digest = 1 + int(extra.group(1)) if extra else 1
    return page, api_findings, api_matches, digest


def test_a_newer_clean_scan_of_another_platform_does_not_hide_the_affected_one() -> None:
    """Two platform scans share the index digest in repoDigests but not their
    manifest or config digests. The old scan is affected (critical); the new
    scan is clean. A workload naming the index digest - what the cluster
    reports for a multi-platform image - must still be called affected: the
    newest scan per manifest speaks, and the worst of those verdicts is the
    index digest's."""
    affected = _entry(
        manifest=MANIFEST_A,
        image_id=CONFIG_A,
        repo=INDEX,
        timestamp="2026-12-27T06:00:00Z",
        built="2026-12-27T01:00:00Z",
    )
    clean = _entry(
        manifest=MANIFEST_B,
        image_id=CONFIG_B,
        repo=INDEX,
        timestamp="2026-12-27T10:00:00Z",
        built="2026-12-27T02:30:00Z",
        matches=[],
    )
    scans = _collect(affected, clean)
    assert _obs_for(scans, MANIFEST_A).image_scan.digests == (
        MANIFEST_A,
        CONFIG_A,
        INDEX,
    )
    assert _obs_for(scans, MANIFEST_B).image_scan.digests == (
        MANIFEST_B,
        CONFIG_B,
        INDEX,
    )
    view = build([_ok("Kubernetes", [_wl("pod:app", INDEX)]), _ok("ImageScan", scans)], NOW)
    device = _device(view)
    assert device.vulnerability_scan is not None
    assert device.vulnerability_scan.status == "affected", (
        device.vulnerability_scan.status,
        device.vulnerability_scan.reason,
    )
    assert device.protection.status != "protected", device.protection.status
    assert any(CVE in finding.summary for finding in device.findings), [
        finding.summary for finding in device.findings
    ]


def test_two_scans_sharing_the_index_digest_with_one_advisory_keep_counts_equal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Two scans share the index alias but have different manifests/configs
    and suggest different fixes for the same advisory. A workload naming the
    old manifest and the shared index reads both scans: page, read API
    findings, read API matches and the daily digest must count the advisory
    the same number of times, and every named fix must stand."""
    old = _entry(
        manifest=MANIFEST_A,
        image_id=CONFIG_A,
        repo=INDEX,
        timestamp="2026-12-27T06:00:00Z",
        built="2026-12-27T01:00:00Z",
    )
    new = _entry(
        manifest=MANIFEST_B,
        image_id=CONFIG_B,
        repo=INDEX,
        timestamp="2026-12-27T10:00:00Z",
        built="2026-12-27T02:30:00Z",
    )
    new["matches"][0]["matchDetails"][0]["fix"]["suggestedVersion"] = "3.2.0"
    new["matches"][0]["vulnerability"]["fix"]["versions"] = ["2.0.1", "3.2.0"]
    scans = _collect(old, new)
    records = [
        _ok(
            "Kubernetes",
            [
                _wl("pod:app", MANIFEST_A, serial="TEST-POD-0001"),
                _wl("pod:proxy", INDEX, serial="TEST-POD-0001"),
            ],
        ),
        _ok("ImageScan", scans),
    ]
    device = _device(build(records, NOW))
    assert device.vulnerability_scan is not None
    assert device.vulnerability_scan.status == "affected"
    fix = device.vulnerability_scan.matches[0].fixed_version
    assert fix is not None and "3.1.0" in fix and "3.2.0" in fix, fix
    page, api_findings, api_matches, digest = _critical_counts(records, monkeypatch)
    assert page == api_findings == api_matches == digest, (
        page,
        api_findings,
        api_matches,
        digest,
    )


def test_a_workload_naming_two_digests_of_one_scan_counts_once_on_every_surface(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """One scan carries the manifest, config and repository digest; a pod's
    two containers name its manifest and repository digest. The two critical
    advisories on the one scan count twice - never four times - on the page,
    the read API's findings and matches, and the daily digest. Held: the
    counts agree."""
    entry = _entry()
    second = deepcopy(entry["matches"][0])
    second["vulnerability"]["id"] = "CVE-2026-1002"
    entry["matches"].append(second)
    scans = _collect(entry)
    records = [
        _ok(
            "Kubernetes",
            [
                _wl("pod:app", MANIFEST_A, serial="TEST-POD-0001"),
                _wl("pod:proxy", INDEX, serial="TEST-POD-0001"),
            ],
        ),
        _ok("ImageScan", scans),
    ]
    device = _device(build(records, NOW))
    assert device.vulnerability_scan is not None
    page, api_findings, api_matches, digest = _critical_counts(records, monkeypatch)
    assert (page, api_findings, api_matches, digest) == (2, 2, 2, 2)


def test_two_scans_sharing_only_the_index_digest_keep_their_own_manifest_verdicts() -> None:
    """The two platform scans have disjoint manifests/configs and share only
    the index digest. A workload naming a manifest digest still reads that
    platform's own scan: the old manifest is affected, the new one clean and
    protected. Held: the newest-per-manifest split does not blur the
    manifests themselves."""
    affected = _entry(manifest=MANIFEST_A, image_id=CONFIG_A, repo=INDEX)
    clean = _entry(manifest=MANIFEST_B, image_id=CONFIG_B, repo=INDEX, matches=[])
    scans = _collect(affected, clean)
    assert set(_obs_for(scans, MANIFEST_A).image_scan.digests) & set(
        _obs_for(scans, MANIFEST_B).image_scan.digests
    ) == {INDEX}
    old_manifest = _device(
        build([_ok("Kubernetes", [_wl("pod:old", MANIFEST_A)]), _ok("ImageScan", scans)], NOW)
    )
    assert old_manifest.vulnerability_scan.status == "affected"
    assert any(CVE in finding.summary for finding in old_manifest.findings)
    new_manifest = _device(
        build([_ok("Kubernetes", [_wl("pod:new", MANIFEST_B)]), _ok("ImageScan", scans)], NOW)
    )
    assert new_manifest.vulnerability_scan.status == "clean"
    assert new_manifest.protection.status == "protected"


def test_a_snapshot_from_before_the_digest_set_loads_and_still_attests(tmp_path) -> None:
    """A version before one scan carried every digest stored the report
    without a digests key, keyed only by its own digest. The new Runner loads
    that state, keeps the report, and the stored digest still finds the scan.
    Held: it loads and attests."""
    old_snapshot = {
        "version": 1,
        "sources": {
            "ImageScan": {
                "last_success": NOW.isoformat(),
                "observations": [
                    {
                        "source": "ImageScan",
                        "ref": MANIFEST_A,
                        "observed_at": NOW.isoformat(),
                        "kind": "workload",
                        "name": MANIFEST_A,
                        "detail": None,
                        "serial": None,
                        "machine_id": None,
                        "macs": [],
                        "online": None,
                        "image_digest": MANIFEST_A,
                        "image_scan": {
                            "digest": MANIFEST_A,
                            "status": "ok",
                            "scanned_at": "2026-12-27T11:00:00+00:00",
                            "feed_updated_at": "2026-12-27T09:00:00+00:00",
                            "scanner": "grype",
                            "matches": [
                                {
                                    "advisory": CVE,
                                    "package": "openssl",
                                    "installed": "1.2.3",
                                    "severity": "Critical",
                                    "fixed_version": "2.0.1",
                                    "link": None,
                                }
                            ],
                            "reason": None,
                        },
                    }
                ],
            },
            "Kubernetes": {
                "last_success": NOW.isoformat(),
                "observations": [
                    {
                        "source": "Kubernetes",
                        "ref": "pod:app",
                        "observed_at": NOW.isoformat(),
                        "kind": "workload",
                        "name": "checkout",
                        "detail": "app:v1",
                        "serial": None,
                        "machine_id": None,
                        "macs": [],
                        "online": True,
                        "vulns_critical": None,
                        "vulns_other": None,
                        "image_digest": MANIFEST_A,
                    }
                ],
            },
        },
    }
    cache = tmp_path / "snapshot.json"
    cache.write_text(json.dumps(old_snapshot), encoding="utf-8")

    class _Collector:
        def __init__(self, name: str):
            self.name = name

        def missing(self):
            return []

        def collect(self):
            return []

    from keep.runner import Runner

    runner = Runner([_Collector("ImageScan"), _Collector("Kubernetes")], 60.0, cache_path=cache)
    records, _ = runner.snapshot()
    scan_record = next(record for record in records if record.name == "ImageScan")
    report = scan_record.observations[0].image_scan
    assert report is not None
    assert report.digest == MANIFEST_A and report.matches[0].advisory == CVE
    assert report.digests == ()
    for record in records:
        record.state = SourceState.OK
        record.last_attempt = NOW
    device = _device(build(records, NOW))
    assert device.vulnerability_scan is not None
    assert device.vulnerability_scan.status == "affected"
    assert any(CVE in finding.summary for finding in device.findings)


_MISSING = object()


@pytest.mark.parametrize(
    "valid",
    [_MISSING, "false", 1, []],
    ids=["missing", "string-false", "one", "list"],
)
def test_a_database_validity_that_is_not_true_is_unknown(valid: object) -> None:
    """The scanner's status always writes a boolean ``valid``; only true can
    stand under a row. A status with valid missing, a string, a number or a
    list must leave the scan unknown, never ok."""
    entry = _entry()
    if valid is _MISSING:
        del entry["descriptor"]["db"]["status"]["valid"]
    else:
        entry["descriptor"]["db"]["status"]["valid"] = valid
    report = _obs_for(_collect(entry), MANIFEST_A).image_scan
    assert report is not None
    assert report.status == "unknown", (valid, report.status, report.reason)
    assert report.reason


def test_a_blank_suggested_version_does_not_become_the_fix() -> None:
    """Whitespace is not a fixed version. With the scanner's suggestion blank,
    the reader must fall back to every fixed branch it published, not publish
    three spaces as the fix on page, API and digest."""
    entry = _entry()
    entry["matches"][0]["matchDetails"][0]["fix"]["suggestedVersion"] = "   "
    report = _obs_for(_collect(entry), MANIFEST_A).image_scan
    assert report is not None
    (match,) = report.matches
    assert match.fixed_version == "2.0.1 or 3.1.0", repr(match.fixed_version)


def test_conflicting_suggested_versions_do_not_depend_on_match_detail_order() -> None:
    """Two matchDetails of one row suggest different fixed versions. Naming
    only the first makes the published fix depend on the list's order; every
    suggestion must be named, the same either way."""

    def with_details(first: str, second: str) -> dict:
        entry = _entry()
        entry["matches"][0]["matchDetails"] = [
            {
                "type": "exact-direct-match",
                "matcher": "dpkg-matcher",
                "searchedBy": {},
                "found": {},
                "fix": {"suggestedVersion": first},
            },
            {
                "type": "exact-direct-match",
                "matcher": "dpkg-matcher",
                "searchedBy": {},
                "found": {},
                "fix": {"suggestedVersion": second},
            },
        ]
        return entry

    first_order = _obs_for(_collect(with_details("3.1.0", "2.0.1")), MANIFEST_A).image_scan
    second_order = _obs_for(_collect(with_details("2.0.1", "3.1.0")), MANIFEST_A).image_scan
    assert first_order is not None and second_order is not None
    first_fix = first_order.matches[0].fixed_version
    second_fix = second_order.matches[0].fixed_version
    assert first_fix == second_fix, (first_fix, second_fix)
    assert first_fix is not None
    assert "2.0.1" in first_fix and "3.1.0" in first_fix, first_fix
