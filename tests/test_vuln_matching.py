"""Tests for keep#105: the scanner's verdict read as policy and protection."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from keep import web as keep_web
from keep.collectors.image_scan import ImageScanCollector
from keep.inventory import Severity, build
from keep.model import (
    ImageScanReport,
    Kind,
    Observation,
    SourceRecord,
    SourceState,
    VulnerabilityMatch,
)
from keep.runner import Runner
from keep.vuln_matching import vulnerability_valid_until
from test_image_scan_collector import _grype_entry
from test_web import HEADERS, client

NOW = datetime(2026, 12, 27, 12, 0, tzinfo=UTC)
FEED_AT = NOW - timedelta(hours=3)
DIGEST_A = "sha256:" + "a" * 64
DIGEST_B = "sha256:" + "b" * 64


def _ok(name: str, items: list[Observation]) -> SourceRecord:
    return SourceRecord(
        name, SourceState.OK, last_attempt=NOW, last_success=NOW, observations=items
    )


def _wl(
    ref: str, name: str, digest: str | None, *, online: bool = True, serial: str | None = None
) -> Observation:
    # What the Kubernetes collector really gives: no vulnerability counts.
    return Observation(
        source="Kubernetes",
        ref=ref,
        observed_at=NOW,
        kind=Kind.WORKLOAD,
        name=name,
        detail="app:v1",
        image_digest=digest,
        online=online,
        vulns_critical=None,
        vulns_other=None,
        serial=serial,
    )


def _m(
    adv: str, pkg: str, ver: str, sev: str, *, fix: str | None = None, link: str | None = None
) -> VulnerabilityMatch:
    return VulnerabilityMatch(adv, pkg, ver, sev, fix, link)


def _scan(
    digest: str | None,
    *,
    status: str = "ok",
    matches: tuple[VulnerabilityMatch, ...] = (),
    scanned_at: datetime | None = NOW - timedelta(hours=1),
    feed_at: datetime | None = FEED_AT,
    reason: str | None = None,
) -> Observation:
    report = ImageScanReport(digest, status, scanned_at, feed_at, "grype", matches, reason)
    return Observation(
        "ImageScan", digest, NOW, Kind.WORKLOAD, digest, image_digest=digest, image_scan=report
    )


def _scanned_by_collector(*entries: dict) -> SourceRecord:
    """The scan record as production makes it: the real collector reads the
    scanner's own document, and its observations become the source's."""
    document = {"scans": list(entries)}
    collector = ImageScanCollector(
        "https://scanner.example.test/reports.json", fetch=lambda *_a, **_k: document
    )
    return _ok("ImageScan", collector.collect())


def _freeze(monkeypatch: pytest.MonkeyPatch, moment: datetime) -> None:
    class _Frozen(datetime):
        @classmethod
        def now(cls, tz=None):
            return moment if tz is None else moment.astimezone(tz)

    monkeypatch.setattr(keep_web, "datetime", _Frozen)


def test_a_backported_package_draws_no_row_and_an_affected_one_names_the_advisory() -> None:
    """Box 1, through the real collector: the scanner reads the
    distribution's own data, so a package fixed in the distro build the
    image carries draws no row at all - Keep invents none, and the image is
    protected - while a genuinely affected version draws one row carrying
    the advisory, its severity, the fixed version, a link and the feed's
    date."""
    backported = _grype_entry(digest=DIGEST_A, matches=[])
    row = {
        "vulnerability": {
            "id": "CVE-2026-1111",
            "dataSource": "https://security.example.test/vuln/CVE-2026-1111",
            "severity": "Critical",
            "urls": [],
            "cvss": [],
            "fix": {"versions": ["3.0.7-16.el9_2"], "state": "fixed"},
            "advisories": [],
        },
        "matchDetails": [{"type": "exact-direct-match", "matcher": "dpkg-matcher"}],
        "artifact": {
            "name": "openssl",
            "version": "3.0.7-15.el9_2",
            "type": "deb",
            "purl": "pkg:rpm/openssl@3.0.7-15.el9_2",
        },
    }
    affected = _grype_entry(digest=DIGEST_B, matches=[row])
    view = build(
        [
            _ok(
                "Kubernetes", [_wl("w1", "patched-svc", DIGEST_A), _wl("w2", "vuln-svc", DIGEST_B)]
            ),
            _scanned_by_collector(backported, affected),
        ],
        NOW,
    )
    devs = {d.name: d for d in view.attention + view.healthy + view.unknown}
    assert devs["patched-svc"].findings == []
    assert devs["patched-svc"].protection.status == "protected"
    assert devs["patched-svc"].vulnerability_scan is not None
    assert devs["patched-svc"].vulnerability_scan.status == "clean"

    f = devs["vuln-svc"].findings[0]
    assert f.severity is Severity.CRITICAL and f.kind == "vulnerability"
    for token in (
        "CVE-2026-1111",
        "openssl 3.0.7-15.el9_2",
        "fix 3.0.7-16.el9_2",
        "feed 2026-12-27",
    ):
        assert token in f.summary, f.summary
    (match,) = devs["vuln-svc"].vulnerability_scan.matches
    assert match.link == "https://security.example.test/vuln/CVE-2026-1111"
    assert match.severity == "critical"
    assert devs["vuln-svc"].protection.status == "unprotected"


def test_two_replicas_reuse_one_digest_scan_and_replacement_loses_verdict() -> None:
    """Box 2: two replicas sharing a digest reuse one scan; replacement digest loses verdict."""
    same = build(
        [
            _ok("Kubernetes", [_wl("p1", "api-1", DIGEST_A), _wl("p2", "api-2", DIGEST_A)]),
            _ok("ImageScan", [_scan(DIGEST_A)]),
        ],
        NOW,
    )
    assert len(same.healthy) == 2
    assert all(d.protection.status == "protected" for d in same.healthy)
    assert same.healthy[0].vulnerability_scan is same.healthy[1].vulnerability_scan

    replaced = build(
        [
            _ok("Kubernetes", [_wl("p1", "api-1", DIGEST_B), _wl("p2", "api-2", DIGEST_A)]),
            _ok("ImageScan", [_scan(DIGEST_A)]),
        ],
        NOW,
    )
    devs = {d.name: d for d in replaced.healthy + replaced.unknown}
    assert devs["api-2"].protection.status == "protected"
    assert devs["api-1"] in replaced.unknown
    assert devs["api-1"].protection.status == "unknown"


@pytest.mark.parametrize(
    ("records", "expected"),
    [
        (
            [_ok("Kubernetes", [_wl("w", "no-digest", None)]), _ok("ImageScan", [_scan(DIGEST_A)])],
            "unknown",
        ),
        (
            [
                _ok("Kubernetes", [_wl("w", "future", DIGEST_A)]),
                _ok("ImageScan", [_scan(DIGEST_A, feed_at=NOW + timedelta(hours=1))]),
            ],
            "unknown",
        ),
        (
            [
                _ok("Kubernetes", [_wl("w", "old-feed", DIGEST_A)]),
                _ok("ImageScan", [_scan(DIGEST_A, feed_at=NOW - timedelta(hours=30))]),
            ],
            "stale",
        ),
        (
            [
                _ok("Kubernetes", [_wl("w", "bad-src", DIGEST_A)]),
                SourceRecord(
                    "ImageScan",
                    SourceState.FAILED,
                    reason="timeout",
                    observations=[_scan(DIGEST_A)],
                ),
            ],
            "stale",
        ),
    ],
)
def test_an_unreadable_or_untimely_scan_fails_closed(
    records: list[SourceRecord], expected: str
) -> None:
    """Box 2: fail closed on a missing digest, or a scan/feed time that is
    absent, from the future, or too old - and when the source itself failed,
    the last good batch stays but reads as stale."""
    view = build(records, NOW)
    assert len(view.unknown) == 1
    assert view.unknown[0].protection.status == expected


def test_protection_on_both_surfaces_and_lost_when_unready_stale_or_affected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Box 3: clean current scan + ready instance => protected on API & HTML;
    unready instance, aged evidence, or a match removes protected on both."""
    clean = [
        _ok("Kubernetes", [_wl("w1", "checkout-api", DIGEST_A, online=True)]),
        _ok("ImageScan", [_scan(DIGEST_A)]),
    ]
    # The evidence runs out when the feed turns one day old, not before.
    assert vulnerability_valid_until(clean, NOW) == NOW + timedelta(hours=21)

    _freeze(monkeypatch, NOW)
    app = client(clean)
    api_ok = app.get("/api/v1/devices", headers=HEADERS).json()["devices"][0]
    html_ok = app.get("/", headers=HEADERS).text
    assert api_ok["status"] == "healthy"
    assert api_ok["protection"]["status"] == "protected"
    assert api_ok["vulnerability_scan"]["status"] == "clean"
    assert "Protection: protected" in html_ok and "Image scan: clean" in html_ok

    unready = build(
        [
            _ok("Kubernetes", [_wl("w1", "checkout-api", DIGEST_A, online=False)]),
            _ok("ImageScan", [_scan(DIGEST_A)]),
        ],
        NOW,
    )
    assert unready.attention[0].protection.status == "unprotected"

    # Aged evidence expires the verdict on BOTH API and HTML page: past the
    # one-day age of the scan, nothing fresh stands under it any more.
    _freeze(monkeypatch, NOW + timedelta(hours=25))
    api_exp = app.get("/api/v1/devices", headers=HEADERS).json()["devices"][0]
    html_exp = app.get("/", headers=HEADERS).text
    assert api_exp["status"] == "unknown" and api_exp["protection"]["status"] == "stale"
    assert "Protection: protected" not in html_exp and "Protection: stale" in html_exp

    # A critical match removes protected on BOTH API and HTML page.
    _freeze(monkeypatch, NOW)
    crit = _m("CVE-2026-9999", "libssl", "3.0.1", "critical", fix="3.0.2")
    crit_app = client(
        [
            _ok("Kubernetes", [_wl("w1", "checkout-api", DIGEST_A)]),
            _ok("ImageScan", [_scan(DIGEST_A, matches=(crit,))]),
        ]
    )
    api_crit = crit_app.get("/api/v1/devices", headers=HEADERS).json()["devices"][0]
    html_crit = crit_app.get("/", headers=HEADERS).text
    assert api_crit["status"] == "attention" and api_crit["protection"]["status"] == "unprotected"
    assert api_crit["vulnerability_scan"]["matches"][0]["advisory"] == "CVE-2026-9999"
    assert api_crit["vulnerability_scan"]["matches"][0]["fixed_version"] == "3.0.2"
    assert "Protection: protected" not in html_crit
    assert "Protection: unprotected" in html_crit and "CVE-2026-9999" in html_crit


def test_runner_snapshot_round_trips_image_scan(tmp_path: Path) -> None:
    """Cached snapshots preserve ImageScanReport and VulnerabilityMatch fields."""
    cache = tmp_path / "snapshot.json"
    match = _m("CVE-2026-1234", "zlib", "1.2.11", "high", fix="1.2.13")

    class _Collector:
        name = "ImageScan"

        def missing(self):
            return []

        def collect(self):
            return [_scan(DIGEST_A, matches=(match,))]

    Runner([_Collector()], 60.0, cache_path=cache).collect_once()  # type: ignore[list-item]
    records, _ = Runner([_Collector()], 60.0, cache_path=cache).snapshot()  # type: ignore[list-item]
    scan = records[0].observations[0].image_scan
    assert scan is not None and scan.digest == DIGEST_A and scan.scanner == "grype"
    assert len(scan.matches) == 1 and scan.matches[0].advisory == "CVE-2026-1234"
    assert scan.matches[0].fixed_version == "1.2.13"


def test_a_workload_digest_with_a_repository_in_front_names_the_same_image() -> None:
    """A workload can name an image with its repository in front of the
    digest; what follows the last @ is the digest itself, so the scan stored
    under the bare digest speaks for that image, and its advisory stands."""
    prefixed = "registry.example.com/team/app@" + DIGEST_A
    view = build(
        [
            _ok("Kubernetes", [_wl("w", "checkout", prefixed)]),
            _ok(
                "ImageScan",
                [_scan(DIGEST_A, matches=(_m("CVE-2026-0101", "libssl", "3.0.1", "critical"),))],
            ),
        ],
        NOW,
    )
    (device,) = [d for d in view.attention if d.name == "checkout"]
    assert any("CVE-2026-0101" in f.summary for f in device.findings)
    assert device.protection.status == "unprotected"


def test_a_time_without_a_zone_is_refused_and_never_crashes() -> None:
    """A scan whose timestamp has no zone cannot be compared with the day:
    that one scan is unknown with that reason, and the build itself stands."""
    view = build(
        [
            _ok("Kubernetes", [_wl("w", "checkout", DIGEST_A)]),
            _ok(
                "ImageScan",
                [_scan(DIGEST_A, scanned_at=datetime(2026, 12, 27, 11, 0))],
            ),
        ],
        NOW,
    )
    (device,) = view.unknown + view.attention
    assert device.protection.status != "protected"
    assert device.vulnerability_scan.reason == "image scan timestamp has no zone"


def test_an_unrecognized_severity_word_is_high_and_is_named() -> None:
    """A word the scanner wrote that the four names do not cover is high,
    never low; the scanner's own word for a nobody-acts-on risk ranks low;
    the finding text carries the word the scanner wrote either way."""
    words = (
        ("Negligible", Severity.LOW),
        ("Unknown", Severity.HIGH),
        ("spicy", Severity.HIGH),
    )
    for word, level in words:
        view = build(
            [
                _ok("Kubernetes", [_wl("w", "checkout", DIGEST_A)]),
                _ok(
                    "ImageScan",
                    [
                        _scan(
                            DIGEST_A,
                            matches=(_m("CVE-2026-0303", "openssl", "1.2.3", word),),
                        )
                    ],
                ),
            ],
            NOW,
        )
        (device,) = [d for d in view.attention if d.name == "checkout"]
        (finding,) = device.findings
        assert finding.severity is level, (word, finding.severity)
        assert f"(severity {word.lower()})" in finding.summary, (word, finding.summary)


def test_a_joined_workload_with_one_digest_missing_is_unknown() -> None:
    """One image of a joined workload carries no digest. The image that
    named one cannot speak for it: the workload is unknown, not protected."""
    view = build(
        [
            _ok(
                "Kubernetes",
                [
                    _wl("pod:app", "checkout", DIGEST_A, serial="TEST-POD-0001"),
                    _wl("pod:init", "checkout", None, serial="TEST-POD-0001"),
                ],
            ),
            _ok("ImageScan", [_scan(DIGEST_A)]),
        ],
        NOW,
    )
    (device,) = [d for d in view.unknown if d.name == "checkout"]
    assert device.protection.status == "unknown", device.protection.status


def test_a_clean_current_scan_leaves_no_count_gaps() -> None:
    """The collector reports no vulnerability counts for a workload; a clean,
    current scan is the evidence, so the two missing-count gaps are no gap.
    Without such a scan they stay, and the device is unknown."""
    scanned = build(
        [
            _ok("Kubernetes", [_wl("w", "checkout", DIGEST_A)]),
            _ok("ImageScan", [_scan(DIGEST_A)]),
        ],
        NOW,
    )
    (device,) = scanned.healthy
    assert device.protection.status == "protected"
    assert not device.findings
    assert not any("did not report" in gap for gap in device.gaps)

    bare = build([_ok("Kubernetes", [_wl("w", "checkout", DIGEST_A)])], NOW)
    (uncounted,) = bare.unknown
    assert any("did not report critical vulnerabilities" in gap for gap in uncounted.gaps)


def test_severity_is_uniform_on_every_surface(monkeypatch: pytest.MonkeyPatch) -> None:
    """The scanner's word is made uniform where the scan is read, so the read
    API, the page and the digest all count the same word the same way."""
    records = [
        _ok("Kubernetes", [_wl("w", "checkout", DIGEST_A)]),
        _ok(
            "ImageScan",
            [_scan(DIGEST_A, matches=(_m("CVE-2026-0404", "openssl", "1.2.3", "Critical"),))],
        ),
    ]
    _freeze(monkeypatch, NOW)
    payload = client(records).get("/api/v1/devices", headers=HEADERS).json()["devices"][0]
    assert payload["worst"] == "critical"
    assert payload["vulnerability_scan"]["matches"][0]["severity"] == "critical"
