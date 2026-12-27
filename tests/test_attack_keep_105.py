"""Attack tests for ticket 105's matching: verdicts that must split by digest, not blur."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from keep.inventory import build
from keep.model import (
    ImageScanReport,
    Kind,
    Observation,
    SourceRecord,
    SourceState,
    VulnerabilityMatch,
)

NOW = datetime(2026, 12, 27, 12, 0, tzinfo=UTC)
FEED_AT = NOW - timedelta(hours=3)
DIGEST_A = "sha256:" + "a" * 64
DIGEST_B = "sha256:" + "b" * 64
CVE = "CVE-2026-4242"


def _ok(name: str, items: list[Observation]) -> SourceRecord:
    return SourceRecord(
        name, SourceState.OK, last_attempt=NOW, last_success=NOW, observations=items
    )


def _wl(ref: str, name: str, digest: str | None, *, serial: str | None = None) -> Observation:
    # What the Kubernetes collector really gives: no vulnerability counts.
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


def _match(
    *,
    severity: str = "critical",
    fix: str | None = "2.0.1",
    advisory: str = CVE,
    package: str = "openssl",
) -> VulnerabilityMatch:
    return VulnerabilityMatch(advisory, package, "1.2.3", severity, fix, None)


def _scan(
    digest: str | None,
    matches: tuple[VulnerabilityMatch, ...] = (),
    *,
    scanned_at: datetime | None = NOW - timedelta(hours=1),
    feed_at: datetime | None = FEED_AT,
    image_digest: str | None = None,
) -> Observation:
    report = ImageScanReport(digest, "ok", scanned_at, feed_at, "grype", matches, None)
    return Observation(
        "ImageScan",
        digest or "scan",
        NOW,
        Kind.WORKLOAD,
        "scan",
        image_digest=image_digest if image_digest is not None else (digest or None),
        image_scan=report,
    )


def _build(*records: SourceRecord):
    return build(list(records), NOW)


def _named(view, name: str):
    found = [d for d in view.attention + view.unknown + view.healthy if d.name == name]
    assert len(found) == 1, [d.name for d in found]
    return found[0]


def _sees(device, advisory: str) -> bool:
    return any(advisory in finding.summary for finding in device.findings)


def test_two_affected_scans_do_not_drop_the_advisory() -> None:
    """Both reports say the package is affected. The wording of the fix may differ."""
    first = _scan(DIGEST_A, (_match(fix="1.2.3-1.el9"),))
    second = _scan(DIGEST_A, (_match(fix="1.2.3-1"),))
    device = _named(
        _build(
            _ok("Kubernetes", [_wl("w", "checkout", DIGEST_A)]),
            _ok("ImageScan", [first, second]),
        ),
        "checkout",
    )
    status = device.vulnerability_scan.status
    assert status == "affected" and _sees(device, CVE), (status, _sees(device, CVE))


def test_an_older_copy_does_not_hide_the_current_scan() -> None:
    """The same affected verdict, scanned again an hour ago. The old copy is listed first."""
    match = _match()
    old = _scan(
        DIGEST_A,
        (match,),
        scanned_at=NOW - timedelta(hours=30),
        feed_at=NOW - timedelta(hours=30),
    )
    current = _scan(DIGEST_A, (match,))
    device = _named(
        _build(
            _ok("Kubernetes", [_wl("w", "checkout", DIGEST_A)]),
            _ok("ImageScan", [old, current]),
        ),
        "checkout",
    )
    status = device.vulnerability_scan.status
    assert status == "affected" and _sees(device, CVE), (
        status,
        device.vulnerability_scan.reason,
        _sees(device, CVE),
    )


def test_a_scan_with_no_digest_does_not_call_the_image_clean() -> None:
    """The report names no digest. It must not clear the running image."""
    device = _named(
        _build(
            _ok("Kubernetes", [_wl("w", "checkout", DIGEST_A)]),
            _ok("ImageScan", [_scan("", (), image_digest=DIGEST_A)]),
        ),
        "checkout",
    )
    status = device.vulnerability_scan.status
    protection = device.protection.status
    assert status == "unknown" and protection == "unknown", (status, protection)


def test_a_scan_stored_for_one_digest_does_not_clear_another() -> None:
    """The scan observation is stored on image A. The report body names image B."""
    view = _build(
        _ok("Kubernetes", [_wl("a", "app", DIGEST_A), _wl("b", "other", DIGEST_B)]),
        _ok("ImageScan", [_scan(DIGEST_B, (), image_digest=DIGEST_A)]),
    )
    other = _named(view, "other")
    status = other.vulnerability_scan.status
    protection = other.protection.status
    assert status == "unknown" and protection == "unknown", (status, protection)


def test_a_second_image_on_the_same_workload_is_not_judged_by_the_first() -> None:
    """One workload reading joins another. Each image keeps its own verdict."""
    view = _build(
        _ok(
            "Kubernetes",
            [
                _wl("pod:app", "checkout", DIGEST_A, serial="pod-1"),
                _wl("pod:sidecar", "checkout", DIGEST_B, serial="pod-1"),
            ],
        ),
        _ok(
            "ImageScan",
            [
                _scan(DIGEST_A, ()),
                _scan(DIGEST_B, (_match(advisory="CVE-2026-9999", package="libssl"),)),
            ],
        ),
    )
    device = _named(view, "checkout")
    status = device.protection.status
    seen = _sees(device, "CVE-2026-9999")
    assert status == "unprotected" and seen, (status, seen)
