"""Keep's nouns. An unknown value is None, never zero."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum


class SourceError(Exception):
    """A source could not be read. The reason is safe to display and log.

    ``uncertain`` says whether the request may have reached the peer before the
    failure: false only when the peer is known not to have taken it (refused
    before the send, no connection, a failed TLS handshake, a 3xx or 4xx answer
    other than 408). Readers classify by reason text; delivery paths may use
    the field to decide whether a retry can resend.
    """

    def __init__(self, reason: str, *, uncertain: bool = False):
        super().__init__(reason)
        self.reason = reason
        self.uncertain = uncertain


class SourceState(Enum):
    PENDING = "pending"
    OK = "ok"
    FAILED = "failed"
    NOT_CONFIGURED = "not configured"


class Kind(Enum):
    COMPUTER = "computer"
    NETWORK_DEVICE = "network device"
    CLIENT = "network client"
    WORKLOAD = "workload"


@dataclass(frozen=True)
class ProtectionReport:
    """Dated endpoint protection evidence reported by a source."""

    source_kind: str
    provider: str | None = None
    realtime_enabled: bool | None = None
    definitions_current: bool | None = None
    assessed_at: datetime | None = None
    last_scan_at: datetime | None = None
    scan_mode: str | None = None
    installed: bool | None = None


@dataclass(frozen=True)
class SupportReport:
    """Dated operating system support lifecycle evidence."""

    edition: str | None = None
    release: str | None = None
    end_of_support_on: str | None = None
    published_on: str | None = None
    source: str | None = None
    link: str | None = None


@dataclass(frozen=True)
class StoragePoolReading:
    """One storage pool health reading from a read-only appliance report."""

    name: str
    state: str
    detail: str | None = None


@dataclass(frozen=True)
class ApplianceReport:
    """Dated read-only status evidence for a router or storage appliance."""

    role: str
    reported_at: datetime | None = None
    expires_at: datetime | None = None
    firmware_current: str | None = None
    firmware_target: str | None = None
    pools: tuple[StoragePoolReading, ...] = ()


@dataclass(frozen=True)
class ConnectorBuildReport:
    """Installed connector build evidence from a management inventory report.

    Only ``installed_build`` can ever satisfy a release floor. The controller
    release and the latest downloadable build are carried for display and must
    never be used in the comparison.
    """

    product: str
    enrollment_ref: str | None = None
    installed_build: str | None = None
    controller_release: str | None = None
    latest_downloadable_build: str | None = None
    reported_at: datetime | None = None


@dataclass(frozen=True)
class VulnerabilityMatch:
    """One affected-package row as the scanner reports it (#4/#105)."""

    advisory: str
    package: str
    installed: str
    severity: str
    fixed_version: str | None = None
    link: str | None = None


@dataclass(frozen=True)
class ImageScanReport:
    """Digest-keyed image vulnerability scan report (#105)."""

    digest: str | None
    status: str  # "ok", or "unknown" when the scan itself cannot be read
    scanned_at: datetime | None = None
    feed_updated_at: datetime | None = None
    scanner: str | None = None
    matches: tuple[VulnerabilityMatch, ...] = ()
    reason: str | None = None
    # Every digest the scan speaks for - the manifest, the image config and
    # the repository digest - first is the one `digest` names.
    digests: tuple[str, ...] = ()


@dataclass(frozen=True)
class Observation:
    """One reading of one device from one source at one time."""

    source: str
    ref: str
    observed_at: datetime
    kind: Kind
    name: str
    detail: str | None = None
    serial: str | None = None
    machine_id: str | None = None
    macs: tuple[str, ...] = ()
    online: bool | None = None
    last_seen: datetime | None = None
    updates_critical: int | None = None
    updates_other: int | None = None
    vulns_critical: int | None = None
    vulns_other: int | None = None
    reboot_required: bool | None = None
    firmware_pending: bool | None = None
    firmware_target: str | None = None
    # Workload evidence. The digest is the immutable image identity; the
    # parent names what runs the workload. None when a source reports neither.
    image_digest: str | None = None
    parent_ref: str | None = None
    parent_name: str | None = None
    link: str | None = None
    os_family: str | None = None
    os_edition: str | None = None
    os_release: str | None = None
    protection: ProtectionReport | None = None
    support: SupportReport | None = None
    # Installed connector build report from the management inventory.
    connector: ConnectorBuildReport | None = None
    appliance: ApplianceReport | None = None
    image_scan: ImageScanReport | None = None


@dataclass(frozen=True)
class UpdateEpisode:
    """Elapsed confirmed time through the last positive poll, including partial days."""

    target: str | None
    seconds: float
    confirmed_at: datetime


@dataclass
class SourceRecord:
    """What Keep knows about a source right now."""

    name: str
    state: SourceState = SourceState.PENDING
    reason: str | None = None
    last_attempt: datetime | None = None
    last_success: datetime | None = None
    observations: list[Observation] = field(default_factory=list)
    episodes: dict[tuple[str, str], UpdateEpisode] = field(default_factory=dict)


@dataclass(frozen=True)
class SourceFailure:
    """One failed read. A later success does not remove it."""

    source: str
    at: datetime
    reason: str
