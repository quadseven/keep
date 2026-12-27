"""The HTTP surface. Read-only, and refused unless the gate says otherwise."""

from __future__ import annotations

import logging
import math
import os
import sqlite3
import threading
from datetime import UTC, datetime
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from starlette.middleware.gzip import GZipMiddleware
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from keep import api, connectors, security
from keep.appliances import appliance_valid_until
from keep.collectors import Collector
from keep.collectors.action1 import Action1Collector
from keep.collectors.appliance import ApplianceReportCollector
from keep.collectors.beszel import BeszelCollector
from keep.collectors.connector import ConnectorInventoryCollector
from keep.collectors.image_scan import ImageScanCollector
from keep.collectors.kubernetes import KubernetesCollector
from keep.collectors.protection import LocalProtectionCollector
from keep.collectors.proxmox import ProxmoxCollector
from keep.collectors.tailscale import TailscaleCollector
from keep.collectors.unifi import UnifiCollector
from keep.identity import DEFAULT_WHOIS_CACHE_TTL_SECONDS, Gate, localapi_whois
from keep.inventory import View, build, relative_age_valid_until
from keep.links import Destinations
from keep.model import SourceFailure, SourceRecord
from keep.page import inventory_page, locked_page, security_page
from keep.protection import OsLifecycleCatalog, protection_valid_until
from keep.runner import Runner
from keep.storage import ReadingStore
from keep.vuln_matching import vulnerability_valid_until

log = logging.getLogger("keep.web")
DEFAULT_INTERVAL_SECONDS = 900.0
SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
}
_SECURITY_HEADER_PAIRS = tuple(
    (name.lower().encode("latin-1"), value.encode("latin-1"))
    for name, value in SECURITY_HEADERS.items()
)
_SECURITY_HEADER_KEYS = frozenset(name for name, _ in _SECURITY_HEADER_PAIRS)
GZIP_MINIMUM_SIZE = 500


class _SecurityHeadersMiddleware:
    """Pure ASGI security-header wrapper without BaseHTTPMiddleware overhead."""

    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = [
                    (name, value)
                    for name, value in message.get("headers", ())
                    if name.lower() not in _SECURITY_HEADER_KEYS
                ]
                headers.extend(_SECURITY_HEADER_PAIRS)
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, send_with_headers)


def _single_header(request: Request, name: str) -> str | None:
    values = request.headers.getlist(name)
    return values[0] if len(values) == 1 else None


def _build_view(
    records: list[SourceRecord],
    now: datetime,
    lifecycle: OsLifecycleCatalog | None,
    catalog: connectors.ConnectorPolicyCatalog | None = None,
    destinations: Destinations | None = None,
) -> View:
    if destinations is None:
        return build(records, now, lifecycle=lifecycle, catalog=catalog)
    return build(records, now, lifecycle=lifecycle, catalog=catalog, destinations=destinations)


def _view_valid_until(
    records: list[SourceRecord],
    now: datetime,
    assessment_valid_until: datetime | None = None,
) -> datetime | None:
    candidates = [
        relative_age_valid_until(o.last_seen, now)
        for record in records
        for o in record.observations
        if o.online is False and o.last_seen is not None
    ]
    if assessment_valid_until is not None:
        candidates.append(assessment_valid_until)
    return min(candidates, default=None)


def _connector_valid_until(view: View) -> datetime | None:
    """Earliest instant at which a connector judgment can change on its own."""
    return min(
        (
            device.connector.valid_until
            for bucket in (view.attention, view.unknown, view.healthy, view.clients)
            for device in bucket
            if device.connector is not None and device.connector.valid_until is not None
        ),
        default=None,
    )


def _earliest_deadline(*deadlines: datetime | None) -> datetime | None:
    """The soonest of several evidence deadlines; None when none applies."""
    live = [deadline for deadline in deadlines if deadline is not None]
    return min(live) if live else None


class _InventoryCache:
    """Caches the built inventory View and security device index per Runner generation."""

    def __init__(
        self,
        lifecycle: OsLifecycleCatalog | None = None,
        destinations: Destinations | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self._lifecycle = lifecycle
        self._destinations = destinations
        self._generation: int | None = None
        self._view: View | None = None
        self._valid_until: datetime | None = None
        self._assessment_valid_until: datetime | None = None
        self._device_index: security.DeviceIndex | None = None
        self._catalog: connectors.ConnectorPolicyCatalog | None = None

    @property
    def destinations(self) -> Destinations | None:
        return self._destinations

    def _is_view_fresh(
        self, generation: int, now: datetime, catalog: connectors.ConnectorPolicyCatalog | None
    ) -> bool:
        if self._generation != generation or self._catalog != catalog or self._view is None:
            return False
        return self._valid_until is None or now < self._valid_until

    def _is_assessment_fresh(
        self, generation: int, now: datetime, catalog: connectors.ConnectorPolicyCatalog | None
    ) -> bool:
        if self._generation != generation or self._catalog != catalog:
            return False
        return self._assessment_valid_until is None or now < self._assessment_valid_until

    def _is_newer_generation(self, generation: int) -> bool:
        return self._generation is None or generation > self._generation

    def _store_view_locked(
        self,
        generation: int,
        view: View,
        valid_until: datetime | None,
        assessment_valid_until: datetime | None,
        now: datetime,
        catalog: connectors.ConnectorPolicyCatalog | None,
    ) -> None:
        if self._is_newer_generation(generation):
            self._generation = generation
            self._catalog = catalog
            self._view = view
            self._valid_until = valid_until
            self._assessment_valid_until = assessment_valid_until
            self._device_index = None
            return
        if generation == self._generation:
            if not self._is_assessment_fresh(generation, now, catalog):
                self._device_index = None
            self._catalog = catalog
            self._view = view
            self._valid_until = valid_until
            self._assessment_valid_until = assessment_valid_until

    def _freshness(
        self,
        records: list[SourceRecord],
        view: View,
        now: datetime,
        assessment_until: datetime | None,
    ) -> datetime | None:
        record_until = _view_valid_until(records, now, assessment_until)
        connector_until = _connector_valid_until(view)
        if record_until is None:
            return connector_until
        if connector_until is None:
            return record_until
        return min(record_until, connector_until)

    def get_view(
        self,
        records: list[SourceRecord],
        generation: int,
        now: datetime,
        catalog: connectors.ConnectorPolicyCatalog | None = None,
    ) -> View:
        with self._lock:
            if self._view is not None and self._is_view_fresh(generation, now, catalog):
                return self._view
            view = _build_view(records, now, self._lifecycle, catalog, self._destinations)
            assessment_until = protection_valid_until(records, now)
            appliance_until = appliance_valid_until(records, now)
            vuln_until = vulnerability_valid_until(records, now)
            evidence_until = _earliest_deadline(
                _earliest_deadline(assessment_until, appliance_until), vuln_until
            )
            self._store_view_locked(
                generation,
                view,
                self._freshness(records, view, now, evidence_until),
                evidence_until,
                now,
                catalog,
            )
            return view

    def get_device_index(
        self,
        records: list[SourceRecord],
        generation: int,
        now: datetime,
        catalog: connectors.ConnectorPolicyCatalog | None = None,
    ) -> security.DeviceIndex:
        with self._lock:
            if self._is_assessment_fresh(generation, now, catalog):
                if self._device_index is not None:
                    return self._device_index
                if self._view is not None:
                    self._device_index = security.index_devices(self._view)
                    return self._device_index
            view = _build_view(records, now, self._lifecycle, catalog, self._destinations)
            assessment_until = protection_valid_until(records, now)
            appliance_until = appliance_valid_until(records, now)
            vuln_until = vulnerability_valid_until(records, now)
            evidence_until = _earliest_deadline(
                _earliest_deadline(assessment_until, appliance_until), vuln_until
            )
            valid_until = self._freshness(records, view, now, evidence_until)
            index = security.index_devices(view)
            if self._is_newer_generation(generation) or generation == self._generation:
                self._generation = generation
                self._catalog = catalog
                self._view = view
                self._valid_until = valid_until
                self._assessment_valid_until = evidence_until
                self._device_index = index
            return index


def _snapshot_runner(
    runner: Runner,
) -> tuple[list[SourceRecord], list[SourceFailure], int | None]:
    snapshot_with_generation = getattr(runner, "snapshot_with_generation", None)
    if callable(snapshot_with_generation):
        return snapshot_with_generation()
    records, failures = runner.snapshot()
    return records, failures, None


def _inventory_view(
    cache: _InventoryCache,
    records: list[SourceRecord],
    generation: int | None,
    now: datetime,
    catalog: connectors.ConnectorPolicyCatalog | None = None,
    lifecycle: OsLifecycleCatalog | None = None,
) -> View:
    if generation is None:
        return _build_view(records, now, lifecycle, catalog, cache.destinations)
    return cache.get_view(records, generation, now, catalog)


def _load_security(
    security_db: Path | None,
    runner: Runner,
    cache: _InventoryCache,
    now: datetime,
    lifecycle: OsLifecycleCatalog | None = None,
) -> security.Security | None:
    if security_db is None:
        return security.Security(configured=False)
    records, _, generation = _snapshot_runner(runner)
    catalog = _connector_catalog(security_db)
    if generation is None:
        device_index = (
            security.index_devices(
                _build_view(records, now, lifecycle, destinations=cache.destinations)
            )
            if cache.destinations is not None
            else None
        )
    else:
        device_index = cache.get_device_index(records, generation, now, catalog)
    try:
        return security.load(
            security_db, records, now, device_index=device_index, lifecycle=lifecycle
        )
    except sqlite3.Error:
        log.warning("Security database unavailable")
        return None


def _connector_catalog(security_db: Path | None) -> connectors.ConnectorPolicyCatalog:
    """The reviewed connector policies, re-read per request like the page does.

    A store that cannot be read leaves connectors unknown with their reason;
    it never takes the inventory page down.
    """
    try:
        return security.connector_policies(security_db)
    except sqlite3.Error:
        log.warning("Connector policy store unavailable")
        return connectors.ConnectorPolicyCatalog(())


def _check_gate(gate: Gate, request: Request):
    return gate.check(
        request.client.host if request.client else None,
        _single_header(request, "x-forwarded-for"),
        _single_header(request, "x-keep-proxy-token"),
    )


def _refused_json(reason: str) -> JSONResponse:
    log.info("refused reason=%s", reason)
    return JSONResponse({"error": "not allowed", "reason": reason}, 403)


def _readyz_response(runner: Runner) -> PlainTextResponse:
    if getattr(runner, "reader", False):
        runner.snapshot()
        if runner.storage_available:
            return PlainTextResponse("ok")
        return PlainTextResponse("storage unavailable", 503)
    thread = getattr(runner, "thread", None)
    if thread is not None and thread.is_alive():
        return PlainTextResponse("ok")
    return PlainTextResponse("collector stopped", 503)


def create_app(
    gate: Gate,
    runner: Runner,
    *,
    security_db: Path | None = None,
    lifecycle: OsLifecycleCatalog | None = None,
    destinations: Destinations | None = None,
) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(GZipMiddleware, minimum_size=GZIP_MINIMUM_SIZE)
    app.add_middleware(_SecurityHeadersMiddleware)
    cache = _InventoryCache(lifecycle=lifecycle, destinations=destinations)

    @app.get("/livez")
    def livez() -> PlainTextResponse:
        return PlainTextResponse("ok")

    @app.get("/readyz")
    def readyz() -> PlainTextResponse:
        return _readyz_response(runner)

    @app.get("/api/v1/devices")
    def api_devices(request: Request) -> JSONResponse:
        verdict = _check_gate(gate, request)
        if verdict.identity is None:
            return _refused_json(verdict.reason)
        now = datetime.now(UTC)
        records, _, generation = _snapshot_runner(runner)
        catalog = _connector_catalog(security_db)
        return JSONResponse(
            api.devices(
                _inventory_view(cache, records, generation, now, catalog, lifecycle),
                destinations=cache.destinations,
            )
        )

    @app.get("/api/v1/sources")
    def api_sources(request: Request) -> JSONResponse:
        verdict = _check_gate(gate, request)
        if verdict.identity is None:
            return _refused_json(verdict.reason)
        records, _ = runner.snapshot()
        return JSONResponse(api.sources(records))

    @app.get("/api/v1/security")
    def api_security(request: Request) -> JSONResponse:
        verdict = _check_gate(gate, request)
        if verdict.identity is None:
            return _refused_json(verdict.reason)
        data = _load_security(security_db, runner, cache, datetime.now(UTC), lifecycle)
        if data is None:
            return JSONResponse({"error": "Security database unavailable"}, 503)
        return JSONResponse(api.security(data, destinations=cache.destinations))

    @app.get("/security", response_class=HTMLResponse)
    def security_index(request: Request) -> HTMLResponse:
        verdict = _check_gate(gate, request)
        if verdict.identity is None:
            log.info("refused reason=%s", verdict.reason)
            return HTMLResponse(
                locked_page(verdict.reason, gate.missing, [], datetime.now(UTC)), 403
            )
        now = datetime.now(UTC)
        data = _load_security(security_db, runner, cache, now, lifecycle)
        return HTMLResponse(
            security_page(data, now, destinations=cache.destinations),
            503 if data is None else 200,
        )

    @app.get("/", response_class=HTMLResponse)
    def index(
        request: Request,
        q: str = "",
        severity: str = "",
        source: str = "",
    ) -> HTMLResponse:
        now = datetime.now(UTC)
        records, failures, generation = _snapshot_runner(runner)
        verdict = _check_gate(gate, request)
        if verdict.identity is None:
            log.info("refused reason=%s", verdict.reason)
            return HTMLResponse(locked_page(verdict.reason, gate.missing, records, now), 403)
        catalog = _connector_catalog(security_db)
        return HTMLResponse(
            inventory_page(
                _inventory_view(cache, records, generation, now, catalog, lifecycle),
                records,
                failures,
                verdict.identity,
                now,
                query=q,
                severity=severity,
                source=source,
            )
        )

    return app


def _words(name: str) -> list[str]:
    return os.environ.get(name, "").replace(",", " ").split()


def _whois_cache_ttl(raw: str | None) -> float:
    if raw is None or not raw.strip():
        return DEFAULT_WHOIS_CACHE_TTL_SECONDS
    try:
        ttl = float(raw.strip())
    except ValueError:
        raise ValueError(
            "KEEP_WHOIS_CACHE_TTL_SECONDS must be a finite non-negative number of seconds"
        ) from None
    if not math.isfinite(ttl) or ttl < 0:
        raise ValueError(
            "KEEP_WHOIS_CACHE_TTL_SECONDS must be a finite non-negative number of seconds"
        )
    return ttl


def poll_interval() -> float:
    return float(os.environ.get("KEEP_COLLECT_INTERVAL_SECONDS") or DEFAULT_INTERVAL_SECONDS)


def collectors_from_env() -> list[Collector]:
    env = os.environ.get
    return [
        Action1Collector(
            env("KEEP_ACTION1_BASE_URL"),
            env("KEEP_ACTION1_CLIENT_ID"),
            env("KEEP_ACTION1_CLIENT_SECRET"),
        ),
        UnifiCollector(
            env("KEEP_UNIFI_BASE_URL"),
            env("KEEP_UNIFI_API_KEY"),
            env("KEEP_UNIFI_CERT_PEM"),
            env("KEEP_UNIFI_SITE") or "default",
        ),
        ProxmoxCollector(
            env("KEEP_PROXMOX_BASE_URL"),
            env("KEEP_PROXMOX_API_TOKEN"),
            env("KEEP_PROXMOX_CERT_PEM"),
        ),
        TailscaleCollector(
            env("KEEP_TAILSCALE_API_KEY"),
            env("KEEP_TAILSCALE_TAILNET"),
            env("KEEP_TAILSCALE_BASE_URL"),
        ),
        KubernetesCollector(
            env("KEEP_KUBERNETES_BASE_URL"),
            env("KEEP_KUBERNETES_TOKEN"),
            env("KEEP_KUBERNETES_CERT_PEM"),
        ),
        BeszelCollector(
            env("KEEP_BESZEL_BASE_URL"),
            env("KEEP_BESZEL_TOKEN"),
            env("KEEP_BESZEL_CERT_PEM"),
        ),
        ImageScanCollector(
            env("KEEP_IMAGE_SCAN_REPORT_URL"),
            env("KEEP_IMAGE_SCAN_REPORT_TOKEN"),
            env("KEEP_IMAGE_SCAN_CERT_PEM"),
        ),
        LocalProtectionCollector(
            env("KEEP_PROTECTION_REPORT_URL"),
            env("KEEP_PROTECTION_REPORT_TOKEN"),
            env("KEEP_PROTECTION_CERT_PEM"),
        ),
        ConnectorInventoryCollector(
            env("KEEP_CONNECTOR_INVENTORY_URL"),
            env("KEEP_CONNECTOR_INVENTORY_TOKEN"),
            env("KEEP_CONNECTOR_INVENTORY_CERT_PEM"),
        ),
        ApplianceReportCollector(
            env("KEEP_APPLIANCE_REPORT_URL"),
            env("KEEP_APPLIANCE_REPORT_TOKEN"),
            env("KEEP_APPLIANCE_CERT_PEM"),
        ),
    ]


def from_env() -> FastAPI:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s %(message)s")
    env = os.environ.get
    gate = Gate(
        proxy_token=env("KEEP_PROXY_TOKEN", ""),
        trusted_proxies=_words("KEEP_TRUSTED_PROXY_CIDRS"),
        allowed_logins=set(_words("KEEP_ALLOWED_LOGINS")),
        allowed_nodes=set(_words("KEEP_ALLOWED_NODES")),
        whois=localapi_whois(
            env("KEEP_TAILSCALED_SOCKET", "/var/run/tailscale/tailscaled.sock"),
            ttl_seconds=_whois_cache_ttl(env("KEEP_WHOIS_CACHE_TTL_SECONDS")),
        ),
    )
    lifecycle_path = env("KEEP_OS_LIFECYCLE_PATH")
    lifecycle = OsLifecycleCatalog.from_json_file(Path(lifecycle_path)) if lifecycle_path else None
    database = env("KEEP_INVENTORY_DSN")
    interval = poll_interval()
    if database:
        # Readers need only the source names. Credentials belong to the publisher.
        runner = Runner(
            [],
            interval,
            store=ReadingStore(database),
            read_sources=[
                Action1Collector.name,
                UnifiCollector.name,
                ProxmoxCollector.name,
                TailscaleCollector.name,
                KubernetesCollector.name,
                BeszelCollector.name,
                ImageScanCollector.name,
                LocalProtectionCollector.name,
                ConnectorInventoryCollector.name,
                ApplianceReportCollector.name,
            ],
        )
    else:
        runner = Runner(collectors_from_env(), interval)
        runner.start()
    security_path = env("KEEP_SECURITY_DB")
    security_db = Path(security_path) if security_path else None
    destinations = Destinations.from_env()
    if destinations == Destinations():
        destinations = None
    if lifecycle is not None or destinations is not None:
        return create_app(
            gate,
            runner,
            security_db=security_db,
            lifecycle=lifecycle,
            destinations=destinations,
        )
    return create_app(gate, runner, security_db=security_db)
