"""The HTTP surface. Read-only, and refused unless the gate says otherwise."""

from __future__ import annotations

import logging
import os
import sqlite3
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from starlette.middleware.gzip import GZipMiddleware
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from keep import api, security
from keep.collectors.action1 import Action1Collector
from keep.collectors.proxmox import ProxmoxCollector
from keep.collectors.tailscale import TailscaleCollector
from keep.collectors.unifi import UnifiCollector
from keep.identity import Gate, localapi_whois
from keep.inventory import View, build
from keep.model import SourceFailure, SourceRecord
from keep.page import inventory_page, locked_page, security_page
from keep.runner import Runner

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


def _view_valid_until(records: list[SourceRecord], now: datetime) -> datetime | None:
    return min(
        (
            o.last_seen + timedelta(days=max(1, (now - o.last_seen).days + 1))
            for record in records
            for o in record.observations
            if o.online is False and o.last_seen is not None
        ),
        default=None,
    )


class _InventoryCache:
    """Caches the built inventory View and security device index per Runner generation."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._generation: int | None = None
        self._view: View | None = None
        self._valid_until: datetime | None = None
        self._device_index: security.DeviceIndex | None = None

    def _is_view_fresh(self, generation: int, now: datetime) -> bool:
        if self._generation != generation or self._view is None:
            return False
        return self._valid_until is None or now < self._valid_until

    def _is_newer_generation(self, generation: int) -> bool:
        return self._generation is None or generation > self._generation

    def _cached_view(self, generation: int, now: datetime) -> View | None:
        with self._lock:
            return self._view if self._is_view_fresh(generation, now) else None

    def _store_view(
        self, generation: int, view: View, valid_until: datetime | None, now: datetime
    ) -> None:
        with self._lock:
            if self._is_newer_generation(generation):
                self._generation = generation
                self._view = view
                self._valid_until = valid_until
                self._device_index = None
                return
            if generation == self._generation and not self._is_view_fresh(generation, now):
                self._view = view
                self._valid_until = valid_until

    def _cached_index_or_view(
        self, generation: int
    ) -> tuple[security.DeviceIndex | None, View | None]:
        with self._lock:
            if self._generation != generation:
                return None, None
            return self._device_index, self._view

    def _store_index(
        self,
        generation: int,
        index: security.DeviceIndex,
        view: View | None = None,
        valid_until: datetime | None = None,
    ) -> None:
        with self._lock:
            if self._is_newer_generation(generation):
                self._generation = generation
                self._view = view
                self._valid_until = valid_until
                self._device_index = index
                return
            if generation != self._generation:
                return
            if view is not None and self._view is None:
                self._view = view
                self._valid_until = valid_until
            if self._device_index is None:
                self._device_index = index

    def get_view(self, records: list[SourceRecord], generation: int, now: datetime) -> View:
        cached = self._cached_view(generation, now)
        if cached is not None:
            return cached
        view = build(records, now)
        self._store_view(generation, view, _view_valid_until(records, now), now)
        return view

    def get_device_index(
        self, records: list[SourceRecord], generation: int, now: datetime
    ) -> security.DeviceIndex:
        cached_index, cached_view = self._cached_index_or_view(generation)
        if cached_index is not None:
            return cached_index
        if cached_view is not None:
            index = security.index_devices(cached_view)
            self._store_index(generation, index)
            return index
        view = build(records, now)
        valid_until = _view_valid_until(records, now)
        index = security.index_devices(view)
        self._store_index(generation, index, view, valid_until)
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
) -> View:
    if generation is None:
        return build(records, now)
    return cache.get_view(records, generation, now)


def _load_security(
    security_db: Path | None, runner: Runner, cache: _InventoryCache
) -> security.Security | None:
    if security_db is None:
        return security.Security(configured=False)
    now = datetime.now(UTC)
    records, _, generation = _snapshot_runner(runner)
    device_index = None if generation is None else cache.get_device_index(records, generation, now)
    try:
        return security.load(security_db, records, now, device_index=device_index)
    except sqlite3.Error:
        log.warning("Security database unavailable")
        return None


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
    if runner.thread.is_alive():
        return PlainTextResponse("ok")
    return PlainTextResponse("collector stopped", 503)


def create_app(gate: Gate, runner: Runner, *, security_db: Path | None = None) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(GZipMiddleware, minimum_size=GZIP_MINIMUM_SIZE)
    app.add_middleware(_SecurityHeadersMiddleware)
    cache = _InventoryCache()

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
        return JSONResponse(api.devices(_inventory_view(cache, records, generation, now)))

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
        data = _load_security(security_db, runner, cache)
        if data is None:
            return JSONResponse({"error": "Security database unavailable"}, 503)
        return JSONResponse(api.security(data))

    @app.get("/security", response_class=HTMLResponse)
    def security_index(request: Request) -> HTMLResponse:
        verdict = _check_gate(gate, request)
        if verdict.identity is None:
            log.info("refused reason=%s", verdict.reason)
            return HTMLResponse(
                locked_page(verdict.reason, gate.missing, [], datetime.now(UTC)), 403
            )
        data = _load_security(security_db, runner, cache)
        return HTMLResponse(security_page(data), 503 if data is None else 200)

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
        return HTMLResponse(
            inventory_page(
                _inventory_view(cache, records, generation, now),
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


def from_env() -> FastAPI:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s %(message)s")
    env = os.environ.get
    gate = Gate(
        proxy_token=env("KEEP_PROXY_TOKEN", ""),
        trusted_proxies=_words("KEEP_TRUSTED_PROXY_CIDRS"),
        allowed_logins=set(_words("KEEP_ALLOWED_LOGINS")),
        allowed_nodes=set(_words("KEEP_ALLOWED_NODES")),
        whois=localapi_whois(env("KEEP_TAILSCALED_SOCKET", "/var/run/tailscale/tailscaled.sock")),
    )
    collectors = [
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
    ]
    interval = float(env("KEEP_COLLECT_INTERVAL_SECONDS") or DEFAULT_INTERVAL_SECONDS)
    runner = Runner(collectors, interval)
    runner.start()
    security_path = env("KEEP_SECURITY_DB")
    return create_app(gate, runner, security_db=Path(security_path) if security_path else None)
