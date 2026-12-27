"""Reviewed external HTTPS links for findings. Read-only navigation only."""

from __future__ import annotations

import logging
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from urllib.parse import SplitResult, quote, unquote, urlsplit, urlunsplit

from keep.model import Observation

log = logging.getLogger("keep.links")

_GRAPH_KINDS = frozenset({"offline"})
_ROLLOUT_KINDS = frozenset({"updates", "firmware", "vulnerability", "reboot"})
_ALLOWED_PLACEHOLDERS = frozenset({"source", "ref", "name", "kind"})
_PLACEHOLDER_RE = re.compile(r"\{([^{}]*)\}")


def _has_unsafe_chars(text: str) -> bool:
    return any(char.isspace() or ord(char) < 0x20 or ord(char) == 0x7F for char in text) or (
        "\\" in text
    )


def _valid_host(host: str | None) -> bool:
    """ASCII hosts only: a non-ASCII label can be a lookalike of a reviewed one."""
    if (
        not host
        or not host.isascii()
        or host.startswith(".")
        or host.endswith(".")
        or ".." in host
        or "*" in host
    ):
        return False
    return not _has_unsafe_chars(host)


def _canonical_authority(parts: SplitResult) -> str | None:
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        return None
    host = parts.hostname
    if not _valid_host(host):
        return None
    try:
        port = parts.port
    except ValueError:
        return None
    label = f"[{host}]" if ":" in host else host
    return label if port in (None, 443) else f"{label}:{port}"


def _has_dot_dot_segment(path: str) -> bool:
    for candidate in (path, unquote(path)):
        if ".." in candidate.split("/"):
            return True
    return False


def _has_url_syntax(raw: str) -> bool:
    return "://" in raw or "*" in raw or any(char in raw for char in ("/", "?", "#", "@"))


def _parse_allowlist_entry(raw: str) -> str | None:
    if not raw or _has_unsafe_chars(raw) or _has_url_syntax(raw):
        return None
    try:
        parts = urlsplit(f"https://{raw}")
    except ValueError:
        return None
    if parts.path or parts.query or parts.fragment:
        return None
    return _canonical_authority(parts)


def parse_allowed_hosts(raw: str | None) -> frozenset[str] | None:
    """Parse space- or comma-separated reviewed hostnames (or host:port)."""
    if raw is None or not raw.strip():
        return None
    allowed: set[str] = set()
    invalid = 0
    for token in raw.replace(",", " ").split():
        parsed = _parse_allowlist_entry(token)
        if parsed is None:
            invalid += 1
        else:
            allowed.add(parsed)
    if invalid:
        log.warning("ignored_invalid_allowed_link_hosts count=%d", invalid)
    return frozenset(allowed)


def safe_url(raw: str | None, *, allowed_hosts: frozenset[str] | None = None) -> str | None:
    """Return raw only when it is a well-formed, allowed HTTPS URL."""
    if not isinstance(raw, str) or not raw or _has_unsafe_chars(raw):
        return None
    try:
        parts = urlsplit(raw)
    except ValueError:
        return None
    if parts.scheme != "https":
        return None
    authority = _canonical_authority(parts)
    if authority is None or _has_dot_dot_segment(parts.path):
        return None
    if allowed_hosts is not None and authority not in allowed_hosts:
        return None
    return raw


def _substitute_part(part: str, values: dict[str, str]) -> str | None:
    missing = False

    def replace(match: re.Match[str]) -> str:
        nonlocal missing
        key = match.group(1)
        value = values.get(key) if key in _ALLOWED_PLACEHOLDERS else None
        if not value:
            missing = True
            return ""
        return quote(value, safe="")

    expanded = _PLACEHOLDER_RE.sub(replace, part)
    if missing or "{" in expanded or "}" in expanded:
        return None
    return expanded


def _template_parts(template: str) -> SplitResult | None:
    """Split a template, refusing unsafe text and placeholders in the authority."""
    if not template or _has_unsafe_chars(template):
        return None
    try:
        parts = urlsplit(template)
    except ValueError:
        return None
    if parts.scheme != "https" or "{" in parts.netloc or "}" in parts.netloc:
        return None
    return parts


def _expand_template(
    template: str, values: dict[str, str], allowed_hosts: frozenset[str]
) -> str | None:
    parts = _template_parts(template)
    if parts is None:
        return None
    authority = _canonical_authority(parts)
    if authority is None or authority not in allowed_hosts:
        return None
    path = _substitute_part(parts.path, values)
    query = _substitute_part(parts.query, values)
    fragment = _substitute_part(parts.fragment, values)
    if path is None or query is None or fragment is None:
        return None
    candidate = urlunsplit((parts.scheme, parts.netloc, path, query, fragment))
    return safe_url(candidate, allowed_hosts=allowed_hosts)


@dataclass(frozen=True)
class Destinations:
    """Reviewed external HTTPS destinations for findings. Read-only links only."""

    graph_url: str | None = None
    rollout_url: str | None = None
    allowed_hosts: frozenset[str] | None = None

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> Destinations:
        source = os.environ if env is None else env
        graph = (source.get("KEEP_GRAPH_URL") or "").strip() or None
        rollout = (source.get("KEEP_ROLLOUT_URL") or "").strip() or None
        allowed = parse_allowed_hosts(source.get("KEEP_ALLOWED_LINK_HOSTS"))
        return cls(graph_url=graph, rollout_url=rollout, allowed_hosts=allowed)

    def _template_for(self, finding_kind: str) -> tuple[str, str] | None:
        if finding_kind in _GRAPH_KINDS and self.graph_url is not None:
            return "Open graph", self.graph_url
        if finding_kind in _ROLLOUT_KINDS and self.rollout_url is not None:
            return "Open rollout", self.rollout_url
        return None

    def resolve(self, finding_kind: str, observation: Observation) -> tuple[str | None, str | None]:
        configured = self._template_for(finding_kind)
        if configured is not None:
            action, template = configured
            if not self.allowed_hosts:
                return None, None
            values = {
                "source": observation.source,
                "ref": observation.ref,
                "name": observation.name.strip(),
                "kind": finding_kind,
            }
            url = _expand_template(template, values, self.allowed_hosts)
            return (action, url) if url is not None else (None, None)
        return None, safe_url(observation.link, allowed_hosts=self.allowed_hosts)


def reviewed_link(raw: str | None, destinations: Destinations | None) -> str | None:
    """The one gate for every link given out: reviewed hosts only, when set."""
    return safe_url(raw, allowed_hosts=destinations.allowed_hosts if destinations else None)
