# keep

Self-hosted single pane of glass for home tech: inventory, updates, vulnerabilities and health across every device.

Keep is read-only. It reads each source's API, joins the records into devices, and shows one list of what needs attention, worst first. Where a fix exists it links out to it.

Last checked against the code: 2026-12-28.

## Status

In use, and v1 is built. The [v1 specification](docs/v1.md) lists the decisions, the rules that follow from them and what is not built. A deployment lives in its operator's private infrastructure repo, so this file cannot say which build runs.

## Quick start

Keep needs Python 3.12 or later. Copy `.env.example`, fill in your own values, and export them.

```
uv sync
PYTHONPATH=src uv run uvicorn --factory keep.web:from_env --port 8080 --no-access-log --no-proxy-headers
```

A deployment installs `requirements.txt`, which pins every dependency by hash. `/livez` and `/readyz` need no sign-in.

## How to test

```
uv sync --locked
uv run ruff check .
uv run ruff format --check .
uv run pytest
```

`.github/workflows/check.yml` runs these four on every pull request. The inventory tests start a throwaway PostgreSQL. Without its server tools on `PATH`, or as root, they are skipped, so read the skip count.

## How it deploys

A merge deploys nothing. A deployment pins a commit of this repo and installs `requirements.txt` in its own repo, so a change reaches users when that pin moves.

## Layout

- `src/keep/`: the web app, the collection runner, the inventory store and the digest.
- `src/keep/collectors/`: one module for each source.
- `src/keep/*.sql`: the schemas of the inventory and the Security database.
- `tests/`: the automated tests, on made-up devices.

## Docs

- [docs/v1.md](docs/v1.md): decisions, rules and what is not built.
- [AGENTS.md](AGENTS.md): commands, checks and traps.

The rest of this file is the reference.

## What works today

- Action1: managed endpoints, missing updates, vulnerability counts, reboot state, online state.
- UniFi Network, local console API: adopted network devices with firmware state, and connected clients.
- Proxmox VE: cluster nodes with pending APT package update counts, QEMU VMs, and LXC containers.
- Tailscale: tailnet devices, online state, last seen, OS and client version, and posture serial numbers.
- Kubernetes: cluster nodes with readiness state, heartbeat time, machine ID, and OS/kernel/kubelet versions, plus each pod's containers with their readiness, exact image digest, and parent reference.
- Beszel: monitored hosts from a Beszel hub with online state, last updated time, and host OS/kernel/agent details.
- Managed connectors: installed build reports from a management inventory, joined by enrollment reference and judged against the connector product's reviewed notice store (below).
- One page with a source status panel, a worst-first list, and folded lists for unknown, healthy and network-only devices.
- A read-only JSON API for agents: `GET /api/v1/devices` and `GET /api/v1/sources`.
- Sign-in by Tailscale identity.

Keep holds readings in memory by default. Set `KEEP_INVENTORY_DSN` to share durable inventory between processes and across restarts.

## Durable inventory

Use a dedicated PostgreSQL database. Apply [the inventory schema](src/keep/inventory.sql) as the schema owner before starting either role. Supply the connection string through the environment at runtime. Keep it private along with the database and backups. Leave the variable empty for memory-only runs.

### Run a scheduled publisher

Set `KEEP_INVENTORY_DSN` in the publisher and each web process. Reapply the inventory schema on upgrades. Stop older web processes that still poll before switching. Web processes read committed inventory without starting a collector, loading a local cache or requiring source credentials. They need select access to `source_attempt`. Give the publisher select, insert and delete on that table and select, insert and update on `inventory_publisher`. Keep the single publisher row between restarts.

Run this command more often than the collection interval. For example, run it every minute for a 15-minute interval. A scheduler that runs once per interval can fire a second early. The database refuses the early claim, so the next chance would be a full interval later. More frequent starts let the next invocation try again soon. A refused claim makes no source requests. Supply read-only source settings to that command. Keep the same `KEEP_COLLECT_INTERVAL_SECONDS` on all processes.

```
PYTHONPATH=src uv run python -m keep.collect
```

The database clock starts a rolling interval when a publisher claims it. Only that publisher contacts the sources. Concurrent invocations exit successfully without polling. A publisher must finish within the interval. A late or rejected batch exits with a failure and rolls back every source. A retry can claim the next interval. Each attempt contains all source results, including failures and missing configuration. All sources become visible together.

Once a successful reading is older than two full intervals, the shared reader marks it stale with `collection overdue` until a new result arrives. A storage outage marks retained values stale and makes `/readyz` return 503. A healthy shared reader needs storage access for readiness. The access gate still protects inventory and security data.

A source and its UTC poll start time identify an attempt. Keep publishes the whole list in one transaction, including a successful empty list. It ignores repeats and older attempts. Readers load the latest attempt and the last complete result together. A failed poll preserves earlier observations, flags them as stale and records a safe reason. A rejected write shows a storage failure in the writer until a later commit. Other processes can see only committed attempts.

Apply the schema again before upgrading an existing inventory database. The polling process needs delete permission on `source_attempt` for retention. After the first poll of each UTC day it keeps 30 days of detail, the last successful snapshot per UTC date for 90 dates including today, and each source's latest attempt and last successful batch regardless of age. Failure details remain for 30 days and the latest failure stays visible while it describes the current outage. The page shows up to 200 recent failures.

### Confirmed update age

A pending update shows whole 24-hour periods confirmed by readings. The findings in both device APIs include `days_behind` and `stale`. Each source tracks a device by its reference and tracks critical and other update counts separately. Count-only reports measure a continuing backlog in that category. A changed firmware target starts a new clock. A clean count or a cleared firmware flag ends its clock.

A failed or missing reading pauses confirmation. The next positive poll resumes from the frozen value. Reloading the page does not add time. Inventory stored before this upgrade has unknown age until tracking starts. Memory-only runs track within the process lifetime.

The separate Security database still owns person links, which match the restored source and reference.

### Endpoint protection and OS support

Keep uses the latest managed `antivirus` assessment where available. For other computers, set `KEEP_PROTECTION_REPORT_URL` on the collector to a read-only HTTPS JSON feed. Optional `KEEP_PROTECTION_REPORT_TOKEN` and `KEEP_PROTECTION_CERT_PEM` supply a bearer token and certificate. Each page includes a stable integer `total_items`, an `items` array and an optional same-origin `next_page`. Give each item a unique `id`, a `name`, a matching device identity such as `serial`, an `os_family` and a `protection` object. Partial collections and timeouts leave prior readings stale.

Both report types use `provider`, a timezone-aware `assessed_at`, `definitions_current` and `realtime_enabled`. Active monitoring and current definitions count through 24 hours. Linux also accepts `scan_mode` set to `scheduled` with a successful `last_scan_at` within 24 hours when real-time state is absent. Installation alone leaves protection unknown. Workloads have no endpoint antivirus requirement.

For OS support, supply `os_edition` and `os_release`. Set `KEEP_OS_LIFECYCLE_PATH` on the reader to a JSON file with an `entries` array keyed by exact `edition` and `release`. Each entry includes `source`, `published_on`, `end_of_support_on` and an optional HTTPS `link`. A report can also supply these fields in `os_support`. Use ISO calendar dates. Missing dates leave support unknown. Set `KEEP_OS_LIFECYCLE_PATH` and `KEEP_SECURITY_DB` on the daily digest job too, or its message leaves out what the pages judge by them. An expired release produces its own finding even with active protection.

### Image vulnerability scans

A workload's containers name their exact image digests, and the scan collector reads those digests' verdicts from a read-only HTTPS JSON feed: set `KEEP_IMAGE_SCAN_REPORT_URL` (optional `KEEP_IMAGE_SCAN_REPORT_TOKEN` and `KEEP_IMAGE_SCAN_CERT_PEM`). The feed carries one document, `{"scans": [ ... ]}`; each entry is a scan report exactly as the scanner writes it - its matches with advisory, severity, fixed version and link, its image digest in `source.target`, and its vulnerability database build time in `descriptor.db`. The scanner's data is the distribution's own verdict; Keep invents no rows, so a package the scan does not list is not a finding. The scan must be under a day old and the scanner's vulnerability database under two days - the database comes out once a day, so a tighter limit would call every image stale for a while each day - and both times must be zone-aware: an older or unreadable scan leaves the workload unknown with the reason, a missing digest on any image of the workload leaves it unknown, and a short or malformed document fails the source so the last good batch stays. A clean, current scan stands in for the workload's protection reading and lifts the update counts the workload collector cannot send. With no address set the collector still records its unconfigured state each poll, and the daily digest stays quiet.

## How missing data shows up

A source that is unconfigured, unreachable, refused or malformed is labeled on the page with its reason. Its devices are never called healthy: a device is healthy only when every signal it should have was read successfully. A partial response fails the whole source, and an unknown count stays unknown rather than becoming zero.

## Security

The Security page shows operator-verified breach exposure and protective controls for each enrolled person. Keep reads them from a separate SQLite database. If `KEEP_SECURITY_DB` is unset, the section shows that it is unconfigured.

Set `KEEP_SECURITY_DB` to a database path in a private directory outside the checkout. Initialize it once with SQLite 3.37 or later:

```sh
umask 077
sqlite3 "$KEEP_SECURITY_DB" < src/keep/security.sql
```

A file made by an earlier release that has no `products` and `product_notices` tables upgrades in place with the same command: run `sqlite3 "$KEEP_SECURITY_DB" < src/keep/security.sql` again. Every statement in `security.sql` is `CREATE ... IF NOT EXISTS`, so the re-run adds only the missing notices tables and their index and leaves every existing table and row untouched. Until the file is upgraded, Keep still shows people and incidents, and the notices section says that the file has no notices table yet.

Use a local database editor with foreign keys enabled (`PRAGMA foreign_keys = ON`) to add enrolled people and record verifications. The `people` table holds a display name, breach count, latest breach name and date, whether passwords were involved, and the check date. In `controls`, use the person ID and one of `equifax_freeze`, `experian_freeze`, `transunion_freeze`, `irs_ip_pin`, `ssa_lock`, `e_verify_self_lock`, `email_mfa`, or `watchtower_review`. Status is `in place`, `missing`, or `unknown`, and known statuses require a check date in `YYYY-MM-DD` format. Leave unverified values empty. Keep personal details in the database and omit credentials.

Link existing devices to a person in `device_owners`. Set `source` to `Action1` and `source_ref` to the endpoint ID, or use `UniFi` and the lowercase MAC address with colon separators. Use `label` to identify the device when there is no matching reading. The roll-up uses the inventory page's worst-first order and shows each device's status, severity-tagged findings with HTTPS remediation links, unknown data gaps, and relative-aged patch and firmware readings. The inventory and Security pages share the same protection and OS support assessments.

Record services in `services` and link their users in `service_accounts`. Enter notices in `incidents` with a report date, severity, short title, and concrete action. A `vendor` incident, including a supply-chain notice, uses `service_id` and appears for everyone linked to that service. A `breach` notice uses `person_id` and can also reference a known `service_id`. Enter `open`, `done`, or `dismissed` with its `state_checked_on` date. Update both fields together when the operator confirms a change.

Record reviewed software in `products` with the `dotted` version scheme and the release currently installed; `available_version` is informational only and never proves safety on its own. Enter reviewed advisories in `product_notices`: one row per affected product with the publisher, the publisher's own reference (a standard vulnerability number is not required), the minimum safe version, a severity, a concrete action, and an optional HTTPS link. Every release older than the minimum safe version is affected. Revising a notice keeps its identity: upsert on the product, publisher, and reference together and the same notice keeps matching once. A floor or release the declared scheme cannot parse leaves the product `unknown` with the reason shown; it never clears an existing finding, and notices never alter the recorded incident feed.

This store is also the release policy of a managed connector: add a `products` row named as the connector's `product` (one row per connector product family, `installed_version` left empty) and enter its notices in `product_notices`. The connector collector (`KEEP_CONNECTOR_INVENTORY_URL`, optional `KEEP_CONNECTOR_INVENTORY_TOKEN` and `KEEP_CONNECTOR_INVENTORY_CERT_PEM`) reads paginated installed build reports from the management inventory. Keep joins the reports to the rest of the device by the immutable `enrollment_ref` and judges only the installed build — never the controller release or the latest downloadable build — against the product's notices, so a fresh report may show `outdated` while the controller runs a newer release, and `compatible` while it runs an older one. Absent enrollment, duplicate build rows, a report older than 24 hours, a failed reading, a future report time, or a build the scheme cannot parse leave the connector `stale` or `unknown` with the reason shown; only a fresh, enrolled, comparable build at or above every reviewed minimum reads `compatible`. Remediation opens only a notice's reviewed HTTPS link.

For a linked custodial crypto account, record passkey or 2FA and withdrawal controls in `crypto_accounts`. Each control has its own check date. Use `not offered` for withdrawal controls only after verifying that the provider does not offer them. Leave unverified controls `unknown`.

## JSON API

All routes take the same sign-in as the page and answer 403 with a reason to anyone the page refuses. The API is read-only.

- `GET /api/v1/devices`: every device in page order (needs attention worst first, then unknown, healthy, and network-only clients). Each has a `status`, its normalized `identifiers`, its findings, what is unknown about it, and the raw reading from each source. A device with connector evidence also carries a `connector` judgment: `status` (`compatible`, `outdated`, `stale`, or `unknown`), the installed build and binding floor, the controller release and latest downloadable build it was not judged by, the report's source and time, the reason when it is not compatible, and the matched reviewed advisories.
- `GET /api/v1/sources`: each source's state and reason, matching the page's source panel.
- `GET /api/v1/security`: the Security page's per-person breach summary, dated protective controls, device roll-up (including each device's `status`, `worst` severity, `findings` with remediation links, `unknown` gaps, and source `readings`), custodial account protections, matched incident feed, and product notices with matching evidence, the highest applicable minimum safe version, and unknown gaps. `notices_table` is `false` when the file predates the notices tables, and its `notices` list is then empty; run the init again to add them (see Security). Unknown readings, counts, and dates are `null`.

An unknown count is `null`, never `0`, and a device read only from a failed source is never `healthy`.

## Sign-in

Keep expects a reverse proxy on the tailnet edge, and a mounted tailscaled socket. The proxy must overwrite two request headers:

- `X-Forwarded-For`: the client's tailnet address, one value, replacing anything the client sent.
- `X-Keep-Proxy-Token`: the shared secret in `KEEP_PROXY_TOKEN`.

With Caddy:

```
reverse_proxy http://keep.example.internal:8080 {
    header_up X-Forwarded-For {remote_host}
    header_up X-Keep-Proxy-Token {env.KEEP_PROXY_TOKEN}
}
```

`KEEP_TRUSTED_PROXY_CIDRS` lists the addresses the proxy reaches Keep from. Keep then resolves the client through tailscaled's whois and admits only `KEEP_ALLOWED_LOGINS` and `KEEP_ALLOWED_NODES`. Positive whois responses are cached per tailnet IP for `KEEP_WHOIS_CACHE_TTL_SECONDS` seconds (default `30`); failed lookups are never cached. Caching introduces a bounded revocation window up to that TTL if a node is revoked or retagged; set `KEEP_WHOIS_CACHE_TTL_SECONDS=0` to disable caching and query tailscaled on every request. If any of these settings is missing, nobody signs in, and the page shows source health with no device data and names what is missing.

## Requirements

- Network reach from Keep to each source. The local UniFi API needs a route to the console.
- An Action1 API credential, and a UniFi Network API key. Keep only sends read requests apart from the Action1 token exchange, but neither vendor's key is restricted to reads by this app, so scope them as tightly as your plan allows.

## Reviewed external links

Set `KEEP_ALLOWED_LINK_HOSTS` to a space- or comma-separated list of reviewed HTTPS hostnames (or `host:port`), then set `KEEP_GRAPH_URL` for offline findings and `KEEP_ROLLOUT_URL` for update, firmware, vulnerability and reboot findings. URL templates may include `{source}`, `{ref}`, `{name}` or `{kind}` in the path, query or fragment; each value is percent-encoded. Missing, malformed, non-HTTPS or unlisted destinations yield no link while still showing the finding and severity on both the page and JSON API. When the list is set it gates every finding link, whatever its origin: the raw source links on findings and device readings, and the connector advisory and OS support links from the reviewed stores - add those hosts to the list if you want them clickable. Keep never requests a linked service in the background, exports no inventory to it and exposes no state-changing links.

## Daily digest

`python -m keep.digest` runs one pass of the daily change digest against the same environment as the collectors. It reads every configured source, consumes the inventory view, and sends at most one summary per UTC day and channel over HTTPS webhooks (`KEEP_DIGEST_CHAT_URL`, `KEEP_DIGEST_EMAIL_URL`); each channel may carry its own bearer token (`KEEP_DIGEST_CHAT_TOKEN`, `KEEP_DIGEST_EMAIL_TOKEN`), which is sent as the request's Authorization header and never reaches a log line or an error text. The address `off` switches a channel off; `log` prints the day's list as one line in the job's own log, `digest` and a JSON object with the day, the count, the worst severity and the lines, and sends nothing; one with no address fails the run on a day that has something for it. `KEEP_DIGEST_CHAT_FORMAT=discord` (or the same for email) sends one text as a Discord webhook takes it, cut at whole lines with a count of the rest, which waits for a later digest with room; without it the body is Keep's own JSON. A finding appears when it is new or worsened - a higher severity on the same episode - and stays quiet while it only ages. Only a new or worsened confirmed critical vulnerability goes to the email channel. A finding counts as confirmed only when its source read answered OK: the silence of a failed source is never health, and a missing or unknown count never proves recovery. A run also fails when a configured source left no record at all or its last attempt is older than a daily cycle, so a collector that has stopped never looks like a calm night. A finding is over only when the source that reported it was read well this run and no longer reports it - the finding's record keeps which source produced it, so another source still seeing the device proves nothing; if the reporting source lists the device again later, that starts a new episode. A finding that no source reported - one the assessment derived, such as storage, protection, OS support or connector state - is over only when every source of the run was read well.

Delivery state lives in its own SQLite database (`KEEP_DIGEST_STATE_DB`), with one bounded record per channel and day: retries are bounded, a send that may or may not have arrived is held as uncertain and never sent twice, and two racing workers cannot duplicate a dispatch. A retry sends what is true when it runs: a finding that was fixed or acknowledged meanwhile is not repeated, and when nothing is left the record closes without a send. What an uncertain send may have said stays quiet at that severity and below, while the uncertainty itself keeps being surfaced - reported with exit code 1 - until each of its items is acknowledged or its episode is over, or until the records age out of the retention window. Dated operator acknowledgements (`KEEP_ACKNOWLEDGEMENTS_FILE`, a private JSON file) quiet an item until it escalates or recurs in a new episode. Message payloads carry findings, severities, actions and reviewed links only - no serials, machine ids or addresses; every text from a source stays on one line; and every link passes the same reviewed-host gate as the page and API.
