# src/keep: the program

Read the root `AGENTS.md` first. `collectors/` read one source each, `runner.py` and `storage.py` keep the readings, `inventory.py` joins them into devices, `page.py`, `api.py` and `digest.py` show them.

Last checked against the code: 2026-12-27.

## Test

- One file: `uv run pytest tests/test_<name>.py`. The database tests skip without `pg_config` on PATH and as root, so read the skip count.
- CI runs both ruff commands on the whole repo. An import that sorts one line too low fails there while your test passes (#124).

## What a merge does

Nothing by itself: a deployment installs `requirements.txt` and picks its commit elsewhere. A change of `inventory.sql` must be applied before the new program runs; `README.md` has the order for publisher and readers.

## Collectors fail closed

- A collector that cannot reach its source, cannot authenticate, times out, or gets a malformed or partial response raises `SourceError`. It never returns a partial list, and Keep never reports the device as healthy, up to date or free of vulnerabilities.
- Missing data is never zero. "0 pending updates" and "0 known vulnerabilities" are claims that need a successful read behind them. `parse.count` keeps absent and zero apart.
- Every external call goes through `keep.net.fetch_json`, which holds the timeouts, the TLS rules and the fixed failure reasons. A collector never opens its own connection.
- An error is recorded with the source and the reason, and a later success does not erase it from history.
- Each collector has a test that feeds it a failure (timeout, auth error, bad payload) and asserts that the failure is reported.
- A new collector goes into `collectors_from_env` in `web.py`; the scheduled run uses the same list.

## Traps

- A new field of a reading goes through `_serialize_observation` and `_deserialize_observation` in `runner.py`. The snapshot file and the shared database both use the pair; a field left out is gone after a restart.
- A placeholder serial, machine ID or hardware address is the same on many devices and joins them into one. Read identities through `collectors/parse.py`, and let an ID that different devices share join nothing (#130).
- Judge everything first, then choose. A rule that picked the newest or the first item hid a critical match behind a clean neighbor, in the image scans (#124) and in the product notices (#130). An item that cannot be compared never clears a device and never hides a match.
- The digest must judge by the same evidence as the pages: the readings, the supported systems and the reviewed notices. Without the last two its message left out what the page showed (#130).
- A report can expire between two polls. Invalidate the inventory view and the owner index together when their protection evidence expires.
- The runner tests in memory also hold readings with no fields. A direct field lookup stops the polling loop; treat an absent field as unknown (#113).
- What leaves the house holds no address: names, links and an appliance's own words can each carry one. Send text through the filters in `digest.py` and test a new kind of address there (#128).
- For a hardware address in a test use `fixtures.mac`. A literal one passes the scan of the patch and fails the scan of the whole file (#118).
- A fixture that writes a SQLite file commits before the reader opens it: use the connection as a context manager (#118).
