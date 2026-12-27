import json
import logging
import math
import threading
from datetime import UTC, datetime

import psycopg
import pytest

from keep import collect, inventory
from keep import runner as runner_mod
from keep.model import Kind, Observation, SourceError, SourceRecord, SourceState
from keep.runner import FAILURES_KEPT, Runner
from keep.storage import Claim


class Fake:
    name = "Fake"

    def __init__(self, results, missing=()):
        self.results = list(results)
        self.needed = list(missing)

    def missing(self):
        return self.needed

    def collect(self):
        result = self.results.pop(0)
        if isinstance(result, Exception):
            raise result
        return result


def test_an_unconfigured_source_is_named_and_not_called():
    runner = Runner([Fake([], missing=["KEEP_X"])], 60)
    runner.collect_once()
    [record], failures = runner.snapshot()
    assert record.state is SourceState.NOT_CONFIGURED and "KEEP_X" in record.reason
    assert not failures


def test_a_failure_is_recorded_with_its_reason():
    runner = Runner([Fake([SourceError("timed out")])], 60)
    runner.collect_once()
    [record], failures = runner.snapshot()
    assert record.state is SourceState.FAILED and record.reason == "timed out"
    assert failures[0].source == "Fake" and failures[0].reason == "timed out"


def test_a_crash_is_a_failure_and_never_leaks_its_message():
    runner = Runner([Fake([ValueError("TEST-SECRET in message")])], 60)
    runner.collect_once()
    [record], _ = runner.snapshot()
    assert record.state is SourceState.FAILED and record.reason == "collector error: ValueError"


def test_a_failure_keeps_the_last_good_reading():
    runner = Runner([Fake([["reading"], SourceError("timed out")])], 60)
    runner.collect_once()
    runner.collect_once()
    [record], _ = runner.snapshot()
    assert record.state is SourceState.FAILED and record.observations == ["reading"]
    assert record.last_success is not None


def test_a_later_success_does_not_erase_a_failure():
    runner = Runner([Fake([SourceError("timed out"), ["reading"]])], 60)
    runner.collect_once()
    runner.collect_once()
    [record], failures = runner.snapshot()
    assert record.state is SourceState.OK and record.reason is None
    assert len(failures) == 1


def test_one_bad_source_does_not_stop_the_next():
    good = Fake([["reading"]])
    good.name = "Good"
    runner = Runner([Fake([RuntimeError("boom")]), good], 60)
    runner.collect_once()
    records, _ = runner.snapshot()
    assert records[1].state is SourceState.OK


def test_collectors_run_concurrently():
    barrier = threading.Barrier(2, timeout=2.0)

    class BarrierCollector:
        def __init__(self, name):
            self.name = name

        def missing(self):
            return []

        def collect(self):
            barrier.wait()
            return [self.name]

    runner = Runner([BarrierCollector("First"), BarrierCollector("Second")], 60)
    runner.collect_once()
    records, failures = runner.snapshot()
    assert not failures
    assert [record.state for record in records] == [SourceState.OK, SourceState.OK]
    assert [record.observations for record in records] == [["First"], ["Second"]]


@pytest.mark.parametrize("interval", [0, -5, 59.9, math.nan, math.inf, -math.inf])
def test_an_interval_that_would_spin_or_stall_the_loop_is_refused(interval):
    # Zero, negative and nan make Event.wait return at once, so every pass
    # would call each source again with no pause; inf raises inside wait and
    # kills the collector thread after one pass.
    with pytest.raises(ValueError, match="KEEP_COLLECT_INTERVAL_SECONDS"):
        Runner([Fake([])], interval)


@pytest.mark.parametrize("interval", [60, 900.0])
def test_a_sane_interval_is_kept(interval):
    assert Runner([Fake([])], interval).interval == interval


def test_a_credential_with_a_trailing_newline_never_reaches_the_log(caplog):
    from keep.collectors.unifi import UnifiCollector
    from test_net import Server, http

    server = Server(http(200, b'{"meta": {"rc": "ok"}, "data": []}'))
    collector = UnifiCollector(f"https://127.0.0.1:{server.port}", "TEST-KEY-0001\n", server.pem)
    runner = Runner([collector], 60)
    try:
        with caplog.at_level("DEBUG"):
            runner.collect_once()
    finally:
        server.close()
    [record], _ = runner.snapshot()
    assert record.state is SourceState.FAILED
    assert record.reason == "refused: header X-API-KEY has a control character"
    assert "TEST-KEY-0001" not in caplog.text
    assert not server.thread.is_alive()


class StepStopEvent(threading.Event):
    """Stop event that lets a fixed number of loop passes run without sleeping."""

    def __init__(self, max_passes: int):
        super().__init__()
        self.max_passes = max_passes
        self.wait_timeouts: list[float | None] = []

    def wait(self, timeout: float | None = None) -> bool:
        self.wait_timeouts.append(timeout)
        if len(self.wait_timeouts) >= self.max_passes:
            self.set()
            return True
        return False


def test_start_runs_initial_collection_and_stops_cleanly():
    collected = threading.Event()

    class SignalingCollector:
        name = "Signaling"

        def __init__(self):
            self.calls = 0

        def missing(self):
            return []

        def collect(self):
            self.calls += 1
            collected.set()
            return ["reading-1"]

    collector = SignalingCollector()
    runner = Runner([collector], 60)
    [initial], initial_failures = runner.snapshot()
    assert initial.state is SourceState.PENDING
    assert initial.last_attempt is None
    assert initial.last_success is None
    assert not initial_failures

    try:
        runner.start()
        assert collected.wait(timeout=2.0)
        assert runner.thread.is_alive()
        assert runner.thread.daemon is True
        assert runner.thread.name == "keep-runner"
    finally:
        runner.stop.set()
        runner.thread.join(timeout=2.0)

    assert not runner.thread.is_alive()
    assert collector.calls == 1
    [record], failures = runner.snapshot()
    assert record.state is SourceState.OK
    assert record.reason is None
    assert record.observations == ["reading-1"]
    assert record.last_attempt is not None
    assert record.last_success is not None
    assert not failures


def test_start_skips_collection_when_already_stopped():
    class CountingCollector:
        name = "Counting"

        def __init__(self):
            self.calls = 0

        def missing(self):
            return []

        def collect(self):
            self.calls += 1
            return ["reading"]

    collector = CountingCollector()
    runner = Runner([collector], 60)
    runner.stop.set()
    runner.start()
    runner.thread.join(timeout=2.0)

    assert not runner.thread.is_alive()
    assert collector.calls == 0
    [record], failures = runner.snapshot()
    assert record.state is SourceState.PENDING
    assert record.last_attempt is None
    assert not failures


def test_stop_during_in_flight_collection_exits_after_current_pass():
    started = threading.Event()
    release = threading.Event()

    class BlockingCollector:
        name = "Blocking"

        def __init__(self):
            self.calls = 0

        def missing(self):
            return []

        def collect(self):
            self.calls += 1
            started.set()
            assert release.wait(timeout=2.0)
            return ["finished"]

    collector = BlockingCollector()
    runner = Runner([collector], 60)
    try:
        runner.start()
        assert started.wait(timeout=2.0)
        runner.stop.set()
        release.set()
        runner.thread.join(timeout=2.0)
    finally:
        runner.stop.set()
        release.set()
        runner.thread.join(timeout=2.0)

    assert not runner.thread.is_alive()
    assert collector.calls == 1
    [record], failures = runner.snapshot()
    assert record.state is SourceState.OK
    assert record.observations == ["finished"]
    assert not failures


def test_loop_schedules_periodic_collections_with_configured_interval():
    class SequenceCollector:
        name = "Periodic"

        def __init__(self):
            self.calls = 0

        def missing(self):
            return []

        def collect(self):
            self.calls += 1
            return [f"pass-{self.calls}"]

    collector = SequenceCollector()
    runner = Runner([collector], 90.0)
    stop = StepStopEvent(max_passes=3)
    runner.stop = stop

    try:
        runner.start()
        runner.thread.join(timeout=2.0)
    finally:
        runner.stop.set()
        runner.thread.join(timeout=2.0)

    assert not runner.thread.is_alive()
    assert collector.calls == 3
    assert stop.wait_timeouts == [90.0, 90.0, 90.0]
    [record], failures = runner.snapshot()
    assert record.state is SourceState.OK
    assert record.observations == ["pass-3"]
    assert not failures


def test_loop_survives_collector_errors_and_recovers_on_next_pass():
    flaky = Fake([SourceError("timed out"), RuntimeError("TEST-SECRET crash"), ["recovered"]])
    flaky.name = "Flaky"
    steady = Fake([["pass-1"], ["pass-2"], ["pass-3"]])
    steady.name = "Steady"

    runner = Runner([flaky, steady], 60.0)
    stop = StepStopEvent(max_passes=3)
    runner.stop = stop

    try:
        runner.start()
        runner.thread.join(timeout=2.0)
    finally:
        runner.stop.set()
        runner.thread.join(timeout=2.0)

    assert not runner.thread.is_alive()
    assert stop.wait_timeouts == [60.0, 60.0, 60.0]
    records, failures = runner.snapshot()
    by_name = {record.name: record for record in records}

    assert by_name["Flaky"].state is SourceState.OK
    assert by_name["Flaky"].reason is None
    assert by_name["Flaky"].observations == ["recovered"]
    assert by_name["Flaky"].last_success is not None

    assert by_name["Steady"].state is SourceState.OK
    assert by_name["Steady"].observations == ["pass-3"]

    assert [(failure.source, failure.reason) for failure in failures] == [
        ("Flaky", "timed out"),
        ("Flaky", "collector error: RuntimeError"),
    ]
    assert all("TEST-SECRET" not in failure.reason for failure in failures)


def test_empty_collectors_list_runs_and_stops_cleanly():
    runner = Runner([], 60)
    runner.collect_once()
    assert runner.snapshot() == ([], [])

    stop = StepStopEvent(max_passes=1)
    runner.stop = stop
    try:
        runner.start()
        runner.thread.join(timeout=2.0)
    finally:
        runner.stop.set()
        runner.thread.join(timeout=2.0)

    assert not runner.thread.is_alive()
    assert stop.wait_timeouts == [60]
    assert runner.snapshot() == ([], [])


def test_failure_history_is_bounded_by_failures_kept():
    total = FAILURES_KEPT + 5
    runner = Runner([Fake([SourceError(f"error-{index}") for index in range(total)])], 60)
    for _ in range(total):
        runner.collect_once()

    [record], failures = runner.snapshot()
    assert record.state is SourceState.FAILED
    assert len(failures) == FAILURES_KEPT
    assert failures[0].reason == "error-5"
    assert failures[-1].reason == f"error-{total - 1}"


def test_snapshot_returns_isolated_copies():
    runner = Runner([Fake([SourceError("timed out"), ["reading"]])], 60)
    runner.collect_once()
    runner.collect_once()

    records, failures = runner.snapshot()
    records[0].state = SourceState.FAILED
    records[0].reason = "mutated"
    failures.clear()

    fresh_records, fresh_failures = runner.snapshot()
    assert fresh_records[0].state is SourceState.OK
    assert fresh_records[0].reason is None
    assert len(fresh_failures) == 1


def test_generation_increments_on_unconfigured_and_success():
    collector = Fake([["reading-1"]])
    runner = Runner([collector], 60)

    records, failures, generation = runner.snapshot_with_generation()
    assert (generation, records[0].state, failures) == (0, SourceState.PENDING, [])

    collector.needed = ["KEEP_FAKE_KEY"]
    runner.collect_once()
    records, failures, generation = runner.snapshot_with_generation()
    assert (generation, records[0].state, failures) == (1, SourceState.NOT_CONFIGURED, [])

    collector.needed = []
    runner.collect_once()
    records, failures, generation = runner.snapshot_with_generation()
    assert (generation, records[0].state, records[0].observations) == (
        2,
        SourceState.OK,
        ["reading-1"],
    )


def test_generation_increments_on_source_error_and_crash():
    collector = Fake([SourceError("timed out"), RuntimeError("boom")])
    runner = Runner([collector], 60)

    runner.collect_once()
    records, failures, generation = runner.snapshot_with_generation()
    assert (generation, records[0].state, len(failures)) == (1, SourceState.FAILED, 1)

    runner.collect_once()
    records, failures, generation = runner.snapshot_with_generation()
    assert (generation, records[0].state, len(failures)) == (2, SourceState.FAILED, 2)
    assert records[0].reason == "collector error: RuntimeError"


def test_snapshot_with_generation_returns_isolated_copies():
    collector = Fake([SourceError("timed out")])
    runner = Runner([collector], 60)
    runner.collect_once()

    records, failures, generation = runner.snapshot_with_generation()
    records[0].state = SourceState.OK
    failures.clear()

    fresh_records, fresh_failures, fresh_generation = runner.snapshot_with_generation()
    assert fresh_generation == generation == 1
    assert fresh_records[0].state is SourceState.FAILED
    assert len(fresh_failures) == 1


def _sample_observations(source: str = "Fake") -> list[Observation]:
    observed = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
    seen = datetime(2026, 6, 1, 11, 45, tzinfo=UTC)
    return [
        Observation(
            source=source,
            ref="ep-0001",
            observed_at=observed,
            kind=Kind.COMPUTER,
            name="workstation.example",
            detail="Linux 6.12",
            serial="TEST-SERIAL-0001",
            machine_id="TEST-MID-0001",
            macs=("00:00:5e:00:53:01", "00:00:5e:00:53:02"),
            online=True,
            last_seen=seen,
            updates_critical=0,
            updates_other=None,
            vulns_critical=0,
            vulns_other=2,
            reboot_required=False,
            firmware_pending=None,
            firmware_target=None,
            link="https://console.example/devices/ep-0001",
        ),
        Observation(
            source=source,
            ref="ap-0001",
            observed_at=observed,
            kind=Kind.NETWORK_DEVICE,
            name="ap-office.example",
            detail="Access Point",
            serial="TEST-SERIAL-0002",
            machine_id=None,
            macs=("00:00:5e:00:53:10",),
            online=False,
            last_seen=None,
            updates_critical=None,
            updates_other=None,
            vulns_critical=None,
            vulns_other=None,
            reboot_required=None,
            firmware_pending=True,
            firmware_target="7.1.0",
            link="https://console.example/devices/ap-0001",
        ),
        Observation(
            source=source,
            ref="TEST-POD-UID-0001:app",
            observed_at=observed,
            kind=Kind.WORKLOAD,
            name="web-1",
            detail="container app in namespace test",
            online=True,
            last_seen=seen,
            image_digest="sha256:" + "a1b2c3d4" * 8,
            parent_ref="TEST-RS-UID-0001",
            parent_name="web",
            link="https://console.example/workloads/web-1",
        ),
    ]


def test_snapshot_cache_round_trips_all_observation_fields(tmp_path):
    cache_path = tmp_path / "snapshot.json"
    expected = _sample_observations("Fake")
    first = Runner([Fake([expected])], 60, cache_path=cache_path)
    first.collect_once()
    [saved_record], _ = first.snapshot()
    assert list(tmp_path.iterdir()) == [cache_path]

    restarted = Runner([Fake([])], 60, cache_path=cache_path)
    [restored], failures = restarted.snapshot()
    assert not failures
    assert restored == SourceRecord(
        name="Fake",
        state=SourceState.PENDING,
        observations=expected,
        last_success=saved_record.last_success,
        last_attempt=None,
        reason="cached reading; awaiting live poll",
    )
    assert isinstance(restored.observations[0].macs, tuple)
    assert restored.observations[2].image_digest == "sha256:" + "a1b2c3d4" * 8
    assert restored.observations[2].parent_ref == "TEST-RS-UID-0001"
    assert restored.observations[2].parent_name == "web"
    assert restored.observations[2].kind is Kind.WORKLOAD
    assert restored.observations[0].updates_critical == 0
    assert restored.observations[0].updates_other is None


def _fail_closed_observations() -> list[Observation]:
    observed = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
    return [
        Observation(
            source="Fake",
            ref="ep-clean",
            observed_at=observed,
            kind=Kind.COMPUTER,
            name="clean.example",
            serial="TEST-SERIAL-0010",
            machine_id="TEST-MID-0010",
            macs=("00:00:5e:00:53:20",),
            online=True,
            last_seen=observed,
            updates_critical=0,
            updates_other=0,
            vulns_critical=0,
            vulns_other=0,
            reboot_required=False,
        ),
        Observation(
            source="Fake",
            ref="ep-attn",
            observed_at=observed,
            kind=Kind.COMPUTER,
            name="attn.example",
            serial="TEST-SERIAL-0011",
            machine_id="TEST-MID-0011",
            macs=("00:00:5e:00:53:21",),
            online=True,
            last_seen=observed,
            updates_critical=1,
            updates_other=0,
            vulns_critical=0,
            vulns_other=0,
            reboot_required=False,
        ),
    ]


def _seed_fail_closed_cache(cache_path):
    observations = _fail_closed_observations()
    first = Runner([Fake([observations])], 60, cache_path=cache_path)
    first.collect_once()
    return Runner([Fake([observations])], 60, cache_path=cache_path)


def _has_stale_gap(device) -> bool:
    return any("stale" in gap for gap in device.gaps)


def test_restored_snapshot_is_fail_closed_before_live_poll(tmp_path):
    cache_path = tmp_path / "snapshot.json"
    now = datetime(2026, 6, 1, 12, 5, tzinfo=UTC)
    restarted = _seed_fail_closed_cache(cache_path)

    restored_records, _ = restarted.snapshot()
    assert restored_records[0].state is not SourceState.OK
    view = inventory.build(restored_records, now)
    assert not view.healthy
    [unknown_device] = view.unknown
    [attention_device] = view.attention
    assert (unknown_device.name, attention_device.name) == ("clean.example", "attn.example")
    assert _has_stale_gap(unknown_device)
    assert _has_stale_gap(attention_device)


def test_restored_snapshot_recovers_after_live_poll_succeeds(tmp_path):
    cache_path = tmp_path / "snapshot.json"
    now = datetime(2026, 6, 1, 12, 5, tzinfo=UTC)
    restarted = _seed_fail_closed_cache(cache_path)

    restarted.collect_once()
    live_records, _ = restarted.snapshot()
    assert live_records[0].state is SourceState.OK
    assert live_records[0].reason is None
    view = inventory.build(live_records, now)
    assert not view.unknown
    [healthy_device] = view.healthy
    [attention_device] = view.attention
    assert (healthy_device.name, attention_device.name) == ("clean.example", "attn.example")
    assert not attention_device.gaps


@pytest.mark.parametrize(
    "raw_text",
    [
        "{not-valid-json",
        json.dumps([]),
        json.dumps({"version": 2, "sources": {}}),
        json.dumps({"version": True, "sources": {}}),
        json.dumps({"version": 1, "sources": []}),
        json.dumps({"version": 1, "sources": {"Fake": "bad"}}),
        json.dumps(
            {
                "version": 1,
                "sources": {
                    "Fake": {
                        "last_success": "2026-06-01T12:00:00",
                        "observations": [],
                    }
                },
            }
        ),
        json.dumps(
            {
                "version": 1,
                "sources": {
                    "Fake": {
                        "last_success": "2026-06-01T12:00:00+00:00",
                        "observations": [
                            {
                                "source": "Fake",
                                "ref": "ep-1",
                                "observed_at": "2026-06-01T12:00:00+00:00",
                                "kind": "computer",
                                "name": "host.example",
                                "updates_critical": True,
                            }
                        ],
                    }
                },
            }
        ),
        json.dumps(
            {
                "version": 1,
                "sources": {
                    "Fake": {
                        "last_success": "2026-06-01T12:00:00+00:00",
                        "observations": [
                            {
                                "source": "Other",
                                "ref": "ep-1",
                                "observed_at": "2026-06-01T12:00:00+00:00",
                                "kind": "computer",
                                "name": "host.example",
                            }
                        ],
                    }
                },
            }
        ),
    ],
)
def test_corrupt_or_malformed_cache_logs_warning_and_starts_empty(tmp_path, caplog, raw_text):
    cache_path = tmp_path / "snapshot.json"
    cache_path.write_text(raw_text, encoding="utf-8")

    with caplog.at_level("WARNING"):
        runner = Runner([Fake([])], 60, cache_path=cache_path)

    [record], failures = runner.snapshot()
    assert record.state is SourceState.PENDING
    assert record.reason is None
    assert record.observations == []
    assert record.last_success is None
    assert not failures
    assert "cache_load_failed" in caplog.text


def test_missing_cache_file_logs_warning_and_creates_parent_dirs_on_save(tmp_path, caplog):
    cache_path = tmp_path / "nested" / "state" / "snapshot.json"
    obs = _sample_observations("Fake")

    with caplog.at_level("WARNING"):
        runner = Runner([Fake([obs])], 60, cache_path=cache_path)

    assert "cache_load_failed" in caplog.text
    [initial], _ = runner.snapshot()
    assert initial.observations == []

    runner.collect_once()
    assert cache_path.is_file()
    restarted = Runner([Fake([])], 60, cache_path=cache_path)
    [restored], _ = restarted.snapshot()
    assert restored.observations == obs


def test_cache_path_none_writes_nothing_and_preserves_default_behavior(tmp_path):
    runner = Runner([Fake([["reading"]])], 60)
    assert runner.cache_path is None
    runner.collect_once()
    [record], failures = runner.snapshot()
    assert record.state is SourceState.OK
    assert record.observations == ["reading"]
    assert not failures
    assert list(tmp_path.iterdir()) == []


def test_cache_write_error_logs_warning_without_failing_collection(tmp_path, caplog):
    unwritable = tmp_path / "existing_dir"
    unwritable.mkdir()
    obs = _sample_observations("Fake")
    runner = Runner([Fake([obs])], 60, cache_path=unwritable)

    with caplog.at_level("WARNING"):
        runner.collect_once()

    [record], failures = runner.snapshot()
    assert record.state is SourceState.OK
    assert record.observations == obs
    assert not failures
    assert "cache_save_failed" in caplog.text


@pytest.mark.parametrize(
    ("value", "required", "match"),
    [
        (None, True, "missing required timestamp"),
        (123, True, "timestamp must be a string"),
        (123, False, "timestamp must be a string"),
    ],
)
def test_parse_dt_rejects_missing_required_and_non_string(value, required, match):
    with pytest.raises(ValueError, match=match):
        runner_mod._parse_dt(value, required=required)


@pytest.mark.parametrize(
    ("validator", "data", "key", "match"),
    [
        (runner_mod._req_str, {"name": 123}, "name", "name must be a string"),
        (runner_mod._opt_str, {"detail": 123}, "detail", "detail must be a string or null"),
        (runner_mod._opt_bool, {"online": "yes"}, "online", "online must be a boolean or null"),
    ],
)
def test_field_validators_reject_invalid_types(validator, data, key, match):
    with pytest.raises(ValueError, match=match):
        validator(data, key)


@pytest.mark.parametrize(
    "value",
    [
        "00:00:5e:00:53:01",
        ["00:00:5e:00:53:01", 123],
    ],
)
def test_parse_macs_rejects_non_list_and_non_string_items(value):
    with pytest.raises(ValueError, match="macs must be a list of strings"):
        runner_mod._parse_macs(value)


def test_deserialize_observation_rejects_non_dict():
    with pytest.raises(ValueError, match="observation must be an object"):
        runner_mod._deserialize_observation("not-a-dict", "unifi")


def test_deserialize_observation_rejects_none_observed_at(monkeypatch):
    monkeypatch.setattr(runner_mod, "_parse_dt", lambda value, *, required: None)
    raw = {"source": "Fake", "observed_at": "2026-06-01T12:00:00+00:00"}
    with pytest.raises(ValueError, match="observed_at is required"):
        runner_mod._deserialize_observation(raw, "Fake")


def test_serialize_snapshot_skips_empty_records():
    ts = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
    records = {
        "Empty": SourceRecord(name="Empty"),
        "Populated": SourceRecord(name="Populated", last_success=ts, observations=[]),
    }
    payload = runner_mod._serialize_snapshot(records)
    assert "Empty" not in payload["sources"]
    assert payload["sources"]["Populated"]["last_success"] == ts.isoformat()


def test_deserialize_source_rejects_non_list_observations():
    with pytest.raises(ValueError, match="observations must be a list"):
        runner_mod._deserialize_source("Fake", {"last_success": None, "observations": "bad"})


def test_deserialize_snapshot_rejects_non_string_source_key():
    with pytest.raises(ValueError, match="source name must be a string"):
        runner_mod._deserialize_snapshot({"version": 1, "sources": {123: {}}})


def test_load_cache_returns_early_when_cache_path_is_none():
    runner = Runner([Fake([])], 60)
    runner._load_cache()
    [record], failures = runner.snapshot()
    assert record.state is SourceState.PENDING
    assert record.observations == []
    assert record.last_success is None
    assert not failures


def test_load_cache_skips_unknown_and_empty_source_entries(tmp_path):
    cache_path = tmp_path / "snapshot.json"
    payload = {
        "version": 1,
        "sources": {
            "Unknown": {
                "last_success": "2026-06-01T12:00:00+00:00",
                "observations": [],
            },
            "Fake": {
                "last_success": None,
                "observations": [],
            },
        },
    }
    cache_path.write_text(json.dumps(payload), encoding="utf-8")

    runner = Runner([Fake([])], 60, cache_path=cache_path)
    [record], failures = runner.snapshot()
    assert record.state is SourceState.PENDING
    assert record.reason is None
    assert record.observations == []
    assert record.last_success is None
    assert not failures


class _Shelf:
    """A store that takes every batch and cannot clean up."""

    def __init__(self, dsn):
        self.batches = []

    def claim(self, interval):
        return Claim(1, datetime(2026, 1, 10, tzinfo=UTC), cleanup_due=True)

    def commit_batch(self, claim, attempts):
        self.batches.append(attempts)
        return True

    def prune(self, now):
        raise psycopg.errors.QueryCanceled("statement timeout")


def test_a_failed_clean_up_does_not_fail_a_pass_whose_readings_are_stored(caplog):
    shelf = _Shelf("")
    assert Runner([Fake([[]])], 900, store=shelf).publish_once() is True
    assert len(shelf.batches) == 1
    assert "inventory_cleanup_failed error=QueryCanceled" in caplog.text


def test_the_collector_command_says_what_it_did(monkeypatch, capfd):
    monkeypatch.setenv("KEEP_INVENTORY_DSN", "postgresql://localhost/test")
    monkeypatch.setattr(collect, "ReadingStore", _Shelf)
    monkeypatch.setattr(collect, "collectors_from_env", lambda: [Fake([[]])])
    # The command starts with no logging set up, which pytest has already done.
    monkeypatch.setattr(logging.getLogger(), "handlers", [])
    monkeypatch.setattr(logging.getLogger(), "level", logging.WARNING)
    assert collect.main() == 0
    assert "INFO keep.collect published" in capfd.readouterr().err
