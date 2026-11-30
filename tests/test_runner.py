import math
import threading

import pytest

from keep.model import SourceError, SourceState
from keep.runner import Runner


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
