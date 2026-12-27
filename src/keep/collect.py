"""Publish one scheduled poll, or exit without polling if another writer owns it."""

import logging
import os

import psycopg

from keep.runner import Runner
from keep.storage import ReadingStore
from keep.web import collectors_from_env, poll_interval

log = logging.getLogger("keep.collect")


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s %(message)s")
    dsn = os.environ.get("KEEP_INVENTORY_DSN")
    if not dsn:
        log.error("KEEP_INVENTORY_DSN is required for scheduled collection")
        return 1
    try:
        runner = Runner(collectors_from_env(), poll_interval(), store=ReadingStore(dsn))
        published = runner.publish_once()
    except (psycopg.Error, ValueError, TypeError) as error:
        log.error("publication failed: %s", type(error).__name__)
        return 1
    if published is False:
        log.warning("publication refused: expired claim or newer batch")
        return 1
    log.info("published" if published else "interval already claimed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
