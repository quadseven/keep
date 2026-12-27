"""Only adjacent positive polls add time. Unknown evidence cannot confirm a fix."""

from datetime import datetime

from keep.model import Observation, UpdateEpisode

type Episodes = dict[tuple[str, str], UpdateEpisode]


def advance(
    previous: Episodes, last_attempt: datetime | None, at: datetime, observations: list[Observation]
) -> Episodes:
    # Source identity is implicit in the enclosing record. Count-only feeds
    # identify a backlog by category. Firmware also supplies a target version.
    current = previous.copy()
    for item in observations:
        for metric in ("updates_critical", "updates_other", "firmware_pending"):
            value = getattr(item, metric, None)
            if value is None:
                continue
            key = (item.ref, metric)
            if not value:
                current.pop(key, None)
                continue
            target = item.firmware_target if metric == "firmware_pending" else None
            current[key] = _confirm(previous.get(key), target, last_attempt, at)
    return current


def _confirm(
    episode: UpdateEpisode | None, target: str | None, last_attempt: datetime | None, at: datetime
) -> UpdateEpisode:
    if episode is None or episode.target != target:
        return UpdateEpisode(target, 0, at)
    seconds = episode.seconds
    if last_attempt == episode.confirmed_at:
        seconds += (at - episode.confirmed_at).total_seconds()
    return UpdateEpisode(target, seconds, at)
