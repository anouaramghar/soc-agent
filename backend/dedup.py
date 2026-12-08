"""Drop repeated alerts: the same (rule_id, srcip) within a time window (T09).

The window starts at the first alert let through and is not extended by
duplicates, so a long attack still reaches the agent once per window.

Checking and remembering are two steps: the API remembers a key only once the
alert is really queued, so an alert refused with 503 is not a duplicate later.
"""

import time
from collections.abc import Callable

Key = tuple[str, str | None]


class Deduplicator:
    """Remember when each (rule_id, srcip) was last let through."""

    def __init__(self, window_seconds: float = 60, clock: Callable[[], float] = time.monotonic):
        self.window = window_seconds
        self.clock = clock
        self._passed_at: dict[Key, float] = {}
        self._pruned_at = clock()

    def is_duplicate(self, rule_id: str, srcip: str | None) -> bool:
        """True if this key was let through less than one window ago."""
        passed_at = self._passed_at.get((rule_id, srcip))
        return passed_at is not None and self.clock() - passed_at < self.window

    def remember(self, rule_id: str, srcip: str | None) -> None:
        """Start a window for this key: call it once the alert is queued."""
        now = self.clock()
        self._passed_at[(rule_id, srcip)] = now
        # Forget expired keys at most once per window, so memory stays small.
        if now - self._pruned_at >= self.window:
            self._passed_at = {k: t for k, t in self._passed_at.items() if now - t < self.window}
            self._pruned_at = now
