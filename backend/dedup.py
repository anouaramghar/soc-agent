"""Drop repeated alerts: the same (rule_id, srcip) within a time window (T09).

The window starts at the first alert let through and is not extended by
duplicates, so a long attack still reaches the agent once per window.
"""

import time
from collections.abc import Callable


class Deduplicator:
    """Remember when each (rule_id, srcip) was last let through."""

    def __init__(self, window_seconds: float = 60, clock: Callable[[], float] = time.monotonic):
        self.window = window_seconds
        self.clock = clock
        self._passed_at: dict[tuple[str, str | None], float] = {}

    def is_new(self, rule_id: str, srcip: str | None) -> bool:
        """True the first time a key is seen in a window, False for its duplicates."""
        now = self.clock()
        # Forget keys whose window is over, so memory stays small during long runs.
        self._passed_at = {k: t for k, t in self._passed_at.items() if now - t < self.window}
        key = (rule_id, srcip)
        if key in self._passed_at:
            return False
        self._passed_at[key] = now
        return True
