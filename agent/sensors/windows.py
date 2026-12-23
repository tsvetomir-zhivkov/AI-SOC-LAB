"""Small time-window helpers for rule-based sensors (no LLM)."""
from collections import defaultdict, deque


class Window:
    """Remembers items per key for the last `seconds` (for example: flows per source IP)."""

    def __init__(self, seconds, max_items=20000):
        self.seconds = seconds
        self.max_items = max_items                   # per key, so one noisy IP can't eat memory
        self._data = defaultdict(deque)

    def add(self, key, item, now):
        q = self._data[key]
        q.append((now, item))
        if len(q) > self.max_items:
            q.popleft()

    def items(self, key, now):
        """Items for `key` that are younger than the window."""
        q = self._data.get(key)
        if q is None:
            return []
        while q and now - q[0][0] > self.seconds:
            q.popleft()
        return [item for _, item in q]

    def keys(self, now):
        """All keys that still have items; empty keys are forgotten."""
        for key in list(self._data):
            if not self.items(key, now):
                del self._data[key]
        return list(self._data)


class Cooldown:
    """Allows one report per key every `seconds`, so a long attack is not reported 100 times."""

    def __init__(self, seconds):
        self.seconds = seconds
        self._last = {}

    def ready(self, key, now):
        """True (and starts the cooldown) if `key` was not reported recently."""
        if now - self._last.get(key, float("-inf")) < self.seconds:
            return False
        self._last[key] = now
        if len(self._last) > 10000:                  # forget very old keys
            cutoff = now - self.seconds
            self._last = {k: t for k, t in self._last.items() if t > cutoff}
        return True
