"""Short-lived, process-local cache for public homepage data only."""

from copy import deepcopy
from threading import Lock
from time import monotonic


class PublicDataCache:
    def __init__(self, ttl_seconds):
        self.ttl_seconds = ttl_seconds
        self._lock = Lock()
        self._data = None
        self._expires_at = 0

    def get(self, loader):
        # Serialize refreshes so simultaneous visitors don't all query the DB.
        with self._lock:
            if self._data is None or monotonic() >= self._expires_at:
                data = loader()  # Failed queries must not become cached results.
                self._data = deepcopy(data)
                self._expires_at = monotonic() + self.ttl_seconds
            # The view normalizes/mutates products; never share those mutations.
            return deepcopy(self._data)
