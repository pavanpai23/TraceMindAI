import hashlib
import hmac
import re
import threading
import time
from collections import defaultdict, deque


TOKEN_PATTERN = re.compile(r"^[\x21-\x7e]{32,4096}$")
AGENT_ID_PATTERN = re.compile(r"^[a-f0-9]{32}$")


def hash_agent_token(token):
    if not isinstance(token, str) or not TOKEN_PATTERN.fullmatch(token):
        raise ValueError("Invalid agent token.")
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def verify_operator_token(candidate, expected):
    return (
        isinstance(candidate, str)
        and candidate.isascii()
        and isinstance(expected, str)
        and bool(expected)
        and hmac.compare_digest(candidate, expected)
    )


class AgentRateLimiter:
    def __init__(self, window_seconds=60, clock=time.monotonic):
        self.window_seconds = window_seconds
        self.clock = clock
        self._requests = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, key, limit):
        now = self.clock()
        with self._lock:
            requests = self._requests[key]
            while requests and now - requests[0] >= self.window_seconds:
                requests.popleft()
            if len(requests) >= limit:
                retry_after = max(
                    1,
                    int(self.window_seconds - (now - requests[0]) + 0.999),
                )
                return False, retry_after
            requests.append(now)
            if len(self._requests) > 2048:
                for key_name, values in list(self._requests.items()):
                    while (
                        values
                        and now - values[0] >= self.window_seconds
                    ):
                        values.popleft()
                    if not values:
                        self._requests.pop(key_name, None)
            return True, 0

    def reset(self):
        with self._lock:
            self._requests.clear()
