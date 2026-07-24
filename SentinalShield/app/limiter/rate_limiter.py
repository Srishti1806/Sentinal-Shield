import time
from collections import defaultdict


class RateLimiter:

    def __init__(self):
        self.requests = defaultdict(list)

        # Maximum requests allowed
        self.max_requests = 10

        # Time window in seconds
        self.time_window = 60

    def check_limit(self, ip):

        current_time = time.time()

        # Remove old requests
        self.requests[ip] = [
            request_time
            for request_time in self.requests[ip]
            if current_time - request_time < self.time_window
        ]

        # Add current request
        self.requests[ip].append(current_time)

        # Check limit
        if len(self.requests[ip]) > self.max_requests:
            return {
                "blocked": True,
                "reason": "Too many requests (Possible Brute Force Attack)"
            }

        return {
            "blocked": False
        }