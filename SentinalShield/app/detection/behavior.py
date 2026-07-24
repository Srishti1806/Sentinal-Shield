from collections import defaultdict
from datetime import datetime, timedelta


class BehaviorDetector:

    def __init__(self):
        self.activity = defaultdict(list)

        # Number of suspicious requests
        self.threshold = 5

        # Time window (seconds)
        self.window = 60

    def analyze(self, ip):

        now = datetime.now()

        self.activity[ip] = [
            t for t in self.activity[ip]
            if now - t < timedelta(seconds=self.window)
        ]

        self.activity[ip].append(now)

        if len(self.activity[ip]) >= self.threshold:

            return {
                "detected": True,
                "attack": "behavior_anomaly",
                "severity": "Medium",
                "reason": "Repeated suspicious requests detected"
            }

        return {
            "detected": False
        }