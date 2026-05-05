import hashlib
import json
import random
import string
from typing import List, Dict


class Event:
    def __init__(self, device_id: str, event_type: str):
        self.device_id = device_id
        self.event_type = event_type
        self.timestamp = random.randint(1000000000, 2000000000)  # Simulated timestamp
        self.prev_hash = None
        self.hash = None

    def compute_hash(self):
        data = f"{self.device_id}{self.event_type}{self.timestamp}{self.prev_hash}"
        self.hash = hashlib.sha256(data.encode()).hexdigest()

    def to_dict(self):
        return {
            "device_id": self.device_id,
            "event_type": self.event_type,
            "event_time": self.timestamp,
            "prev_hash": self.prev_hash,
            "hash": self.hash
        }
