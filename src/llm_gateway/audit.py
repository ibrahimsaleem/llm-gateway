import hashlib
import json
import threading
import time


class AuditLog:
    """JSONL, one line per request. Never stores prompt or completion text, only hashes and counts."""

    def __init__(self, path=None):
        self.path, self.lock, self.mem = path, threading.Lock(), []

    def write(self, **fields):
        rec = {"ts": round(time.time(), 3), **fields}
        line = json.dumps(rec, sort_keys=True)
        with self.lock:
            self.mem.append(rec)
            if self.path:
                with open(self.path, "a", encoding="utf-8") as fh:
                    fh.write(line + "\n")


def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:16]
