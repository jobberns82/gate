"""Logboek van wat er via Gate is gewijzigd."""
import json, logging, os, threading
from datetime import datetime, timezone

from .auth import write_private

log = logging.getLogger("gate")
KEEP = 300


class Journal:
    def __init__(self, path):
        self.path, self.lock = path, threading.Lock()

    def items(self):
        try:
            with open(self.path, encoding="utf-8") as f:
                return json.load(f)["items"]
        except FileNotFoundError:
            return []

    def add(self, title, name, ok, steps, error=""):
        """Een mislukt logboek mag een uitgevoerde wijziging nooit als mislukt melden."""
        entry = {"time": datetime.now(timezone.utc).isoformat(timespec="seconds"), "title": title,
                 "name": str(name)[:200], "ok": ok, "steps": steps, "error": error}
        try:
            with self.lock:
                write_private(self.path, {"items": [entry, *self.items()][:KEEP]})
        except (OSError, ValueError, KeyError):
            log.exception("Logboek opslaan mislukt")
