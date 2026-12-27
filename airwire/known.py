"""Remembers the devices on each network, so a new one stands out.

Stored in a small JSON file in the home folder: hardware address, the name you gave
it, and when it was seen. Nothing about what a device did is ever written.
"""

import json
import os
from pathlib import Path

from .names import clean

MAX_DEVICES = 1000


def default_path() -> Path:
    return Path.home() / ".airwire" / "devices.json"


class Known:
    def __init__(self, path: Path | None = None):
        self.path = path or default_path()
        self.networks: dict[str, dict] = {}
        self.problem = None
        try:
            data = json.loads(self.path.read_text("utf-8"))
            for key, network in data["networks"].items():
                self.networks[str(key)] = {
                    "learned": bool(network["learned"]),
                    "devices": {str(mac): self._entry(entry)
                                for mac, entry in network["devices"].items()}}
        except FileNotFoundError:
            pass
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            self.networks = {}
            self.problem = f"Couldn't read the list of known devices: {exc}"
            try:  # keep the damaged file instead of writing over it
                os.replace(self.path, self.path.with_suffix(".damaged.json"))
            except OSError:
                pass

    @staticmethod
    def _entry(entry) -> dict:
        return {"name": clean(entry.get("name") or "", 40) or None,
                "mine": bool(entry.get("mine")), "first": float(entry["first"]),
                "last": float(entry["last"])}

    def network(self, key: str) -> dict:
        return self.networks.setdefault(key, {"learned": False, "devices": {}})

    def save(self) -> None:
        try:
            self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            fresh = self.path.with_suffix(".tmp")
            fresh.unlink(missing_ok=True)
            # Only this user may read it (on Windows the home folder sees to that).
            handle = os.open(fresh, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with open(handle, "w", encoding="utf-8") as out:
                json.dump({"version": 1, "networks": self.networks}, out, indent=1)
            os.replace(fresh, self.path)
            self.problem = None
        except OSError as exc:
            self.problem = f"Couldn't save the list of known devices: {exc}"
