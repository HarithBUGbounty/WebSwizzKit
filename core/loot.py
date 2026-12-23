import json
import os
import re


def safe_name(target):
    return re.sub(r"[^A-Za-z0-9._-]", "_", target)[:80] or "unknown"


class Loot:
    def __init__(self, target, loot_root="loot"):
        self.target = target
        self.dir = os.path.join(loot_root, safe_name(target))
        os.makedirs(self.dir, exist_ok=True)
        self._creds = self._load("creds.json", [])
        self._sensitive = self._load("sensitive.json", {})
        self._technology = self._load("technology.json", {})
        self._files = self._load("files.json", [])
        self._osint = self._load("osint.json", {})
        self._keystrokes = self._load("keystrokes.json", [])

    def _load(self, name, default):
        p = os.path.join(self.dir, name)
        if os.path.exists(p):
            try:
                with open(p, encoding="utf-8") as f:
                    return json.load(f)
            except Exception:
                return default
        return default

    def _save(self, name, data):
        p = os.path.join(self.dir, name)
        try:
            with open(p, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, default=str)
        except Exception:
            pass

    def add_cred(self, entry):
        self._creds.append(entry)
        self._save("creds.json", self._creds)

    def get_creds(self):
        return list(self._creds)

    def add_sensitive(self, key, value):
        if isinstance(value, list):
            existing = self._sensitive.get(key, [])
            seen = list(existing)
            for v in value:
                if v not in seen:
                    seen.append(v)
            self._sensitive[key] = seen
        else:
            if value not in (None, ""):
                self._sensitive[key] = value
        self._save("sensitive.json", self._sensitive)

    def get_sensitive(self):
        return dict(self._sensitive)

    def set_technology(self, tech):
        self._technology.update(tech)
        self._save("technology.json", self._technology)

    def get_technology(self):
        return dict(self._technology)

    def add_file(self, entry):
        self._files.append(entry)
        self._save("files.json", self._files)

    def get_files(self):
        return list(self._files)

    def add_osint(self, entry):
        items = self._osint.setdefault("items", [])
        items.append(entry)
        self._save("osint.json", self._osint)

    def get_osint(self):
        return dict(self._osint)

    def add_keystroke(self, entry):
        self._keystrokes.append(entry)
        self._save("keystrokes.json", self._keystrokes)

    def get_keystrokes(self):
        return list(self._keystrokes)

    def __repr__(self):
        return f"Loot(target={self.target!r}, dir={self.dir!r})"
