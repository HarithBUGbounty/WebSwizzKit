import json
import os
import shutil

DEFAULT = {
    "general": {"user_agent": "WebSwizzKit/1.0", "http_timeout": 10, "threads": 20},
    "paths": {
        "nmap": "nmap", "msfrpcd": "msfrpcd", "evilwinrm": "evil-winrm",
        "mr_holmes": "", "patator": "patator", "mimikatz": "", "hashcat": "hashcat",
        "ps2exe": "", "mingw": "x86_64-w64-mingw32-gcc", "wix": "candle",
        "web_tools": {
            "subfinder": "subfinder", "recon_ng": "recon-ng", "katana": "katana",
            "ffuf": "ffuf", "wfuzz": "wfuzz", "nuclei": "nuclei", "nikto": "nikto",
            "wapiti": "wapiti", "sqlninja": "sqlninja", "commix": "commix",
            "whatweb": "whatweb", "wafw00f": "wafw00f",
        },
    },
    "msfrpc": {"host": "127.0.0.1", "port": 55552, "user": "msf", "pass": ""},
    "wordlists": {
        "users": "wordlists/users.txt", "passwords": "wordlists/passwords.txt",
        "dirs": "wordlists/dirs.txt", "rules": "wordlists/rules.txt",
        "wfuzz": "wordlists/dirs.txt", "ffuf": "wordlists/dirs.txt",
        "nuclei_templates": "",
    },
    "exploit": {"auto": True, "auxiliary_auto": True, "jitter_ms": 0, "max_concurrent": 1, "scope": []},
    "web": {"tool_timeout": 120, "wapiti_level": 1, "nikto_maxtime": 300},
    "dos": {"default_threads": 200, "default_duration": 60, "syn_spoof": False},
    "cf_bypass": {
        "detect_timeout": 10,
        "origin_sources": ["crt.sh", "dnsdumpster", "hackertarget"],
        "alt_ports": [8443, 2053, 2083, 2087, 2096, 8080, 8880],
        "vectors": "auto",
    },
    "shell": {"timeout": 30, "session_poll": 2, "hoaxshell_port": 8080, "hoaxshell_interval": 5},
    "keylogger": {"lhost": "0.0.0.0", "lport": 8080, "interval_ms": 50, "persistence": "none", "amsi_bypass": True},
    "winrm": {"ports": [5985, 5986], "ssl_verify": False, "timeout": 15},
    "osint": {"mr_holmes_proxy": "", "mr_holmes_timeout": 60},
    "output": {"dir": "output", "loot_dir": "loot", "audit_log": "output/audit.log"},
}


def _deep_merge(base: dict, override: dict) -> dict:
    result = dict(base)
    for k, v in override.items():
        if k in result and isinstance(result[k], dict) and isinstance(v, dict):
            result[k] = _deep_merge(result[k], v)
        else:
            result[k] = v
    return result


class Config:
    def __init__(self, data: dict):
        self.data = data

    @classmethod
    def load(cls, path: str = "config.json") -> "Config":
        if os.path.exists(path):
            try:
                with open(path, encoding="utf-8") as f:
                    user = json.load(f)
                merged = _deep_merge(DEFAULT, user)
            except Exception:
                merged = dict(DEFAULT)
        else:
            merged = dict(DEFAULT)
            try:
                with open(path, "w", encoding="utf-8") as f:
                    json.dump(DEFAULT, f, indent=2)
            except Exception:
                pass
        return cls(merged)

    def get(self, dotted: str, default=None):
        cur = self.data
        for part in dotted.split("."):
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                return default
        return cur

    def set(self, dotted: str, value) -> None:
        parts = dotted.split(".")
        cur = self.data
        for p in parts[:-1]:
            cur = cur.setdefault(p, {})
        cur[parts[-1]] = value

    def resolve_tool(self, name: str):
        val = self.get(f"paths.{name}")
        if not val:
            val = self.get(f"paths.web_tools.{name}")
        if not val:
            return None
        if os.sep in val or (os.name == "nt" and ":" in val):
            return val if os.path.exists(val) else None
        return shutil.which(val)

    def output_dir(self) -> str:
        d = self.get("output.dir", "output")
        os.makedirs(d, exist_ok=True)
        return d

    def loot_dir(self) -> str:
        d = self.get("output.loot_dir", "loot")
        os.makedirs(d, exist_ok=True)
        return d

    @property
    def user_agent(self) -> str:
        return self.get("general.user_agent", "WebSwizzKit/1.0")

    @property
    def timeout(self) -> int:
        return int(self.get("general.http_timeout", 10))

    @property
    def threads(self) -> int:
        return int(self.get("general.threads", 20))

    def __getattr__(self, name):
        if name in self.data:
            return self.data[name]
        raise AttributeError(name)

    def __repr__(self) -> str:
        return f"Config(sections={list(self.data.keys())})"
