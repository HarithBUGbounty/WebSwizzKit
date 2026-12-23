from core.colors import Colors

_WORDLISTS = """===== WORDLISTS — DEFAULTS VS CUSTOM =====
Bundled defaults: wordlists/users.txt (~55), passwords.txt (~75), dirs.txt (~100), rules.txt (hashcat).
Prompts like: passlist [wordlists/passwords.txt]> — Enter uses default, typing a path uses yours.
rockyou: /usr/share/wordlists/rockyou.txt
To make defaults: edit config.json "wordlists": {"users":..., "passwords":..., "dirs":...}
Generate your own: option [11] Wordlist.
=========================================="""

_PATATOR = """===== PATATOR — PROMPTS =====
[5] target (ip/host), service (ssh/ftp/smb/mysql/rdp/http-basic/http-form/...), port [default].
username (single) or blank -> userlist [wordlists/users.txt].
passlist [wordlists/passwords.txt], threads [16].
http-basic/form also asks login url and form fields (user=U&pass=P).
Hits -> loot/<target>/creds.json + critical finding. Auto-tried later by [10] Evil-WinRM.
Ctrl+C stops cleanly.======================================="""

_CONFIG = """===== CONFIG PATHS =====
Resolve order: config.json paths.* / paths.web_tools.* then PATH.
Example: "paths": {"web_tools": {"nuclei": "/opt/tools/nuclei"}}
Missing tool logs [!] <tool> not found — skipping and pipeline continues.
Report header shows tools_used / tools_missing.=========================================="""

_ROOT = """===== ROOT =====
sudo needed: [2] Exploiting, [3] SYN/UDP-spoof, [6] Mimikatz, [8] Keylogger, [9] CF bypass.
No root: [1] Web, [3] HTTP/slowloris, [4] Mr Holmes, [5] Patator, [7] Hashcat, [10] Evil-WinRM, [11] Wordlist, [12] Guide.
Run: python WebSwizzKit.py  |  sudo python WebSwizzKit.py======================================"""

_REPORT = """===== REPORT FORMATS =====
After run: json / txt / html / all -> output/<target>_<timestamp>.<ext>.
Contains: header (tools_used/missing), extra blocks, severity summary (critical/high/medium/low/info), findings (title, severity, module, source, target, description, evidence, fix).
Option 1 report = summary + findings only. Sensitive info/files via check menu [2] and [3].=================================="""

_LOOT = """===== LOOT =====
loot/<target>/: creds.json, sensitive.json, technology.json, files.json, osint.json, keystrokes.json.
Shared chain: Patator/Mimikatz/Keylogger -> creds -> Hashcat -> Evil-WinRM.
Option 1 sensitive/tech/ports/files accumulate in same folder.====================================="""

_CHAINING = """===== CHAINING =====
[5] Patator -> creds -> [10] Evil-WinRM
[6] Mimikatz -> ntlm hashes -> [7] Hashcat -> plaintext -> [10] Evil-WinRM
[1] Web -> CVEs -> msf_web_exploit
[2] Exploit session -> [6] Mimikatz kiwi
[8] Keylogger -> captured creds -> loot -> [10] Evil-WinRM========================================="""

_SECTIONS = [
    ("1", "wordlists", "Wordlists — defaults vs custom", _WORDLISTS),
    ("2", "patator", "Patator — prompts explained", _PATATOR),
    ("3", "config", "Config paths — off-PATH tools", _CONFIG),
    ("4", "root", "Root — which options need sudo", _ROOT),
    ("5", "report", "Report formats — json/txt/html/all", _REPORT),
    ("6", "loot", "Loot — shared data store", _LOOT),
    ("7", "chaining", "Chaining — cross-tool flows", _CHAINING),
]
_BY_KEY = {k: (n, t, b) for k, n, t, b in _SECTIONS}
_BY_NAME = {n: (k, t, b) for k, n, t, b in _SECTIONS}

def _menu():
    print()
    Colors.header("--- GUIDE — usage guide ---")
    for k, _n, t, _b in _SECTIONS:
        print(f"  [{k}] {t}")
    print("  [0] back")
    Colors.header("---------------------------")

def _print_section(title, body):
    print()
    Colors.header("=" * 60)
    Colors.header(title)
    Colors.header("=" * 60)
    print()
    print(body.rstrip())
    print()

def show():
    while True:
        _menu()
        try:
            choice = input(Colors.prompt("select> ")).strip()
        except (KeyboardInterrupt, EOFError):
            print()
            return
        if choice in ("", "0"):
            return
        entry = _BY_KEY.get(choice)
        if not entry:
            Colors.warn(f"bad choice: {choice!r}")
            continue
        _n, title, body = entry
        _print_section(title, body)
        try:
            input(Colors.prompt("press Enter to return to menu> "))
        except (KeyboardInterrupt, EOFError):
            print()
            return

def section(name):
    entry = _BY_NAME.get(name)
    if not entry:
        return False
    _k, title, body = entry
    _print_section(title, body)
    return True
