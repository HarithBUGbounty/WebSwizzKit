import json, os, re, shutil, subprocess, tempfile
from core.colors import Colors

_RULES = [(re.compile(r"\.(git|env|aws|svn)|wp-config|credentials", re.I), "critical"), (re.compile(r"\.(bak|zip|sql|old)|phpinfo|server-status|actuator", re.I), "high"), (re.compile(r"(^|/)(admin|login|panel|dashboard|swagger|test|dev)", re.I), "medium"), (re.compile(r"robots\.txt|sitemap", re.I), "low")]

def _cls(p):
    for rx, s in _RULES:
        if rx.search(p): return s
    return "info"

def run(engine, url):
    ff = engine.cfg.resolve_tool("ffuf") or shutil.which("ffuf")
    wl = engine.cfg.get("wordlists.ffuf") or engine.cfg.get("wordlists.dirs", "wordlists/dirs.txt")
    if not ff or not os.path.exists(wl): return
    p = url.split("://"); origin = f"{p[0]}://{p[1].split('/')[0]}" if len(p) > 1 else "https://" + url.split("/")[0]
    tmp = tempfile.mktemp(suffix=".json")
    try:
        subprocess.run([ff, "-u", f"{origin}/FUZZ", "-w", wl, "-mc", "200,204,301,302,307,401,403,500", "-of", "json", "-o", tmp, "-s"], capture_output=True, timeout=180)
        if os.path.exists(tmp):
            data = json.load(open(tmp, encoding="utf-8", errors="ignore"))
            for r in data.get("results") or []:
                path = "/" + str(r.get("input",{}).get("FUZZ","")).lstrip("/")
                sev = _cls(path)
                if engine.loot: engine.loot.add_file({"path": path, "status": r.get("status",0), "snippet": "", "source": "ffuf"})
                if sev != "info":
                    engine.find(title=f"ffuf path: {path}", severity=sev, module="ffuf", target=origin+path, description=f"HTTP {r.get('status')} len={r.get('length')}", evidence=f"path={path}", remediation="Restrict/remove exposed resource.")
            os.remove(tmp)
    except Exception as ex: engine.log(f"ffuf error: {ex}")
