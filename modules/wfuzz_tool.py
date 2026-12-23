import os, re, shutil, subprocess, tempfile
from core.colors import Colors

def run(engine, url):
    wf = engine.cfg.resolve_tool("wfuzz") or shutil.which("wfuzz")
    wl = engine.cfg.get("wordlists.wfuzz") or engine.cfg.get("wordlists.dirs", "wordlists/dirs.txt")
    if not wf or not os.path.exists(wl): return
    p = url.split("://"); origin = f"{p[0]}://{p[1].split('/')[0]}" if len(p) > 1 else "https://" + url.split("/")[0]
    try:
        proc = subprocess.run([wf, "-u", f"{origin}/FUZZ", "-w", wl, "--hc", "404", "-Z"], capture_output=True, text=True, timeout=180)
        for m in re.finditer(r'(\d{3})\s+.*?"([^"]+)"', proc.stdout or ""):
            path = "/" + m.group(2).lstrip("/")
            sev = "high" if any(x in path.lower() for x in (".git",".env","admin","backup","config")) else "info"
            if engine.loot: engine.loot.add_file({"path": path, "status": int(m.group(1)), "snippet": "", "source": "wfuzz"})
            if sev != "info": engine.find(title=f"wfuzz path: {path}", severity=sev, module="wfuzz", target=origin+path, description=f"HTTP {m.group(1)}", evidence=path, remediation="Restrict exposed resource.")
    except Exception as ex: engine.log(f"wfuzz error: {ex}")
