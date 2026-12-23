import shutil, subprocess
from core.colors import Colors

def run(engine, url):
    s = engine.cfg.resolve_tool("subfinder") or shutil.which("subfinder")
    if not s: return
    dom = url.split("://")[-1].split("/")[0]
    try:
        proc = subprocess.run([s, "-d", dom, "-silent"], capture_output=True, text=True, timeout=120)
        subs = sorted({l.strip().lower() for l in (proc.stdout or "").splitlines() if "." in l})
        if subs:
            if engine.loot: engine.loot.add_sensitive("subdomains", subs[:300])
            engine.find(title=f"Subdomains enumerated: {dom} ({len(subs)})", severity="info", module="subfinder", target=url, description=", ".join(subs[:15]), source="subfinder")
            engine.extra_blocks["subfinder"] = {"domain": dom, "found": len(subs)}
    except Exception as ex: engine.log(f"subfinder error: {ex}")
