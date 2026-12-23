import os, subprocess, tempfile, shutil
from core.colors import Colors

def run(engine, url):
    rng = engine.cfg.resolve_tool("recon_ng") or shutil.which("recon-ng")
    if not rng: return
    dom = url.split("://")[-1].split("/")[0]
    try:
        rc = tempfile.mktemp(suffix=".rc")
        open(rc, "w").write(f"workspaces create swk\nspool off\nmodules load recon/domains-hosts/hackertarget\noptions set SOURCE {dom}\nrun\nexit\n")
        proc = subprocess.run([rng, "-r", rc], capture_output=True, text=True, timeout=180)
        os.remove(rc)
        import re
        hosts = sorted({h.lower() for h in re.findall(r"([a-z0-9.-]+\." + re.escape(dom), (proc.stdout or "").lower())})
        if hosts and engine.loot: engine.loot.add_sensitive("subdomains", hosts[:200])
        engine.log(f"recon-ng: {len(hosts)} host(s)")
    except Exception as ex: engine.log(f"recon-ng error: {ex}")
