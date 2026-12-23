import shutil, subprocess
from core.colors import Colors

def run(engine, url):
    cx = engine.cfg.resolve_tool("commix") or shutil.which("commix")
    if not cx: return
    try:
        proc = subprocess.run([cx, f"--url={url}", "--batch", "--level=2", "--verbose"], capture_output=True, text=True, timeout=240)
        for line in ((proc.stdout or "") + (proc.stderr or "")).splitlines():
            if "injectable" in line.lower():
                engine.find(title="Commix: command injection", severity="critical", module="commix", target=url, description=line.strip()[:250], evidence=line.strip()[:200], remediation="Never pass user input to shell; use subprocess arrays.")
    except Exception as ex: engine.log(f"commix error: {ex}")
