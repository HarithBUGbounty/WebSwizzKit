import os, shutil, subprocess, tempfile, re
from core.colors import Colors

def run(engine, url):
    sq = engine.cfg.resolve_tool("sqlninja") or shutil.which("sqlninja")
    if not sq or "?" not in url: return
    tmp = tempfile.mktemp(suffix=".ini")
    try:
        host = url.split("/")[2]
        path = "/" + "/".join(url.split("/")[3:])
        open(tmp, "w").write(f"[sqlninja]\nmode = t\nhost = {host}\nurl = {path}\nbackend = mssql\n")
        proc = subprocess.run([sq, "-f", tmp, "-v"], capture_output=True, text=True, timeout=240)
        txt = (proc.stdout or "") + (proc.stderr or "")
        if "vulnerable" in txt.lower():
            engine.find(title="Sqlninja: SQL injection confirmed (MSSQL)", severity="critical", module="sqlninja", target=url, description="sqlninja confirmed SQL injection", evidence=txt[:200], remediation="Parameterized queries; disable xp_cmdshell.")
        os.remove(tmp)
    except Exception as ex: engine.log(f"sqlninja error: {ex}")
