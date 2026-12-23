import os, re, shutil, socket, subprocess
from core.colors import Colors

def _bin(engine, n): return engine.cfg.resolve_tool(n) or shutil.which(n)

def _run(engine, cmd, timeout=120):
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return (proc.stdout or "") + (proc.stderr or "")
    except Exception: return ""

def run(engine, target, port=445):
    out_all = []
    sc = _bin(engine, "smbclient")
    if sc:
        out_all.append(_run(engine, [sc, "-L", f"//{target}", "-N", "-p", str(port)]))
    e4 = _bin(engine, "enum4linux")
    if e4:
        out_all.append(_run(engine, [e4, "-a", target]))
    rpc = _bin(engine, "rpcclient")
    if rpc:
        out_all.append(_run(engine, [rpc, "-N", "-U", "", "-p", str(port), target, "-c", "enumdomusers;enumdomgroups"]))
    txt = "\n".join(out_all)
    users = list(dict.fromkeys(re.findall(r"user:\[([^\]]+)\]", txt)))
    shares = [m.group(1) for m in re.finditer(r"^\s*(\S+)\s+Disk", txt, re.M)]
    if shares: engine.find(title=f"SMB shares exposed: {target} ({len(shares)})", severity="high", module="smb_enum", target=target, description=", ".join(shares[:10]), remediation="Disable anonymous SMB; restrict share ACLs.")
    if users:
        if engine.loot: engine.loot.add_sensitive("users_smb", users[:80])
        engine.find(title=f"SMB users enumerated: {target} ({len(users)})", severity="medium", module="smb_enum", target=target, description=", ".join(users[:10]), remediation="Disable anon RPC enum.")
