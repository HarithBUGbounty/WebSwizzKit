import os, re, shutil, subprocess
from core.colors import Colors

def _bin(engine, n, alt=None):
    return engine.cfg.resolve_tool(n) or shutil.which(n) or (shutil.which(alt) if alt else None)

def run(engine, target, service, port=0):
    svc = (service or "").lower()
    ul = engine.cfg.get("wordlists.users", "wordlists/users.txt")
    pl = engine.cfg.get("wordlists.passwords", "wordlists/passwords.txt")
    if not os.path.exists(ul) or not os.path.exists(pl): return
    hydra = _bin(engine, "hydra")
    if not hydra: return
    hm = {"ssh":"ssh","ftp":"ftp","telnet":"telnet","mysql":"mysql","mssql":"mssql","rdp":"rdp","vnc":"vnc","pop3":"pop3","imap":"imap","ldap":"ldap2","smb":"smb"}.get(svc, svc)
    dp = port or {"ssh":22,"ftp":21,"telnet":23,"mysql":3306,"mssql":1433,"rdp":3389,"vnc":5900}.get(svc, 0)
    if not dp: return
    engine.log(f"brute {svc}/{dp}")
    try:
        proc = subprocess.run([hydra, "-L", ul, "-P", pl, "-t", "8", "-f", "-I", "-V", "-s", str(dp), target, hm], capture_output=True, text=True, timeout=300)
        out = (proc.stdout or "") + (proc.stderr or "")
        for m in re.finditer(r"login:\s*(\S+)\s+password:\s*(\S+)", out, re.I):
            u, p = m.groups()
            if engine.loot: engine.loot.add_cred({"user": u, "secret": p, "kind": "password", "source": f"hydra:{svc}", "service": svc, "port": dp, "target": target})
            engine.find(title=f"Valid {svc} creds: {u}@{target}", severity="critical", module="brute", target=target, description=f"{svc} brute via hydra", evidence=f"{u}:{p}", remediation="Rotate credential; restrict service.")
    except Exception as ex:
        engine.log(f"brute error: {ex}")
