import os, re, shutil, subprocess, tempfile
from core import cleanup as Cleanup
from core.colors import Colors

_MAP = {"ssh":"ssh_login","ftp":"ftp_login","telnet":"telnet_login","smb":"smb_login","mysql":"mysql_login","mssql":"mssql_login","ldap":"ldap_login","pop3":"pop3_login","imap":"imap_login","rdp":"rdp_login","vnc":"vnc_login","http-basic":"http_fuzz","http-form":"http_fuzz"}
_PORT = {"ssh":22,"ftp":21,"telnet":23,"smb":445,"mysql":3306,"mssql":1433,"ldap":389,"pop3":110,"imap":143,"rdp":3389,"vnc":5900,"http-basic":80,"http-form":80}
_RE = re.compile(r"(?:login:\s*(\S+)\s+password:\s*(\S+)|user=(\S+)\s+password=(\S+))", re.I)

def _resolve(engine):
    return engine.cfg.resolve_tool("patator") or shutil.which("patator")

def run(engine, target, service, port=0, userlist=None, passlist=None, autonomous=True, threads=16, http_url=None, http_form=None):
    svc = (service or "").lower().strip()
    if svc not in _MAP: Colors.warn(f"patator: unsupported service {service}"); return []
    pat = _resolve(engine)
    if not pat: Colors.warn("patator not found"); return []
    port = int(port or _PORT.get(svc, 0))
    ul = userlist or engine.cfg.get("wordlists.users", "wordlists/users.txt")
    pl = passlist or engine.cfg.get("wordlists.passwords", "wordlists/passwords.txt")
    if not os.path.exists(ul) or not os.path.exists(pl): Colors.warn("patator: wordlist missing"); return []
    mod = _MAP[svc]
    if svc == "http-basic":
        if not http_url: Colors.warn("patator: http_url required"); return []
        cmd = [pat, mod, f"url={http_url}", "method=GET", f"0={ul}", f"1={pl}", "header=Authorization: Basic $(printf %s:%s $0 $1 | base64)", "-x", "ignore:code=401"]
    elif svc == "http-form":
        if not http_url or not http_form: Colors.warn("patator: http_url and http_form required"); return []
        cmd = [pat, mod, f"url={http_url}", "method=POST", f"body={http_form}", f"0={ul}", f"1={pl}", "-x", "ignore:code=401"]
    else:
        cmd = [pat, mod, f"host={target}", f"port={port}", "user=FILE0", "password=FILE1", f"0={ul}", f"1={pl}"]
    cmd += ["-t", str(threads), "--timeout", "15"]
    engine.log(f"patator {svc}: {target}:{port}")
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1, encoding="utf-8", errors="ignore")
    except Exception as ex:
        Colors.err(f"patator launch failed: {ex}"); return []
    Cleanup.register(proc)
    try:
        out, _ = proc.communicate(timeout=int(engine.cfg.get("patator.timeout", 300)))
    except subprocess.TimeoutExpired:
        proc.kill(); out, _ = proc.communicate()
    hits, seen = [], set()
    for line in (out or "").splitlines():
        m = _RE.search(line)
        if m:
            u, p = (m.group(1), m.group(2)) if m.group(1) else (m.group(3), m.group(4))
            if (u, p) not in seen: seen.add((u, p)); hits.append((u, p))
    for u, p in hits:
        if engine.loot: engine.loot.add_cred({"user": u, "secret": p, "kind": "password", "source": f"patator:{svc}", "service": svc, "port": port, "target": target})
        engine.find(title=f"Valid {svc} creds: {u}@{target}", severity="critical", module="patator", target=target, description=f"{svc} login ok via patator port {port}", evidence=f"{u}:{p}", remediation="Rotate credential; restrict service.")
    engine.extra_blocks.setdefault("patator", []).append({"service": svc, "target": target, "port": port, "found": len(hits)})
    if not hits: Colors.err(f"patator {svc}: no valid creds")
    return [{"user": u, "password": p} for u, p in hits]
