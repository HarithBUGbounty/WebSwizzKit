import os, re, shutil, subprocess, time
from core import cleanup as Cleanup
from core.colors import Colors

def _detect(target):
    t = (target or "").strip()
    if "@" in t and "." in t.split("@")[-1] and " " not in t: return "email"
    if t.startswith("+") or (t.isdigit() and len(t) >= 7): return "phone"
    if "." in t and " " not in t: return "domain"
    return "username"

def _resolve(engine):
    p = engine.cfg.get("paths.mr_holmes", "")
    for c in ([p] if p else []) + [shutil.which("MrHolmes.py"), shutil.which("mr-holmes"), os.path.expanduser("~/Mr.Holmes/MrHolmes.py"), "/opt/Mr.Holmes/MrHolmes.py"]:
        if c and os.path.isfile(c): return c
    return None

def run(engine, target, use_proxy=False):
    itype = _detect(target)
    engine.log(f"mr.holmes: {target} ({itype}) proxy={'on' if use_proxy else 'off'}")
    mh = _resolve(engine)
    if not mh:
        Colors.warn("mr_holmes not found — clone https://github.com/Lucksi/Mr.Holmes and set paths.mr_holmes")
        return
    opt = {"domain":"1","username":"2","phone":"3","email":"4"}.get(itype, "1")
    cmd = ["python3", mh] if mh.endswith(".py") else [mh]
    try:
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1, encoding="utf-8", errors="ignore")
    except Exception as ex:
        Colors.err(f"mr.holmes launch failed: {ex}"); return
    Cleanup.register(proc)
    time.sleep(1.5)
    try:
        if proc.stdin:
            proc.stdin.write("\n".join([opt, target] + [""]*6 + ["exit"]) + "\n"); proc.stdin.flush()
    except Exception: pass
    try:
        proc.wait(timeout=int(engine.cfg.get("osint.mr_holmes_timeout", 240)))
    except subprocess.TimeoutExpired:
        proc.kill()
    out = (proc.stdout.read() if proc.stdout else "") or ""
    whois = {}; emails = set(); socials = set()
    for line in out.splitlines():
        m = re.search(r"(Registrar|Organization|Country|Creation\s*Date|Name\s*Server[s]?|Registrant)\s*[:\-]\s*(.+)", line, re.I)
        if m: whois[m.group(1).lower().replace(" ","_")] = m.group(2).strip()
        for e in re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", line):
            if not e.lower().startswith(("noreply","no-reply","test@")): emails.add(e)
        m = re.search(r"\[(?:\+|✓)\]\s*([^\n]{3,40}?)\s*(?:found|match|exists|account)", line, re.I)
        if m: socials.add(m.group(1).strip())
    if engine.loot:
        if emails: engine.loot.add_sensitive("emails", sorted(emails)[:30])
        if whois: engine.loot.add_sensitive("whois", whois)
        if socials: engine.loot.add_sensitive("social_accounts", sorted(socials)[:30])
        engine.loot.add_osint({"target": target, "input_type": itype, "whois": whois, "emails": sorted(emails), "socials": sorted(socials), "proxy_used": use_proxy})
    if whois: engine.find(title=f"OSINT: WHOIS for {target}", severity="info", module="mr_holmes", target=target, description=str(whois)[:300], source="mr.holmes:whois", confidence="lead")
    if emails: engine.find(title=f"OSINT: {len(emails)} email(s) for {target}", severity="info", module="mr_holmes", target=target, description=", ".join(sorted(emails)[:8]), source="mr.holmes:email", confidence="lead")
    if socials: engine.find(title=f"OSINT: {len(socials)} social profile(s)", severity="info", module="mr_holmes", target=target, description=", ".join(sorted(socials)[:8]), source="mr.holmes:social", confidence="lead")
    engine.extra_blocks["osint"] = {"target": target, "input_type": itype, "proxy_used": use_proxy, "whois": whois, "emails": sorted(emails)[:20], "socials": sorted(socials)[:20]}
