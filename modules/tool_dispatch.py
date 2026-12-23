import os, shutil, subprocess
from core.colors import Colors

def _resolve(engine, name): return engine.cfg.resolve_tool(name) or shutil.which(name)
def run(engine, target, candidates, sessions=None):
    decisions = []
    creds = [c for c in (engine.loot.get_creds() if engine.loot else []) if c.get("target") == target]
    users = list({c.get("user") for c in creds if c.get("user")})
    pwds = list({c.get("secret") for c in creds if c.get("secret")})
    for c in candidates or []:
        svc = (c.get("service") or "").lower(); port = c.get("port", 0)
        if sessions and any(s.get("port") == port or s.get("service") == svc for s in sessions):
            decisions.append(f"{svc}/{port}: skip-session"); continue
        if svc in ("smb","winrm","rdp") or port in (445,3389,5985,5986):
            if users and pwds:
                try:
                    from modules import netexec_tools
                    netexec_tools.spray(engine, target, users, pwds, protocol=svc if svc in ("smb","winrm","rdp","mssql") else "smb")
                    decisions.append(f"{svc}/{port}: netexec spray"); continue
                except Exception: pass
            decisions.append(f"{svc}/{port}: smb enum")
            try:
                from modules import smb_enum; smb_enum.run(engine, target, port)
            except Exception: pass
        elif svc in ("ssh","ftp","telnet","mysql","mssql","ldap","pop3","imap","vnc"):
            decisions.append(f"{svc}/{port}: brute")
            try:
                from modules import brute; brute.run(engine, target, svc, port)
            except Exception: pass
        elif svc in ("http","https") or port in (80,443,8080,8443):
            prod = f"{c.get('product','')} {c.get('version','')}".strip()
            decisions.append(f"{svc}/{port}: searchsploit {prod}")
            try:
                from modules import searchsploit; searchsploit.run(engine, target, prod or svc)
            except Exception: pass
        else:
            decisions.append(f"{svc}/{port}: manual")
    engine.extra_blocks["tool_dispatch"] = decisions
    return {"decisions": decisions}
