import os, re, shutil, subprocess, tempfile
from core import cleanup as Cleanup
from core.colors import Colors

def _resolve(engine):
    return engine.cfg.resolve_tool("hashcat") or shutil.which("hashcat")

def _collect(engine, spec):
    if spec.get("kind") == "file":
        p = spec.get("path", "")
        if not p or not os.path.exists(p): return []
        out = []
        for line in open(p, encoding="utf-8", errors="ignore"):
            line = line.strip()
            if line and not line.startswith("#"):
                out.append({"hash": line.split(":")[-1], "user": line.split(":")[0] if ":" in line else "", "target": spec.get("target", "")})
        return out
    if not engine.loot: return []
    return [{"hash": c.get("secret", ""), "user": c.get("user", ""), "target": c.get("target", "")} for c in engine.loot.get_creds() if re.match(r"^[0-9a-fA-F]{32,}$", c.get("secret", ""))]

def run(engine, source_spec):
    hc = _resolve(engine)
    if not hc: Colors.warn("hashcat not found"); return
    hashes = _collect(engine, source_spec or {})
    if not hashes: Colors.err("hashcat: no hashes to crack"); return
    tmp = tempfile.mkdtemp(prefix="swk_hc_")
    hf, pot = os.path.join(tmp, "h.txt"), os.path.join(tmp, "hc.pot")
    with open(hf, "w", encoding="utf-8") as f:
        for h in hashes: f.write(h["hash"] + "\n")
    wl = engine.cfg.get("wordlists.passwords", "wordlists/passwords.txt")
    for extra in (["-a", "0", hf, wl], ["-a", "3", hf, "?d?d?d?d?d?d?d?d"]):
        if not os.path.exists(wl) and extra[0] == "-a" and extra[1] == "0": continue
        try:
            proc = subprocess.Popen([hc, "-m", "1000", "--potfile-path", pot, "--quiet", "--force"] + extra, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            Cleanup.register(proc)
            proc.wait(timeout=300)
        except Exception: pass
    cracked = []
    if os.path.exists(pot):
        for line in open(pot, encoding="utf-8", errors="ignore"):
            if ":" in line:
                h, p = line.strip().split(":", 1); cracked.append((h, p))
    by_hash = {h["hash"].lower(): h for h in hashes}
    for h, p in cracked:
        orig = by_hash.get(h.lower(), {})
        u = orig.get("user", ""); t = orig.get("target") or engine.target
        if engine.loot: engine.loot.add_cred({"user": u or "(unknown)", "secret": p, "kind": "password", "source": "hashcat", "target": t})
        engine.find(title=f"Cracked hash: {u or h[:12]}", severity="critical", module="hashcat", target=t, description="Hashcat cracked NTLM hash", evidence=f"{u}:{p}", remediation="Rotate password; add MFA.")
    engine.extra_blocks["hashcat"] = {"cracked": len(cracked), "total_hashes": len(hashes)}
    if not cracked: Colors.err("hashcat: no hashes cracked")
    try: shutil.rmtree(tmp, ignore_errors=True)
    except Exception: pass
