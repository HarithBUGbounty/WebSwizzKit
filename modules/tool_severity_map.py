import re

_RULES = [
    (re.compile(r"(sql\s*inject|command\s*inject|remote\s*code|rce|backdoor|lfi|rfi|xxe|upload)", re.I), "critical"),
    (re.compile(r"(xss|cross[\s-]?site|traversal|phpinfo|\.git|\.env|config|credentials|auth\s*bypass)", re.I), "high"),
    (re.compile(r"(csrf|open\s*redirect|outdated|old\s*version|cve-|vulnerable|ssl|tls)", re.I), "medium"),
    (re.compile(r"(header|missing|disclose|banner|cookie|trace)", re.I), "low"),
]
_FIX = {"critical":"Patch immediately; audit input handling; rotate exposed creds.","high":"Restrict exposure; encode input; remove leaked files.","medium":"Patch component; add CSRF/allowlist protections.","low":"Add missing headers/flags.","info":"Review finding."}

def classify(tool, text):
    t = (tool or "").lower()
    if t == "nuclei":
        s = str(text or "").strip().lower()
        if s in ("critical","high","medium","low","info"): return s
    raw = str(text or "")
    for rx, sev in _RULES:
        if rx.search(raw): return sev
    return "info"

def remediation(tool, sev, text=""):
    return _FIX.get((sev or "info").lower(), _FIX["info"])

def classify_and_fix(tool, text):
    s = classify(tool, text); return s, remediation(tool, s, text)

def tool_severity(tool, text):
    return classify(tool, text)
