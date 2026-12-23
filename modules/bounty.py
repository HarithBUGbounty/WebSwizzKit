import re, socket, concurrent.futures
import requests
from urllib.parse import urlparse, urlunparse, parse_qs, urlencode

SENSITIVE_PATHS = {"/.git/config":"critical","/.git/HEAD":"high","/.env":"critical","/.env.local":"critical",".aws/credentials":"critical","/backup.zip":"high","/backup.sql":"high","/db.sql":"high","/phpinfo.php":"high","/wp-config.php":"critical","/server-status":"medium","/actuator/env":"high","/.DS_Store":"low","/config.php":"high","/config.json":"high","/admin":"medium","/admin/login":"medium","/wp-admin":"medium","/robots.txt":"info","/sitemap.xml":"info"}
PANELS = {"/admin","/admin/login","/wp-admin","/phpmyadmin","/server-status","/console","/debug"}
BACKUPS = [f"/{n}{e}" for n in ("index","config","backup","db","database","www","site") for e in ("",".bak",".old",".orig",".swp",".zip",".txt")]
SQL_ERR = ("sql syntax","mysql","sqlite","odbc","postgres","ora-0","syntax error","unterminated quoted","you have an error in your sql")
COMMON_PARAMS = ["id","q","search","file","page","url","path","cat","name","user","query","redirect","next","return","goto"]
SECRET_RE = re.compile(r"(?i)(api[_-]?key\s*[:=]\s*['\"]?[a-z0-9_\-]{16,}|AKIA[0-9A-Z]{16}|sk-[a-zA-Z0-9]{20,}|ghp_[a-zA-Z0-9]{36}|-----BEGIN (RSA|EC|OPENSSH) PRIVATE KEY-----)")
XSS = "<script>alert(1)</script>"
TRAV = ["../../../../etc/passwd","..%2f..%2f..%2f..%2fetc%2fpasswd","....//....//etc/passwd","../../../../windows/win.ini"]
TRAV_SIG = ["root:x:0:0","[extensions]","daemon:x:"]

class BountyHunter:
    def __init__(self, engine, url):
        self.e = engine
        self.url = url if "://" in url else "https://" + url
        p = urlparse(self.url)
        self.origin = f"{p.scheme}://{p.netloc}"
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": engine.cfg.user_agent})
        self.session.verify = False
        self.params = list(dict.fromkeys(list(parse_qs(p.query).keys()) + COMMON_PARAMS))[:8]
    def run_autonomous(self):
        self.e.log("bug bounty pipeline: autonomous (built-in probes)")
        self._paths(); self._backups(); self._listing(); self._sqli(); self._traversal(); self._xss(); self._redirect(); self._cors(); self._cookies(); self._secrets()
    def _fetch(self, path, headers=None, allow=True):
        u = path if path.startswith("http") else self.origin + path
        try:
            r = self.session.get(u, headers=headers, timeout=self.e.cfg.timeout, allow_redirects=allow)
            return r.status_code, r.content[:50000], dict(r.headers), str(r.url)
        except Exception:
            return 0, b"", {}, u
    def _inj(self, param, value):
        p = urlparse(self.url); q = parse_qs(p.query, keep_blank_values=True); q[param] = [value]
        return urlunparse((p.scheme, p.netloc, p.path, "", urlencode(q, doseq=True), ""))
    def _add(self, title, sev, target, desc, ev="", fix=""):
        self.e.find(title=title, severity=sev, module="bounty", target=target, description=desc, evidence=ev, remediation=fix, source="builtin")
    def _paths(self):
        def chk(p):
            s,b,_,_ = self._fetch(p); return p,s,b
        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
            for p,s,b in ex.map(chk, SENSITIVE_PATHS):
                if s == 200 and b:
                    sn = b[:150].decode("utf-8","ignore")
                    self.e.loot.add_file({"path":p,"status":s,"snippet":sn,"source":"builtin"})
                    self.e.loot.add_sensitive("exposed_panels" if p in PANELS else "exposed_files", [p])
                    self._add(f"Exposed path: {p}", SENSITIVE_PATHS[p], self.origin+p, f"HTTP 200 {len(b)} bytes", sn[:200], "Remove/restrict the file at the web server.")
    def _backups(self):
        def chk(p):
            s,b,_,_ = self._fetch(p); return p,s,b
        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
            for p,s,b in ex.map(chk, BACKUPS):
                if s == 200 and len(b) > 100:
                    self.e.loot.add_file({"path":p,"status":s,"snippet":b[:120].decode("utf-8","ignore"),"source":"builtin"})
                    self.e.loot.add_sensitive("exposed_files", [p])
                    self._add(f"Backup exposed: {p}", "high", self.origin+p, f"HTTP 200 {len(b)} bytes", b[:150].decode("utf-8","ignore"), "Delete backups from webroot; deny *.bak/*.zip at server.")
    def _listing(self):
        for p in ("/","/uploads/","/backups/"):
            s,b,_,_ = self._fetch(p)
            if s == 200 and b and ("index of /" in b.decode("utf-8","ignore").lower()):
                self.e.loot.add_sensitive("open_dirs", [p])
                self._add(f"Directory listing: {p}", "medium", self.origin+p, "Auto index exposed", "", "Disable autoindex.")
    def _sqli(self):
        for param in self.params:
            for payload in ("'", "1' OR '1'='1"):
                u = self._inj(param, payload); s,b,_,_ = self._fetch(u)
                low = b.decode("utf-8","ignore").lower()
                if any(x in low for x in SQL_ERR):
                    self._add(f"SQL injection: param `{param}`", "critical", u, f"DB error with payload {payload}", low[:300], "Parameterized queries.")
                    break
    def _traversal(self):
        for param in self.params[:6]:
            for payload in TRAV:
                u = self._inj(param, payload); s,b,_,_ = self._fetch(u); t = b.decode("utf-8","ignore")
                if any(x in t for x in TRAV_SIG):
                    self._add(f"Path traversal: param `{param}`", "critical", u, f"Payload {payload} leaked file", t[:250], "Allowlist paths; reject '..'.")
                    return
    def _xss(self):
        for param in self.params[:6]:
            u = self._inj(param, XSS); s,b,_,_ = self._fetch(u)
            if XSS in b.decode("utf-8","ignore"):
                self._add(f"Reflected XSS: param `{param}`", "high", u, "Payload reflected unescaped", b[:200].decode("utf-8","ignore"), "Context-aware encoding + CSP.")
    def _redirect(self):
        for param in ("redirect","next","url","return","goto","dest"):
            u = self._inj(param, "https://example.com"); s,_,h,_ = self._fetch(u, allow=False)
            loc = h.get("Location") or h.get("location") or ""
            if "example.com" in loc:
                self._add(f"Open redirect: param `{param}`", "medium", u, f"Location: {loc}", loc, "Allowlist redirect targets.")
    def _cors(self):
        for origin in ("https://evil.example","null"):
            s,_,h,_ = self._fetch(self.url, headers={"Origin": origin})
            acao = h.get("Access-Control-Allow-Origin","") or h.get("access-control-allow-origin","")
            acac = h.get("Access-Control-Allow-Credentials","") or h.get("access-control-allow-credentials","")
            if acao == "*":
                self._add("CORS wildcard", "medium", self.url, "ACAO: *", f"ACAO: {acao}", "Allowlist trusted origins.")
            elif origin != "null" and origin in acao and acac.lower() == "true":
                self._add("CORS reflected + credentials", "high", self.url, f"Reflected {origin} with ACAC true", f"ACAO: {acao} ACAC: {acac}", "Allowlist origins; never reflect arbitrary Origin.")
    def _cookies(self):
        s,_,h,_ = self._fetch(self.url)
        c = h.get("Set-Cookie","") or h.get("set-cookie","")
        if c:
            miss = [f for f in ("HttpOnly","Secure","SameSite") if f.lower() not in c.lower()]
            if miss: self._add("Cookie missing flags", "low", self.url, f"Missing {', '.join(miss)}", c[:150], "Set HttpOnly, Secure, SameSite.")
    def _secrets(self):
        for p in ("/","/api/"):
            s,b,_,_ = self._fetch(p)
            if s == 200 and b:
                t = b.decode("utf-8","ignore")
                m = SECRET_RE.search(t)
                if m:
                    self.e.loot.add_sensitive("leaked_secrets", [{"pattern":m.group(0)[:60],"url":self.origin+p,"snippet":t[max(0,m.start()-30):m.end()+30][:150]}])
                    self._add("Sensitive data in response", "high", self.origin+p, f"Matched {m.group(0)[:50]}", t[max(0,m.start()-30):m.end()+30][:200], "Remove secrets from responses; rotate.")
                    return
