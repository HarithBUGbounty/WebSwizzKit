import re, socket, ssl, urllib.request, urllib.error
from datetime import datetime, timezone
from urllib.parse import urlparse

EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")
SEC_HEADERS = ("Strict-Transport-Security","Content-Security-Policy","X-Frame-Options","X-Content-Type-Options","Referrer-Policy","Permissions-Policy")

class Recon:
    def __init__(self, engine, url):
        self.e = engine
        self.url = url if "://" in url else "https://" + url
        self.p = urlparse(self.url)
        self.host = self.p.hostname or ""
    def run(self):
        self.e.log(f"recon on {self.url}")
        self._dns(); self._http(); self._headers(); self._tech(); self._tls(); self._emails()
    def _dns(self):
        try:
            ips = sorted({i[4][0] for i in socket.getaddrinfo(self.host, None)})
            if ips:
                self.e.loot.add_sensitive("ips", ips)
                self.e.find(title=f"DNS resolves: {self.host}", severity="info", module="recon", target=self.url, description=f"A/AAAA: {', '.join(ips)}")
        except Exception as ex:
            self.e.log(f"DNS failed: {ex}")
    def _http(self):
        try:
            req = urllib.request.Request(self.url, headers={"User-Agent": self.e.cfg.user_agent})
            with urllib.request.urlopen(req, timeout=self.e.cfg.timeout) as r:
                body = r.read(100000).decode("utf-8","ignore")
                self.e.metadata["status"] = r.status
                self.e.metadata["server"] = r.headers.get("Server","")
                self.e.metadata["headers"] = dict(r.headers)
                self.e.metadata["body_head"] = body[:4000]
                self.e.log(f"HTTP {r.status} server={self.e.metadata['server'] or '?'}")
        except Exception as ex:
            self.e.log(f"HTTP failed: {ex}")
    def _headers(self):
        h = self.e.metadata.get("headers") or {}
        low = {k.lower():v for k,v in h.items()}
        missing = [x for x in SEC_HEADERS if x.lower() not in low and not (x=="X-Frame-Options" and "frame-ancestors" in low.get("content-security-policy","").lower())]
        if missing:
            self.e.find(title="Missing security headers", severity="low", module="recon", target=self.url, description=f"Missing: {', '.join(missing)}", remediation="Add the listed headers to server responses.")
        leaks = {k:v for k,v in low.items() if k in ("server","x-powered-by","x-aspnet-version","x-generator") and v}
        if leaks:
            self.e.loot.add_sensitive("header_leaks", leaks)
            self.e.find(title="Header disclosure", severity="low", module="recon", target=self.url, description=str(leaks), remediation="Suppress framework/version headers.")
    def _tech(self):
        srv = (self.e.metadata.get("server") or "").lower()
        h = {k.lower():v for k,v in (self.e.metadata.get("headers") or {}).items()}
        body = (self.e.metadata.get("body_head") or "").lower()
        tech = {}
        for needle,key,name in (("nginx","web_server","nginx"),("apache","web_server","apache"),("iis","web_server","IIS")):
            if needle in srv: tech[key] = self.e.metadata.get("server") or name; break
        if "cf-ray" in h: tech["cdn_waf"] = "Cloudflare"
        if "wp-content" in body or "wp-includes" in body: tech["cms"] = "WordPress"
        elif "sites/default/files" in body: tech["cms"] = "Drupal"
        xpb = h.get("x-powered-by","")
        if xpb: tech["language"] = xpb
        for js in ("jquery","bootstrap","react","vue"):
            if js in body: tech.setdefault("js",[]).append(js)
        if tech: self.e.loot.set_technology(tech); self.e.log(f"tech: {tech}")
    def _tls(self):
        if self.p.scheme != "https": return
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((self.host, self.p.port or 443), timeout=5) as s:
                with ctx.wrap_socket(s, server_hostname=self.host) as ss:
                    ver = ss.version()
                    self.e.loot.add_sensitive("tls", {"version": ver})
                    if ver in ("TLSv1","TLSv1.1","SSLv3"):
                        self.e.find(title=f"Weak TLS: {ver}", severity="medium", module="recon", target=self.url, description=f"Negotiated {ver}", remediation="Disable TLS < 1.2.")
        except Exception: pass
    def _emails(self):
        body = self.e.metadata.get("body_head") or ""
        found = sorted({x for x in EMAIL_RE.findall(body) if not x.lower().startswith(("noreply","no-reply","example@","test@"))})
        if found:
            self.e.loot.add_sensitive("emails", found[:30])
            self.e.find(title=f"Emails exposed ({len(found)})", severity="low", module="recon", target=self.url, description="Emails visible in HTML.", evidence=", ".join(found[:5]), remediation="Obfuscate emails.")
