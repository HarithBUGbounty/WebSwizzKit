import datetime
import json
import os

from core.colors import Colors
from core.findings import Finding, FindingStore
from core.logger import Audit
from core.loot import Loot


class Engine:
    def __init__(self, cfg):
        self.cfg = cfg
        self.findings = FindingStore()
        self.metadata = {}
        self.tools_used = []
        self.tools_missing = []
        self.extra_blocks = {}
        self.target = ""
        self.loot = None
        Audit.configure(cfg.get("output.audit_log", "output/audit.log"))

    def set_target(self, target: str) -> None:
        self.target = target
        self.loot = Loot(target, self.cfg.loot_dir())

    def log(self, msg: str) -> None:
        Colors.info(msg)
        Audit.log("log", detail=msg)

    def mark_tool(self, name: str, found: bool) -> None:
        if found:
            if name not in self.tools_used:
                self.tools_used.append(name)
        else:
            if name not in self.tools_missing:
                self.tools_missing.append(name)
                Colors.warn(f"{name} not found — skipping")

    def find(self, title: str, severity: str, module: str, target: str,
             description: str = "", evidence: str = "",
             remediation: str = "", cve: str = "",
             source: str = "", confidence: str = "confirmed") -> Finding:
        f = Finding(
            title=title, severity=severity.lower(), module=module, target=target,
            description=description, evidence=evidence, remediation=remediation,
            cve=cve, source=source, confidence=confidence,
        )
        stored = self.findings.add(f)
        Colors.print_finding(stored)
        Audit.log("finding", module=module, target=target,
                  result=severity.lower(), detail=title)
        return stored

    def print_summary(self) -> None:
        Colors.print_summary(self.findings.stats())

    def _build_payload(self, url: str, stamp: str) -> dict:
        payload = {
            "target": url,
            "generated": stamp,
            "tools_used": list(self.tools_used),
            "tools_missing": list(self.tools_missing),
            "stats": self.findings.stats(),
            "findings": [f.to_dict() for f in self.findings.sorted()],
        }
        if self.extra_blocks:
            payload.update(self.extra_blocks)
        return payload

    def write_reports(self, url: str, formats: list) -> list:
        if not formats:
            formats = ["all"]
        formats = [f.strip().lower() for f in formats if f.strip()]
        if "all" in formats:
            formats = ["txt", "json", "html"]

        stamp = datetime.datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        safe = "".join(c if (c.isalnum() or c in "._-") else "_" for c in url)[:60] or "target"
        out_dir = self.cfg.output_dir()
        base = os.path.join(out_dir, f"{safe}_{stamp}")
        payload = self._build_payload(url, stamp)

        written = []
        for fmt in formats:
            try:
                if fmt == "txt":
                    from report.txt_writer import write as write_txt
                    p = base + ".txt"; write_txt(p, payload); written.append(p)
                elif fmt == "json":
                    from report.json_writer import write as write_json
                    p = base + ".json"; write_json(p, payload); written.append(p)
                elif fmt == "html":
                    from report.html_writer import write as write_html
                    p = base + ".html"; write_html(p, payload); written.append(p)
            except Exception as ex:
                Colors.err(f"writer {fmt} failed: {ex}")

        for p in written:
            Colors.ok(f"report written: {p}")
        Audit.log("report", target=url, result=",".join(formats))
        return written

    def check_menu(self) -> None:
        while True:
            print()
            print(Colors.prompt("scan complete."))
            print("[1] summary (severity counts)")
            print("[2] check sensitive information")
            print("[3] check exposed files")
            print("[4] write report (json/txt/html/all)")
            print("[0] back to main menu")
            try:
                choice = input(Colors.prompt("select> ")).strip()
            except (KeyboardInterrupt, EOFError):
                return
            if choice == "1":
                self.print_summary()
            elif choice == "2":
                self._print_sensitive()
            elif choice == "3":
                self._print_files()
            elif choice == "4":
                try:
                    fmt = input(Colors.prompt("report format (json/txt/html/all)> ")).strip().lower() or "all"
                except (KeyboardInterrupt, EOFError):
                    continue
                self.write_reports(self.target, [f.strip() for f in fmt.split(",")])
            elif choice == "0":
                return

    def _print_sensitive(self) -> None:
        if not self.loot:
            Colors.warn("no loot bound — run a scan first")
            return
        data = self.loot.get_sensitive()
        if not data:
            Colors.info("no sensitive information recorded")
            return
        print()
        Colors.header("===== SENSITIVE INFORMATION =====")
        for k, v in data.items():
            if isinstance(v, list):
                shown = ", ".join(str(x) for x in v[:20])
                if len(v) > 20:
                    shown += f" (+{len(v) - 20} more)"
                print(f"  {k}: {shown}")
            elif v not in (None, ""):
                print(f"  {k}: {v}")
        Colors.header("=================================")
        print()

    def _print_files(self) -> None:
        if not self.loot:
            Colors.warn("no loot bound — run a scan first")
            return
        files = self.loot.get_files()
        if not files:
            Colors.info("no exposed files recorded")
            return
        print()
        Colors.header("===== EXPOSED FILES =====")
        for f in files:
            path = f.get("path", "?")
            status = f.get("status", "?")
            snippet = (f.get("snippet", "") or "")[:80]
            print(f"  {path}  [{status}]  {snippet}")
        Colors.header("=========================")
        print()
