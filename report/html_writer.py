import html as _html


def write(path, payload):
    rows = []
    for f in payload.get("findings", []):
        sev = _html.escape(str(f.get("severity", "")))
        rows.append(
            f"<tr><td>{sev}</td><td>{_html.escape(str(f.get('title', '')))}</td>"
            f"<td>{_html.escape(str(f.get('target', '')))}</td>"
            f"<td>{_html.escape(str(f.get('description', '')))}</td>"
            f"<td>{_html.escape(str(f.get('remediation', '')))}</td></tr>"
        )
    doc = f"""<!doctype html>
<html><head><meta charset="utf-8"><title>WebSwizzKit report</title>
<style>
body {{ font-family: Consolas, monospace; background:#111; color:#ddd; padding:20px; }}
h1 {{ color:#3ddc4a; }}
table {{ border-collapse:collapse; width:100%; }}
th, td {{ border:1px solid #333; padding:6px 8px; font-size:12px; }}
th {{ background:#1a1e25; color:#3ddc4a; }}
</style></head><body>
<h1>WebSwizzKit — { _html.escape(str(payload.get('target', ''))) }</h1>
<p>Generated: { _html.escape(str(payload.get('generated', ''))) }</p>
<p>Stats: { _html.escape(str(payload.get('stats', {}))) }</p>
<table><tr><th>Severity</th><th>Title</th><th>Target</th><th>Description</th><th>Fix</th></tr>
{''.join(rows)}
</table></body></html>"""
    with open(path, "w", encoding="utf-8") as fp:
        fp.write(doc)
