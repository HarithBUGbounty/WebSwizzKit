def write(path, payload):
    lines = []
    lines.append("=" * 60)
    lines.append("  WebSwizzKit — scan report")
    lines.append("=" * 60)
    lines.append(f"  target       : {payload.get('target', '')}")
    lines.append(f"  generated    : {payload.get('generated', '')}")
    lines.append(f"  tools_used   : {', '.join(payload.get('tools_used', [])) or '(none)'}")
    if payload.get("tools_missing"):
        lines.append(f"  tools_missing: {', '.join(payload['tools_missing'])}")
    lines.append("")
    lines.append("===== SUMMARY =====")
    for sev in ("critical", "high", "medium", "low", "info"):
        lines.append(f"  {sev + ':':<10} {payload.get('stats', {}).get(sev, 0)} found")
    lines.append("")
    findings = payload.get("findings", [])
    lines.append(f"===== FINDINGS ({len(findings)}) =====")
    for i, f in enumerate(findings, 1):
        lines.append(f"[{i}] {f.get('severity', '').upper()} — {f.get('title', '')}")
        lines.append(f"    target      : {f.get('target', '')}")
        lines.append(f"    module      : {f.get('module', '')}")
        lines.append(f"    source      : {f.get('source', '')}")
        lines.append(f"    description : {f.get('description', '')}")
        if f.get("evidence"):
            lines.append(f"    evidence    : {str(f['evidence']).replace(chr(10), ' ')[:300]}")
        if f.get("remediation"):
            lines.append(f"    fix         : {f.get('remediation')}")
        lines.append("")
    with open(path, "w", encoding="utf-8") as fp:
        fp.write("\n".join(lines))
