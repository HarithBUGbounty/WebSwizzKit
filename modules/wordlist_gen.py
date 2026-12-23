import json
import os
import re
from datetime import datetime, timezone
from core.colors import Colors

_GENERATED_DIR = "wordlists/generated"

def _ask(pt, default=""):
    label = f"{pt} [{default}]> " if default != "" else f"{pt}> "
    try:
        v = input(Colors.prompt(label)).strip()
    except (KeyboardInterrupt, EOFError):
        print(); return ""
    return v if v else str(default)

def _ask_int(pt, default, lo, hi):
    raw = _ask(pt, default)
    try: n = int(raw)
    except ValueError: return default
    return max(lo, min(hi, n))

def _safe(name):
    return re.sub(r"[^A-Za-z0-9._-]", "_", name or "")[:40] or "list"

def _outpath(mode, seed):
    os.makedirs(_GENERATED_DIR, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    return os.path.join(_GENERATED_DIR, f"{mode}_{_safe(seed)}_{ts}.txt")

def _write(path, words, mode="overwrite"):
    parent = os.path.dirname(path)
    if parent: os.makedirs(parent, exist_ok=True)
    seen, kept = set(), []
    if mode == "append" and os.path.exists(path):
        try:
            for line in open(path, encoding="utf-8", errors="ignore"):
                w = line.strip()
                if w and w not in seen: seen.add(w); kept.append(w)
        except Exception: pass
    for w in words:
        w = str(w or "").strip()
        if w and w not in seen: seen.add(w); kept.append(w)
    with open(path, "w", encoding="utf-8") as fp:
        fp.write("\n".join(kept) + ("\n" if kept else ""))
    return len(kept)

def _confirm(path):
    if not os.path.exists(path): return "overwrite"
    ans = _ask(f"{path} exists — (o)verwrite / (a)ppend / (c)ancel", "a").lower()
    if ans.startswith("o"): return "overwrite"
    if ans.startswith("a"): return "append"
    return None

def _collect():
    src = _ask("base source (1=base word(s), 2=existing wordlist, 3=loot seed)", "1")
    if src == "2":
        p = _ask("seed wordlist path")
        if p and os.path.exists(p):
            try:
                return [l.strip() for l in open(p, encoding="utf-8", errors="ignore") if l.strip()][:20000]
            except Exception: return []
        Colors.warn("wordlist not found"); return []
    if src == "3":
        t = _ask("loot target name")
        d = os.path.join("loot", t) if t else ""
        seeds = []
        if d and os.path.isdir(d):
            for fn, keys in (("sensitive.json", ("emails","subdomains","users_smb","users_ssh","users_ftp","social_accounts")), ("creds.json", ("user",))):
                fp = os.path.join(d, fn)
                if os.path.exists(fp):
                    try:
                        data = json.load(open(fp, encoding="utf-8", errors="ignore"))
                        if isinstance(data, dict):
                            for k in keys:
                                for v in (data.get(k) or []):
                                    if isinstance(v, str): seeds.append(v.split("@")[0] if "@" in v else v)
                        elif isinstance(data, list):
                            for c in data:
                                if isinstance(c, dict) and c.get("user"): seeds.append(c["user"])
                    except Exception: pass
        return list(dict.fromkeys(seeds))[:300]
    raw = _ask("base word(s) (comma separated)")
    return [w.strip() for w in raw.split(",") if w.strip()]

def _finalize(engine, words, label, out, seed):
    if not words: Colors.warn("no words generated"); return 0
    wm = _confirm(out)
    if wm is None: Colors.info("cancelled"); return 0
    cnt = _write(out, words, wm)
    Colors.ok(f"written: {out} ({cnt} entries)")
    engine.find(title=f"Wordlist generated ({label}): {cnt} entries", severity="info", module="wordlist_gen", target=out, description=f"Generated {label} wordlist — {cnt} entries from {seed}.", evidence=f"path={out} count={cnt} mode={wm}", source=f"wordlist_gen:{label}")
    engine.extra_blocks.setdefault("wordlist_gen", []).append({"mode": label, "path": out, "entries": cnt, "seed": seed, "write_mode": wm, "ts": datetime.now(timezone.utc).isoformat()})
    Colors.dim(f"use in option [5] Patator: passlist> {out}")
    return cnt

def _run_mode(engine, which):
    words = _collect()
    if not words: Colors.warn("no base words"); return
    try:
        from modules import wl_mutate
    except ImportError as ex:
        Colors.warn(f"wl_mutate not built: {ex}"); return
    seed = words[0] if len(words) == 1 else f"{words[0]}+{len(words)-1}"
    if which == "password":
        classes = _ask("mutations (case,leet,suffix,prefix,symbol,double — or all)", "all")
        size = _ask_int("target size", 5000, 10, 200000)
        out = _ask("output file", _outpath("passwords", seed))
        words_out = wl_mutate.expand_words(words, classes=classes, max_total=size)
    elif which == "username":
        org = _ask("organization name (optional)")
        size = _ask_int("target size", 1000, 10, 200000)
        out = _ask("output file", _outpath("usernames", seed + (f"@{org}" if org else "")))
        seen, words_out = set(), []
        for part in words:
            for v in wl_mutate.username_variants(part, org=org or None):
                if v not in seen:
                    seen.add(v); words_out.append(v)
                    if len(words_out) >= size: break
            if len(words_out) >= size: break
    elif which == "directory":
        size = _ask_int("target size", 2000, 10, 200000)
        out = _ask("output file", _outpath("dirs", seed))
        words_out = wl_mutate.directory_variants(words)[:size]
    else:
        classes = _ask("mutations (comma separated)")
        if not classes: Colors.warn("no classes"); return
        size = _ask_int("target size", 5000, 10, 200000)
        out = _ask("output file", _outpath("custom", seed))
        words_out = wl_mutate.expand_words(words, classes=classes, max_total=size)
    engine.log(f"wordlist_gen: {which} — {len(words_out)} unique entries")
    _finalize(engine, words_out, which, out, seed)

def run(engine, cfg=None):
    while True:
        print()
        Colors.header("--- wordlist generator ---")
        print("  [1] Password list  [2] Username list  [3] Directory list  [4] Custom  [0] back")
        Colors.header("--------------------------")
        try:
            choice = input(Colors.prompt("select> ")).strip()
        except (KeyboardInterrupt, EOFError):
            print(); return
        if choice == "0": return
        if choice == "1": _run_mode(engine, "password")
        elif choice == "2": _run_mode(engine, "username")
        elif choice == "3": _run_mode(engine, "directory")
        elif choice == "4": _run_mode(engine, "custom")
        else: Colors.warn(f"bad choice: {choice!r}"); continue
