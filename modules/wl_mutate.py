CLASSES = ["case", "leet", "suffix", "prefix", "symbol", "double"]
_LEET_LIGHT = {"a": "@", "e": "3", "i": "1", "o": "0", "s": "5"}
_LEET_HEAVY = {"a": "@", "e": "3", "i": "1", "o": "0", "s": "5", "t": "7", "l": "1", "g": "9", "b": "8"}
_PREFIXES = ["1", "01", "123", "admin", "the", "my", "super"]
_SYMBOLS = ["!", "@", "#", "$", "%", "&", "*", "."]
_COMMON_SERVICE_ACCOUNTS = ["svc_sql", "svc_mail", "svc_web", "svc_backup", "svc_admin", "sqlservice", "service", "admin"]
_DIR_EXTENSIONS = [".php", ".bak", ".old", ".orig", ".swp", ".txt", ".zip", ".sql", ".json", ".yml", ".xml", ".log"]
_DIR_PREFIXES = ["/api/", "/api/v1/", "/api/v2/", "/v1/", "/v2/", "/admin/", "/backup/", "/internal/"]
_DIR_COMBOS = ["admin", "login", "backup", "config", "test", "dev", "portal"]

def _leet_full(word, mapping):
    return "".join(mapping.get(c.lower(), c) for c in word)

def _leet_first(word, mapping):
    for i, c in enumerate(word):
        if c.lower() in mapping:
            return word[:i] + mapping[c.lower()] + word[i+1:]
    return None

def case_variants(word):
    if not word: return []
    out, seen = [], {word}
    def add(v):
        if v and v not in seen: seen.add(v); out.append(v)
    add(word.lower()); add(word.upper())
    low = word.lower(); add(low[:1].upper() + low[1:])
    return out

def leet_variants(word):
    if not word: return []
    out, seen = [], {word}
    def add(v):
        if v and v not in seen: seen.add(v); out.append(v)
    add(_leet_full(word, _LEET_LIGHT)); add(_leet_full(word, _LEET_HEAVY)); add(_leet_first(word, _LEET_LIGHT))
    return out

def suffix_variants(word):
    if not word: return []
    out, seen = [], {word}
    def add(v):
        if v and v not in seen: seen.add(v); out.append(v)
    for i in range(10): add(f"{word}{i}")
    for i in range(100): add(f"{word}{i:02d}")
    for y in range(2020, 2027): add(f"{word}{y}")
    return out

def prefix_variants(word):
    if not word: return []
    out, seen = [], {word}
    for p in _PREFIXES:
        v = f"{p}{word}"
        if v not in seen: seen.add(v); out.append(v)
    return out

def symbol_variants(word):
    if not word: return []
    out, seen = [], {word}
    def add(v):
        if v and v not in seen: seen.add(v); out.append(v)
    for s in _SYMBOLS: add(f"{word}{s}"); add(f"{s}{word}")
    return out

def double_variants(word):
    if not word: return []
    out, seen = [], {word}
    def add(v):
        if v and v not in seen: seen.add(v); out.append(v)
    add(f"{word}{word}"); add(f"{word}{word[::-1]}")
    return out

_CLASS_FUNCS = {"case": case_variants, "leet": leet_variants, "suffix": suffix_variants, "prefix": prefix_variants, "symbol": symbol_variants, "double": double_variants}

def _parse_classes(classes):
    if classes is None: return list(CLASSES)
    if isinstance(classes, str):
        s = classes.strip().lower()
        if not s or s == "all": return list(CLASSES)
        return [c.strip() for c in s.split(",") if c.strip()]
    return [str(c).strip().lower() for c in classes if str(c).strip()] or list(CLASSES)

def mutate(word, classes=None, max_variants=None):
    word = (word or "").strip()
    if not word: return []
    out, seen = [word], {word}
    for cls in [c for c in _parse_classes(classes) if c in _CLASS_FUNCS]:
        for v in _CLASS_FUNCS[cls](word):
            if v and v not in seen:
                seen.add(v); out.append(v)
                if max_variants and len(out) >= max_variants: return out
    return out

def expand_words(words, classes=None, max_total=None):
    seen, out = set(), []
    for w in (words or []):
        w = (w or "").strip()
        if not w: continue
        for v in mutate(w, classes=classes):
            if v not in seen:
                seen.add(v); out.append(v)
                if max_total and len(out) >= max_total: return out
    return out

def username_variants(name_or_parts, org=None):
    parts = [p.lower() for p in (name_or_parts.replace(",", " ").split() if name_or_parts else [])] if isinstance(name_or_parts, str) else [str(p).lower() for p in (name_or_parts or []) if str(p).strip()]
    if not parts: return []
    out, seen = [], set()
    def add(v):
        v = str(v).strip().lower()
        if v and v not in seen: seen.add(v); out.append(v)
    first, last = parts[0], (parts[1] if len(parts) > 1 else "")
    add(first)
    if last:
        add(last); add(f"{first}.{last}"); add(f"{first}_{last}"); add(f"{first}-{last}"); add(f"{first}{last}")
        add(f"{first[0]}{last}"); add(f"{first[0]}.{last}"); add(f"{first}{last[0]}"); add(f"{last}{first[0]}")
        add(f"{last}.{first}"); add(f"{last}_{first}")
    add(f"svc_{first}"); add(f"admin_{first}"); add(f"{first}admin"); add(f"svc{first}")
    if org:
        o = str(org).lower().strip()
        if o: add(f"{o}_{first}"); add(f"svc_{o}"); add(f"admin_{o}")
    for s in _COMMON_SERVICE_ACCOUNTS: add(s)
    return out

def directory_variants(bases, extensions=None, prefixes=None):
    extensions = extensions if extensions is not None else _DIR_EXTENSIONS
    prefixes = prefixes if prefixes is not None else _DIR_PREFIXES
    out, seen = [], set()
    def add(p):
        p = str(p or "").strip()
        if not p: return
        if not p.startswith("/"): p = "/" + p
        if p not in seen: seen.add(p); out.append(p)
    for b in (bases or []):
        b = str(b).strip().strip("/")
        if not b: continue
        add(f"/{b}")
        for ext in extensions: add(f"/{b}{ext}")
        for pre in prefixes: add(f"{pre}{b}")
    for c in _DIR_COMBOS: add(f"/{c}"); add(f"/{c}/")
    return out
