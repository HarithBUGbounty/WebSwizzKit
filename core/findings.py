from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import List, Dict

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class Finding:
    title: str
    severity: str
    module: str
    target: str
    description: str = ""
    evidence: str = ""
    remediation: str = ""
    cve: str = ""
    source: str = ""
    confidence: str = "confirmed"
    discovered: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self):
        d = asdict(self)
        d["severity"] = self.severity.lower()
        return d

    def score(self):
        return SEVERITY_ORDER.get(self.severity.lower(), 0)

    def dedup_key(self):
        return (self.target.rstrip("/"), " ".join(self.title.lower().split()))


class FindingStore:
    def __init__(self):
        self.items: List[Finding] = []
        self._index: Dict[tuple, Finding] = {}

    def add(self, f: Finding) -> Finding:
        key = f.dedup_key()
        ex = self._index.get(key)
        if ex is not None:
            if f.source:
                parts = set(x.strip() for x in ex.source.split("+") if x.strip())
                parts.add(f.source.strip())
                ex.source = " + ".join(sorted(x for x in parts if x))
            if f.score() > ex.score():
                ex.severity = f.severity.lower()
            if f.evidence and f.evidence != ex.evidence:
                ex.evidence = ((ex.evidence + "\n---\n" if ex.evidence else "") + f.evidence)[:2000]
            if not ex.description and f.description:
                ex.description = f.description
            if not ex.remediation and f.remediation:
                ex.remediation = f.remediation
            if not ex.cve and f.cve:
                ex.cve = f.cve
            return ex
        self._index[key] = f
        self.items.append(f)
        return f

    def all(self):
        return list(self.items)

    def sorted(self):
        return sorted(self.items, key=lambda x: (-x.score(), x.title))

    def stats(self):
        c = {s: 0 for s in SEVERITY_ORDER}
        for f in self.items:
            k = f.severity.lower()
            if k in c:
                c[k] += 1
        return c

    def __len__(self):
        return len(self.items)
