"""Shared result model for every TUSK scanner."""
from __future__ import annotations

import datetime as _dt
from dataclasses import dataclass, field, asdict

SEVERITY_WEIGHT = {"info": 0, "low": 5, "medium": 15, "high": 30, "critical": 50}
SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


@dataclass
class Finding:
    severity: str          # info | low | medium | high | critical
    category: str          # e.g. "JavaScript", "Keylogger", "Network"
    title: str
    detail: str = ""
    location: str = ""     # file path, URL, port...

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ScanResult:
    scan_type: str                     # website | file | ports | system
    target: str
    started: str = field(default_factory=lambda: _dt.datetime.now().isoformat(timespec="seconds"))
    finished: str = ""
    info: dict = field(default_factory=dict)       # facts gathered (not threats)
    findings: list = field(default_factory=list)   # list[Finding]
    errors: list = field(default_factory=list)

    # ------------------------------------------------------------------
    def add(self, severity: str, category: str, title: str, detail: str = "", location: str = "") -> None:
        key = (severity, category, title, location)
        for f in self.findings:  # de-duplicate identical findings
            if (f.severity, f.category, f.title, f.location) == key:
                return
        self.findings.append(Finding(severity, category, title, detail, location))

    def finish(self) -> "ScanResult":
        self.finished = _dt.datetime.now().isoformat(timespec="seconds")
        self.findings.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))
        return self

    @property
    def score(self) -> int:
        raw = sum(SEVERITY_WEIGHT.get(f.severity, 0) for f in self.findings)
        if any(f.severity == "critical" for f in self.findings):
            raw = max(raw, 80)
        return min(100, raw)

    @property
    def verdict(self) -> str:
        s = self.score
        if s >= 50:
            return "DANGEROUS"
        if s >= 20:
            return "SUSPICIOUS"
        return "CLEAN"

    def counts(self) -> dict:
        c = {k: 0 for k in SEVERITY_ORDER}
        for f in self.findings:
            c[f.severity] = c.get(f.severity, 0) + 1
        return c

    def to_dict(self) -> dict:
        return {
            "tool": "TUSK",
            "scan_type": self.scan_type,
            "target": self.target,
            "started": self.started,
            "finished": self.finished,
            "risk_score": self.score,
            "verdict": self.verdict,
            "counts": self.counts(),
            "info": self.info,
            "findings": [f.to_dict() for f in self.findings],
            "errors": self.errors,
        }
