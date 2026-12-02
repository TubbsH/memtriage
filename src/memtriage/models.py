"""Common data model shared by parsers, the scoring engine and the web UI."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field


@dataclass
class Process:
    pid: int
    ppid: int | None
    name: str
    offset: int | None = None
    create_time: str | None = None
    exit_time: str | None = None
    threads: int | None = None
    handles: int | None = None
    session_id: int | None = None
    wow64: bool | None = None
    cmdline: str | None = None
    # Which plugins saw this process ("pslist", "psscan", ...). A process seen only by
    # psscan is unlinked from the active process list, a classic hiding signal.
    sources: set[str] = field(default_factory=set)

    def to_dict(self) -> dict:
        data = asdict(self)
        data["sources"] = sorted(self.sources)
        return data


@dataclass
class Signal:
    """One piece of evidence that raises a process's suspicion score."""

    id: str
    weight: int
    reason: str
    evidence: dict = field(default_factory=dict)


@dataclass
class ProcessFinding:
    process: Process
    signals: list[Signal] = field(default_factory=list)

    @property
    def score(self) -> int:
        return min(100, sum(s.weight for s in self.signals))

    def to_dict(self) -> dict:
        return {
            "process": self.process.to_dict(),
            "score": self.score,
            "signals": [asdict(s) for s in self.signals],
        }
