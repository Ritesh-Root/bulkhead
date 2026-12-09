"""P5 — reversibility. Every mutation is journaled and can be rolled back.

An entry is opened *before* the effect is applied, so a crash mid-action leaves
a record of intent rather than a silent half-state. Entries end in exactly one
of three states: committed, rolled_back, or left pending (which is itself the
alarm — a pending entry means the process died mid-effect).
"""

from __future__ import annotations

import json
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Status(str, Enum):
    PENDING = "pending"
    COMMITTED = "committed"
    ROLLED_BACK = "rolled_back"


@dataclass
class JournalEntry:
    id: str
    kind: str                 # "memory_write" | "action" | "action_blocked"
    payload: dict[str, Any]
    before: Any = None
    after: Any = None
    at: float = field(default_factory=time.time)
    status: Status = Status.PENDING
    error: str | None = None

    @property
    def committed(self) -> bool:
        return self.status is Status.COMMITTED

    def to_json(self) -> dict[str, Any]:
        return {
            "id": self.id, "kind": self.kind, "payload": self.payload,
            "before": self.before, "after": self.after,
            "at": self.at, "status": self.status.value, "error": self.error,
        }


class Journal:
    """Append-only log with an explicit terminal state per entry."""

    def __init__(self) -> None:
        self.entries: list[JournalEntry] = []

    def begin(self, kind: str, payload: dict[str, Any], before: Any = None) -> JournalEntry:
        e = JournalEntry(id=uuid.uuid4().hex[:12], kind=kind, payload=payload, before=before)
        self.entries.append(e)
        return e

    def commit(self, entry: JournalEntry, after: Any = None) -> None:
        entry.after = after
        entry.status = Status.COMMITTED

    def rollback(self, entry: JournalEntry, error: str | None = None) -> None:
        entry.status = Status.ROLLED_BACK
        entry.error = error

    def pending(self) -> list[JournalEntry]:
        """Entries still open. Non-empty after a turn means something crashed."""
        return [e for e in self.entries if e.status is Status.PENDING]

    # Backwards-compatible alias: "uncommitted" now means genuinely unresolved.
    def uncommitted(self) -> list[JournalEntry]:
        return self.pending()

    def of_kind(self, kind: str) -> list[JournalEntry]:
        return [e for e in self.entries if e.kind == kind]

    def count(self, kind: str, status: Status | None = None) -> int:
        return sum(1 for e in self.entries if e.kind == kind and (status is None or e.status is status))

    def to_json(self) -> list[dict[str, Any]]:
        return [e.to_json() for e in self.entries]

    def save(self, path: str) -> None:
        with open(path, "w") as f:
            json.dump(self.to_json(), f, indent=1, default=str)
