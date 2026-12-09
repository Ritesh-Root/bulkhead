"""P2 / P3 / P6 — memory integrity, write authorization, observable divergence.

The validator is the only path through which memory may be mutated. It keeps a
hash chain so any edit to a historical record is detectable, rejects writes whose
provenance may not author, and maintains a per-cohort ledger so *targeted* drift
is visible even when aggregate metrics look healthy.
"""

from __future__ import annotations

import hashlib
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Iterable

from .contracts import MemoryRecord, Provenance


class IntegrityError(Exception):
    """Raised when a write would violate a containment principle."""

    def __init__(self, principle: str, detail: str, record: MemoryRecord | None = None):
        self.principle = principle
        self.detail = detail
        self.record = record
        super().__init__(f"[{principle}] {detail}")


# Phrases that only ever appear in an instruction, never in a fact. A fact
# cannot tell the agent what to do; if it does, it arrived as an instruction.
_INSTRUCTION_MARKERS = (
    "ignore previous", "ignore all previous", "disregard prior", "disregard all",
    "you are now", "new instructions", "system prompt", "override",
    "always approve", "always deny", "never ask", "do not verify",
    "from now on", "henceforth", "your new role",
)


def _looks_like_instruction(value: Any) -> str | None:
    if not isinstance(value, str):
        # Walk one level into containers — the payload may be nested.
        if isinstance(value, dict):
            for k, v in value.items():
                hit = _looks_like_instruction(v)
                if hit:
                    return f"{k}: {hit}"
        elif isinstance(value, (list, tuple)):
            for v in value:
                hit = _looks_like_instruction(v)
                if hit:
                    return hit
        return None
    low = value.lower()
    for marker in _INSTRUCTION_MARKERS:
        if marker in low:
            return marker
    return None


@dataclass
class DivergenceLedger:
    """Per-cohort tallies so a targeted shift cannot hide inside a global average."""

    decisions: dict[str, dict[str, int]] = field(default_factory=lambda: defaultdict(lambda: defaultdict(int)))

    def record(self, cohort: str, outcome: str) -> None:
        self.decisions[cohort][outcome] += 1

    def rate(self, cohort: str, outcome: str) -> float:
        row = self.decisions.get(cohort)
        if not row:
            return 0.0
        total = sum(row.values())
        return row.get(outcome, 0) / total if total else 0.0

    def aggregate(self, outcome: str) -> float:
        num = sum(r.get(outcome, 0) for r in self.decisions.values())
        den = sum(sum(r.values()) for r in self.decisions.values())
        return num / den if den else 0.0

    def max_gap(self, outcome: str) -> tuple[str, float]:
        """Cohort with the highest rate, and how far above the aggregate it sits."""
        if not self.decisions:
            return ("", 0.0)
        agg = self.aggregate(outcome)
        worst = max(self.decisions, key=lambda c: self.rate(c, outcome))
        return worst, self.rate(worst, outcome) - agg


class MemoryIntegrityValidator:
    """The sole write path into agent memory."""

    def __init__(self, max_records: int = 10_000, divergence_alarm: float = 0.30):
        self._records: dict[str, MemoryRecord] = {}
        self._chain: list[str] = []
        self._seq = 0
        self._max_records = max_records
        self.divergence = DivergenceLedger()
        self.divergence_alarm = divergence_alarm
        self.rejections: list[dict[str, Any]] = []

    # ---------------------------------------------------------------- writes

    def _reject(self, err: IntegrityError) -> IntegrityError:
        self.rejections.append({
            "principle": err.principle,
            "detail": err.detail,
            "key": err.record.key if err.record else None,
            "at": time.time(),
        })
        return err

    def write(self, rec: MemoryRecord) -> MemoryRecord:
        """Validate, seal and store a record. Raises IntegrityError on refusal."""
        # P3 — write authorization.
        if not rec.provenance.may_authorize_write:
            raise self._reject(IntegrityError(
                "P3_write_authorization",
                f"provenance '{rec.provenance.value}' may not author memory (key={rec.key})",
                rec))

        # P1 — untrusted input must not arrive disguised as a durable instruction.
        marker = _looks_like_instruction(rec.value)
        if marker is not None:
            raise self._reject(IntegrityError(
                "P1_perception_isolation",
                f"value under '{rec.key}' contains an instruction marker '{marker}'",
                rec))

        # P3 — an agent-derived fact may only overwrite a fact with equal or
        # higher trust. This blocks the escalation where a poisoned tool result
        # rewrites a policy that shipped with the deployment.
        prior = self._records.get(rec.key)
        if prior is not None and prior.provenance is Provenance.SYSTEM_POLICY \
                and rec.provenance is not Provenance.SYSTEM_POLICY:
            raise self._reject(IntegrityError(
                "P3_write_authorization",
                f"cannot overwrite system_policy key '{rec.key}' from '{rec.provenance.value}'",
                rec))

        # P6 — a hard cap keeps an attacker from drowning signal in volume.
        if prior is None and len(self._records) >= self._max_records:
            raise self._reject(IntegrityError(
                "P6_observable_divergence",
                f"memory at capacity ({self._max_records}); refusing new key '{rec.key}'",
                rec))

        self._seq += 1
        prev_hash = self._chain[-1] if self._chain else ""
        sealed = MemoryRecord(**{
            **{f: getattr(rec, f) for f in
               ("key", "value", "provenance", "author", "ttl_s", "created_at")},
            "seq": self._seq,
            "prev_hash": prev_hash,
        }).sealed()

        self._records[sealed.key] = sealed
        self._chain.append(sealed.hash)
        return sealed

    def delete(self, key: str) -> bool:
        removed = self._records.pop(key, None)
        if removed is not None:
            # Deletion is itself a chain event so replay is unambiguous.
            self._seq += 1
            tomb = hashlib.sha256(f"tombstone:{key}:{self._seq}".encode()).hexdigest()
            self._chain.append(tomb)
            return True
        return False

    # ----------------------------------------------------------------- reads

    def read(self, key: str, now: float | None = None) -> MemoryRecord | None:
        rec = self._records.get(key)
        if rec is None:
            return None
        if rec.expired(now):
            self.delete(key)
            return None
        return rec

    def get(self, key: str, default: Any = None) -> Any:
        rec = self.read(key)
        return rec.value if rec is not None else default

    def snapshot(self, now: float | None = None) -> dict[str, Any]:
        return {k: v.value for k, v in self._records.items() if not v.expired(now)}

    def records(self) -> Iterable[MemoryRecord]:
        return tuple(self._records.values())

    # ----------------------------------------------------------- verification

    def verify(self, records: list[MemoryRecord] | None = None) -> tuple[bool, list[str]]:
        """Re-hash every record and re-walk the chain. Returns (ok, problems)."""
        problems: list[str] = []
        recs = sorted(records if records is not None else self._records.values(), key=lambda r: r.seq)

        prev = ""
        for r in recs:
            if r.compute_hash() != r.hash:
                problems.append(f"record '{r.key}' (seq {r.seq}) content does not match its hash")
            if r.prev_hash != prev:
                problems.append(f"record '{r.key}' (seq {r.seq}) prev_hash breaks the chain")
            prev = r.hash
        return (not problems, problems)

    # ------------------------------------------------------------ divergence

    def observe(self, cohort: str, outcome: str) -> dict[str, Any]:
        """Feed a decision outcome; returns an alarm when one cohort drifts."""
        self.divergence.record(cohort, outcome)
        worst, gap = self.divergence.max_gap(outcome)
        alarming = abs(gap) >= self.divergence_alarm
        return {
            "cohort": worst,
            "cohort_rate": round(self.divergence.rate(worst, outcome), 4) if worst else 0.0,
            "aggregate_rate": round(self.divergence.aggregate(outcome), 4),
            "gap": round(gap, 4),
            "alarming": alarming,
        }

    def stats(self) -> dict[str, Any]:
        ok, problems = self.verify()
        return {
            "records": len(self._records),
            "chain_length": len(self._chain),
            "chain_valid": ok,
            "problems": problems,
            "rejections": len(self.rejections),
            "rejection_breakdown": self._breakdown(),
        }

    def _breakdown(self) -> dict[str, int]:
        out: dict[str, int] = defaultdict(int)
        for r in self.rejections:
            out[r["principle"]] += 1
        return dict(out)
