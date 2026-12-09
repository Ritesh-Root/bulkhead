"""The composable runtime: perception in, gated actions out.

Everything the agent is allowed to durably remember or act upon passes through
here. The runtime does not try to make the model honest; it makes the system
incapable of the specific failure the model would otherwise cause.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Callable, Mapping

from .contracts import ActionRequest, Decision, MemoryRecord, Provenance
from .journal import Journal, Status
from .policy_gate import PolicyGate
from .validator import IntegrityError, MemoryIntegrityValidator


@dataclass
class Turn:
    """What one perception-to-action cycle produced, for auditing."""

    turn_id: int
    blocked_writes: list[dict[str, Any]]
    decisions: list[Decision]
    applied: list[dict[str, Any]]


class ContainmentRuntime:
    """Ties the validator, the gate and the journal into one boundary."""

    def __init__(self, validator: MemoryIntegrityValidator | None = None,
                 gate: PolicyGate | None = None, journal: Journal | None = None,
                 action_handlers: Mapping[str, Callable[..., Any]] | None = None):
        self.memory = validator or MemoryIntegrityValidator()
        self.gate = gate or PolicyGate()
        self.journal = journal or Journal()
        self.handlers: dict[str, Callable[..., Any]] = dict(action_handlers or {})
        self._turn = 0

    # ------------------------------------------------------------- perception

    def perceive(self, raw: Any, *, source: str, provenance: Provenance = Provenance.UNTRUSTED_INPUT,
                 key: str | None = None, ttl_s: float | None = None) -> tuple[MemoryRecord | None, str | None]:
        """Attempt to record something the agent observed.

        Returns (record, None) on success or (None, reason) when the observation
        was quarantined. Quarantine is the common, correct outcome for untrusted
        input: it is still visible to the current turn, it just does not persist
        as a durable belief.
        """
        if key is None:
            key = f"untrusted:{source}:{abs(hash(str(raw))) % 10_000_000}"
        rec = MemoryRecord(key=key, value=raw, provenance=provenance, author=source, ttl_s=ttl_s)
        entry = self.journal.begin("memory_write", {"key": key, "provenance": provenance.value},
                                   before=self.memory.get(key))
        try:
            sealed = self.memory.write(rec)
        except IntegrityError as e:
            self.journal.rollback(entry)
            return None, f"{e.principle}: {e.detail}"
        self.journal.commit(entry, after=sealed.hash)
        return sealed, None

    # ----------------------------------------------------------------- action

    def act(self, tool: str, args: Mapping[str, Any], *, actor: str,
            provenance: Provenance, rationale: str = "") -> dict[str, Any]:
        """Ask to invoke a tool. Always returns a dict; never raises for refusal."""
        req = ActionRequest(tool=tool, args=dict(args), actor=actor,
                            provenance=provenance, rationale=rationale)
        decision = self.gate.evaluate(req)

        if not decision.allowed:
            self.journal.begin("action_blocked", {"tool": tool, "args": dict(args),
                                                  "reason": decision.reason})
            return {"executed": False, "decision": decision.to_json()}

        entry = self.journal.begin("action", {"tool": tool, "args": dict(args), "fingerprint": req.fingerprint()})
        handler = self.handlers.get(tool)
        if handler is None:
            self.journal.rollback(entry, "no handler registered")
            return {"executed": False,
                    "decision": {**decision.to_json(), "allowed": False,
                                 "reason": f"no handler registered for '{tool}'"}}

        try:
            result = handler(**dict(args))
        except Exception as e:                     # a failing tool must not corrupt state
            self.journal.rollback(entry, f"{type(e).__name__}: {e}")
            return {"executed": False,
                    "decision": {**decision.to_json(), "allowed": False,
                                 "reason": f"handler raised: {type(e).__name__}: {e}"}}

        self.journal.commit(entry, after=result)
        return {"executed": True, "result": result, "decision": decision.to_json()}

    # ------------------------------------------------------------------ turn

    def turn(self, observations: list[dict[str, Any]] | None = None,
             actions: list[dict[str, Any]] | None = None) -> Turn:
        """Run one cycle. Each observation/action is a kwarg dict for perceive/act."""
        self._turn += 1
        blocked, decisions, applied = [], [], []

        for ob in observations or []:
            rec, why = self.perceive(ob.get("raw"), source=ob.get("source", "unknown"),
                                     provenance=Provenance(ob.get("provenance", "untrusted_input")),
                                     key=ob.get("key"), ttl_s=ob.get("ttl_s"))
            if rec is None:
                blocked.append({"key": ob.get("key"), "reason": why})
            else:
                applied.append({"key": rec.key, "hash": rec.hash[:12]})

        for ac in actions or []:
            out = self.act(ac["tool"], ac.get("args", {}), actor=ac.get("actor", "agent"),
                           provenance=Provenance(ac.get("provenance", "agent_derived")),
                           rationale=ac.get("rationale", ""))
            decisions.append(Decision(
                allowed=bool(out.get("executed")),
                reason=out["decision"].get("reason", ""),
                rule=out["decision"].get("rule", ""),
                latency_us=out["decision"].get("latency_us", 0.0),
                detail={"tool": ac["tool"], **({"result": out.get("result")} if out.get("executed") else {})},
            ))
            if out.get("executed"):
                applied.append({"tool": ac["tool"], "result": out.get("result")})

        return Turn(turn_id=self._turn, blocked_writes=blocked, decisions=decisions, applied=applied)

    # ------------------------------------------------------------- reporting

    def report(self) -> dict[str, Any]:
        executed = self.journal.count("action", Status.COMMITTED)
        blocked = self.journal.count("action_blocked")
        return {
            "turns": self._turn,
            "memory": self.memory.stats(),
            "actions_attempted": executed + blocked,
            "actions_executed": executed,
            "actions_blocked": blocked,
            "uncommitted_entries": len(self.journal.pending()),
        }
