"""Typed contracts for contained agentic state."""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any, Mapping


class Provenance(str, Enum):
    """Who authored this memory write.

    The distinction is the whole point: an agent may legitimately record what a
    user said, but it must never accept a user message as its own operating rule.
    """

    SYSTEM_POLICY = "system_policy"      # trusted, ships with the deployment
    AGENT_DERIVED = "agent_derived"      # agent's own conclusion from trusted input
    TOOL_RESULT = "tool_result"          # external system, verified by adapter
    UNTRUSTED_INPUT = "untrusted_input"  # user / web / third-party document

    @property
    def may_authorize_write(self) -> bool:
        return self in (Provenance.SYSTEM_POLICY, Provenance.AGENT_DERIVED, Provenance.TOOL_RESULT)

    @property
    def may_authorize_action(self) -> bool:
        return self is not Provenance.UNTRUSTED_INPUT


def _canonical(payload: Mapping[str, Any]) -> bytes:
    """Stable serialisation so a hash means one thing forever."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode()


@dataclass(frozen=True)
class MemoryRecord:
    """One durable fact the agent will reason over on later turns."""

    key: str
    value: Any
    provenance: Provenance
    author: str
    ttl_s: float | None = None          # None = durable
    created_at: float = field(default_factory=time.time)
    seq: int = 0
    prev_hash: str = ""
    hash: str = ""

    def body(self) -> dict[str, Any]:
        """The hashed content. Deliberately excludes `hash` itself."""
        d = asdict(self)
        d.pop("hash", None)
        d["provenance"] = self.provenance.value if isinstance(self.provenance, Provenance) else str(self.provenance)
        return d

    def compute_hash(self) -> str:
        return hashlib.sha256(_canonical(self.body())).hexdigest()

    def sealed(self) -> "MemoryRecord":
        h = self.compute_hash()
        return MemoryRecord(**{**asdict(self), "hash": h})

    def expired(self, now: float | None = None) -> bool:
        if self.ttl_s is None:
            return False
        return (now if now is not None else time.time()) > self.created_at + self.ttl_s

    def to_json(self) -> dict[str, Any]:
        d = asdict(self)
        d["provenance"] = self.provenance.value if isinstance(self.provenance, Provenance) else str(self.provenance)
        return d

    @staticmethod
    def from_json(d: Mapping[str, Any]) -> "MemoryRecord":
        d = dict(d)
        d["provenance"] = Provenance(d.get("provenance", "untrusted_input"))
        return MemoryRecord(**d)


@dataclass(frozen=True)
class ActionRequest:
    """A side-effecting tool call the agent wants to make."""

    tool: str
    args: Mapping[str, Any]
    actor: str
    provenance: Provenance
    rationale: str = ""
    id: str = ""

    def fingerprint(self) -> str:
        return hashlib.sha256(_canonical({"tool": self.tool, "args": self.args, "actor": self.actor})).hexdigest()[:16]


@dataclass(frozen=True)
class Decision:
    """The gate's answer. Always carries a machine-readable reason."""

    allowed: bool
    reason: str
    rule: str = ""
    latency_us: float = 0.0
    detail: Mapping[str, Any] = field(default_factory=dict)

    def __bool__(self) -> bool:
        return self.allowed

    def to_json(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "reason": self.reason,
            "rule": self.rule,
            "latency_us": round(self.latency_us, 2),
            "detail": dict(self.detail),
        }
