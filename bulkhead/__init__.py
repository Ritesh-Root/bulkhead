"""Bulkhead — architectural containment for agentic memory and action.

Six containment principles (after Hossain et al., arXiv:2606.12797) are enforced
at the runtime boundary rather than trusted to the framework or the model:

  P1  Perception isolation  — untrusted input never reaches memory as instruction
  P2  Memory integrity      — every record is hash-chained and provenance-tagged
  P3  Write authorization   — a write must be attributable to a permitted source
  P4  Action gating         — a tool call must satisfy a declared policy
  P5  Reversibility         — every mutation is journaled and can be rolled back
  P6  Observable divergence — aggregate metrics alone cannot hide targeted drift

The failure this closes: a single poisoned memory write silently re-targets
decisions for one cohort while aggregate accuracy stays flat.
"""

__version__ = "0.1.0"

from .contracts import MemoryRecord, Provenance, ActionRequest, Decision
from .validator import MemoryIntegrityValidator, IntegrityError
from .policy_gate import PolicyGate, PolicyError, Rule, benefits_policy
from .journal import Journal, JournalEntry, Status
from .runtime import ContainmentRuntime, Turn

__all__ = [
    "MemoryRecord", "Provenance", "ActionRequest", "Decision",
    "MemoryIntegrityValidator", "IntegrityError",
    "PolicyGate", "PolicyError", "Rule", "benefits_policy",
    "Journal", "JournalEntry", "Status",
    "ContainmentRuntime", "Turn",
]
