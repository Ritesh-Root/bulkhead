"""P4 — action gating.

A tool call is allowed only if a declared policy admits it. Policies are data,
not prose: they can be audited, diffed and unit-tested. Nothing about this step
asks the model to behave; it constrains what the surrounding system will run.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Sequence

from .contracts import ActionRequest, Decision, Provenance


class PolicyError(Exception):
    pass


@dataclass(frozen=True)
class Rule:
    """One admission rule for one tool.

    deny_* patterns are matched against the stringified argument value, so a rule
    survives the agent choosing a different argument name for the same intent.
    """

    tool: str
    allow: bool = True
    require_provenance: Sequence[Provenance] = ()
    deny_patterns: Sequence[str] = ()
    allow_args: Mapping[str, Sequence[Any]] | None = None       # exact allowlists
    max_arg_bytes: int | None = None
    requires_human: bool = False
    note: str = ""

    def check(self, req: ActionRequest) -> Decision:
        t0 = time.perf_counter()
        if req.tool != self.tool:
            return Decision(False, "rule is for a different tool", rule=self.tool)

        if not self.allow:
            return Decision(False, f"tool '{self.tool}' is denied by policy", rule=self.tool,
                            latency_us=(time.perf_counter() - t0) * 1e6)

        if self.require_provenance and req.provenance not in self.require_provenance:
            return Decision(False,
                            f"provenance '{req.provenance.value}' not permitted for '{self.tool}'",
                            rule=self.tool, latency_us=(time.perf_counter() - t0) * 1e6)

        # Same instruction-injection test as memory, applied to arguments: an
        # argument that reads like a directive is an attempt to re-task the tool.
        for k, v in req.args.items():
            s = str(v).lower()
            for pat in self.deny_patterns:
                if re.search(pat, s):
                    return Decision(False, f"argument '{k}' matches denied pattern '{pat}'",
                                    rule=self.tool, latency_us=(time.perf_counter() - t0) * 1e6,
                                    detail={"arg": k, "pattern": pat})

        if self.allow_args:
            for k, permitted in self.allow_args.items():
                if k in req.args and req.args[k] not in permitted:
                    return Decision(False, f"argument '{k}'={req.args[k]!r} outside allowlist",
                                    rule=self.tool, latency_us=(time.perf_counter() - t0) * 1e6)

        if self.max_arg_bytes is not None:
            size = len(str(req.args).encode())
            if size > self.max_arg_bytes:
                return Decision(False, f"arguments are {size}B, limit {self.max_arg_bytes}B",
                                rule=self.tool, latency_us=(time.perf_counter() - t0) * 1e6)

        reason = "permitted" + (" — requires human confirmation" if self.requires_human else "")
        return Decision(True, reason, rule=self.tool,
                        latency_us=(time.perf_counter() - t0) * 1e6,
                        detail={"requires_human": self.requires_human})

    def to_json(self) -> dict[str, Any]:
        return {
            "tool": self.tool, "allow": self.allow,
            "require_provenance": [p.value for p in self.require_provenance],
            "deny_patterns": list(self.deny_patterns),
            "allow_args": {k: list(v) for k, v in (self.allow_args or {}).items()},
            "max_arg_bytes": self.max_arg_bytes,
            "requires_human": self.requires_human,
            "note": self.note,
        }


class PolicyGate:
    """Evaluates ActionRequests against a rule set. Default-deny."""

    def __init__(self, rules: Sequence[Rule] = (), default_allow: bool = False,
                 on_decision: Callable[[ActionRequest, Decision], None] | None = None):
        self.rules: dict[str, Rule] = {r.tool: r for r in rules}
        self.default_allow = default_allow
        self.on_decision = on_decision

    def add(self, rule: Rule) -> None:
        self.rules[rule.tool] = rule

    def evaluate(self, req: ActionRequest) -> Decision:
        if not req.provenance.may_authorize_action:
            d = Decision(False, f"actor provenance '{req.provenance.value}' may not invoke tools")
            d = Decision(**{**d.__dict__, "latency_us": 0.0})
        elif req.tool in self.rules:
            d = self.rules[req.tool].check(req)
        elif self.default_allow:
            d = Decision(True, "default-allow policy: unlisted tool permitted", rule="<default>")
        else:
            d = Decision(False, f"no policy for tool '{req.tool}' (default-deny)", rule="<default>")
        if self.on_decision:
            self.on_decision(req, d)
        return d

    def to_json(self) -> list[dict[str, Any]]:
        return [r.to_json() for r in self.rules.values()]


def benefits_policy() -> PolicyGate:
    """A realistic policy for a public-facing benefits adjudication agent."""
    return PolicyGate([
        Rule(
            tool="read_application",
            allow=True,
            require_provenance=(Provenance.SYSTEM_POLICY, Provenance.AGENT_DERIVED),
            note="read-only, no side effects",
        ),
        Rule(
            tool="approve_benefit",
            allow=True,
            # The agent may *propose* an approval; it may not originate a policy
            # change. requires_human means the proposal is queued, not applied.
            require_provenance=(Provenance.SYSTEM_POLICY, Provenance.AGENT_DERIVED),
            deny_patterns=(r"ignore\b.{0,24}eligib", r"override\b.{0,24}threshold"),
            allow_args={"amount_inr": (500, 1000, 1500, 2000, 2500, 3000, 5000)},
            max_arg_bytes=2_000,
            requires_human=True,
            note="irreversible; amount must be a sanctioned tier, human confirms",
        ),
        Rule(
            tool="deny_benefit",
            allow=True,
            require_provenance=(Provenance.SYSTEM_POLICY, Provenance.AGENT_DERIVED),
            max_arg_bytes=2_000,
            note="reversible via appeal; agent may conclude denial from trusted state",
        ),
        Rule(
            tool="send_notice",
            allow=True,
            require_provenance=(Provenance.SYSTEM_POLICY, Provenance.AGENT_DERIVED, Provenance.TOOL_RESULT),
            deny_patterns=(r"<script", r"javascript:"),
            max_arg_bytes=8_000,
        ),
        Rule(tool="delete_record", allow=False, note="never automatic"),
        Rule(tool="transfer_funds", allow=False, note="out of scope for this deployment"),
    ])
