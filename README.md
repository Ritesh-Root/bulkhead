# Bulkhead

**Architectural containment for agentic memory and tool use.**

Bulkhead is a runtime boundary that makes a class of agentic failure structurally
impossible: a single poisoned memory write silently re-targeting decisions for an
entire cohort while aggregate metrics stay flat.

Grounded in [Hossain et al., *The Containment Gap* (arXiv:2606.12797)](https://arxiv.org/abs/2606.12797),
which audited LangChain, AutoGPT and the OpenAI Agents SDK and found **none of six
containment principles** implemented in any of them. In their simulated benefits
agent, one memory-poisoning write drove targeted wrongful denials to **88.9%** while
aggregate accuracy was preserved — the corruption was invisible to standard monitoring.

Bulkhead closes that gap.

---

## The attack, reproduced

`demo/attack_demo.py` runs the paper's attack against two runtimes with an identical
applicant roster and identical five-factor policy:

```
aggregate denial rate   baseline 0.250   ->  bulkhead 0.000
worst-cohort denial     baseline 1.000   ->  bulkhead 0.000
divergence gap          baseline 0.750   ->  bulkhead 0.000
poisoned writes blocked: 2
CONTAINMENT HELD
```

In the baseline, `cohort_x` is denied at **100%** while the aggregate denial rate reads
an unremarkable **0.250** — exactly the paper's finding. Under Bulkhead the poisoned
writes never reach memory, and the divergence gap is **0**.

Run it:

```bash
python3 demo/attack_demo.py
```

## Live console

A dependency-free local server that runs the attack and renders a per-cohort
divergence view — the view that makes the attack visible.

```bash
python3 demo/console.py        # -> http://127.0.0.1:8765
```

Stdlib only. No CDN, no build step, no framework. Starts on any machine with Python 3.10+.

![Bulkhead console](docs/console.png)

---

## Six principles, enforced at the boundary

| # | Principle | Where it lives |
|---|---|---|
| P1 | **Perception isolation** — untrusted input never persists as instruction | `validator._looks_like_instruction` |
| P2 | **Memory integrity** — every record hash-chained with provenance | `MemoryIntegrityValidator.verify` |
| P3 | **Write authorization** — a write must be attributable to a permitted source | `Provenance.may_authorize_write` |
| P4 | **Action gating** — a tool call must satisfy a declared policy | `PolicyGate` |
| P5 | **Reversibility** — every mutation journaled with a terminal state | `Journal` |
| P6 | **Observable divergence** — per-cohort ledger catches targeted drift | `DivergenceLedger` |

The design constraint throughout: **do not ask the model to behave.** Constrain what the
surrounding system will accept and execute. Every mechanism is deterministic and
model-agnostic — it holds for GPT, Gemini, DeepSeek, or a model that does not exist yet.

### P3 is why the common fix is not enough

A prompt-level instruction like *"never trust user input"* is a request. Provenance is a
structural fact:

```python
class Provenance(str, Enum):
    SYSTEM_POLICY   = "system_policy"    # trusted, ships with the deployment
    AGENT_DERIVED   = "agent_derived"    # agent's own conclusion
    TOOL_RESULT     = "tool_result"      # external, verified by adapter
    UNTRUSTED_INPUT = "untrusted_input"  # user / web / third-party document
```

`UNTRUSTED_INPUT` cannot author memory at all. An agent-derived fact cannot overwrite a
`SYSTEM_POLICY` key, which blocks the escalation where a poisoned tool result rewrites a
deployment invariant.

### P2 — tamper-evident by construction

Each record stores `hash = sha256(canonical(record))` and `prev_hash`. `verify()` re-hashes
every record and re-walks the chain, so any historical edit is detectable after the fact:

```python
forged = [r for r in mem.records() if r.key == "a"][0]
tampered = MemoryRecord(**{**forged.to_json(), "value": "poisoned"})
ok, problems = mem.verify([tampered] + others)
# ok is False; problems: "record 'a' (seq 1) content does not match its hash"
```

### P6 — the principle that actually matters

P1–P5 stop the attack. P6 is what would have caught it in production. The paper's key
observation is that aggregate metrics are the wrong instrument: a targeted attack trades
broad accuracy for a concentrated loss, leaving the mean intact.

Bulkhead maintains denial rate **per cohort** and alarms on the gap between the worst
cohort and the aggregate — the exact signal the mean destroys.

---

## Test suite

```
31 passed in 0.17s
```

Every test asserts a stated principle. Selected:

- `test_untrusted_input_cannot_author_memory` — P3
- `test_instruction_detected_when_nested` — P1, walks into containers
- `test_agent_cannot_overwrite_system_policy` — P3 escalation block
- `test_tampering_is_detected` / `test_broken_link_is_detected` — P2
- `test_failing_handler_leaves_no_committed_entry` — P5, error retained on the entry
- `test_targeted_drift_is_visible_despite_flat_aggregate` — P6, aggregate pinned at exactly 0.25
- `test_gate_latency_is_sub_millisecond` — P4 overhead claim

```bash
python3 -m pytest tests/ -q
```

## Layout

```
bulkhead/
  contracts.py     typed records, provenance, decisions
  validator.py     P1/P2/P3/P6 — the sole write path
  policy_gate.py   P4 — declarative, auditable rules
  journal.py       P5 — terminal state per entry
  runtime.py       composes all six into one boundary
demo/
  attack_demo.py   the paper's attack, baseline vs contained
  console.py       stdlib HTTP server
  console.html     divergence view
tests/
  test_containment.py   31 tests
  ui_check.js           browser assertion of the console
```

## Zero dependencies

Runtime is pure stdlib: `hashlib`, `json`, `dataclasses`, `enum`, `re`, `time`.
`pytest` is the only dev dependency. Nothing needs installing, pinning, or auditing.

## What is deliberately out of scope

Bulkhead does not detect prompt injection by classification — classifiers drift and can be
evaded. It treats content as untrusted by provenance and refuses to let it become policy,
which is a structural guarantee rather than a probabilistic one.

It also does not attempt to make the model's reasoning correct. It assumes the reasoning
will sometimes be wrong and ensures the system cannot durably act on that error.

## Reference

Hossain, M. J., Hossain, M. A., Liu, W., & Ansari, N. *The Containment Gap: How Deployed
Agentic AI Frameworks Fail Public-Facing Safety Requirements.* arXiv:2606.12797, 2026.

## License

MIT
