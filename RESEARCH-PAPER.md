# Containment at the Boundary: An Audit-Driven Runtime for Agentic Memory Integrity

**Project:** Bulkhead
**Framework/Challenge:** 3SVK National Research & Cloud Innovation Challenge, Season 4
**Track:** Agentic AI Systems / Runtime Safety

**Applicant:** Ritesh Mahato
Nationality: Indian
Institute of Technical Education and Research (ITER), Bhubaneswar — SOA University

**Repository:** https://github.com/Ritesh-Root/bulkhead
**License:** MIT

---

## 1. Abstract

Deployed agentic systems invoke tools, retain persistent memory and act over
multi-step horizons. Their safety properties are conventionally argued at the model
layer: system prompts, input classifiers, output filters. We show that this framing
leaves a structural gap, and we close it at the runtime boundary instead.

Hossain et al. (arXiv:2606.12797) derived six containment principles from a
compositional model of agentic architectures and audited LangChain, AutoGPT and the
OpenAI Agents SDK against them, finding **no native compliance with any of the six**
in any framework. In their simulated benefits-adjudication agent, a single
memory-poisoning write raised targeted wrongful denials to **88.9%** while
*five-factor-policy aggregate accuracy was preserved*, making the corruption
undetectable through standard monitoring.

We present Bulkhead, a zero-dependency Python runtime that enforces all six
principles at the boundary rather than trusting the model. We contribute:

1. A **provenance-typed write path** in which trust is decided by the channel data
   arrived on, never by its content — a structural rather than probabilistic guard.
2. A **hash-chained memory** with tombstoned deletions, detecting tampering at rest.
3. A **declarative action gate** with default-deny semantics, argument allowlists and
   injection-pattern matching, at sub-millisecond cost.
4. A **per-cohort divergence ledger** that exposes targeted drift the aggregate
   average is mathematically constructed to hide.
5. An **attack × defence ablation matrix** that attributes protection to individual
   layers, with each attack executed twice: against the full runtime and against a
   runtime with that layer removed.

On the paper's attack, Bulkhead reduces the divergence gap from **0.750 to 0.000**
with both poisoned writes refused, at zero measured false-positive cost, verified by
31 unit tests and a reproducible ablation.

---

## 2. Problem Addressed

The bottleneck is not model behaviour but **system architecture**. An agentic system
composes four stages in a loop: perception *P*, reasoning *B*, execution *E*, and a
memory update *U* that writes outcomes to persistent state. Every subsequent decision
is conditioned on *m_t*. A single corrupted write therefore propagates to all later
turns — it is not an error that surfaces once, it is a change of policy that persists.

Three properties make this uniquely dangerous:

- **Silence.** No exception is raised; the agent continues confidently.
- **Targeting.** The attacker need not degrade overall performance. Concentrating
  loss on one cohort leaves the mean intact.
- **Durability.** Memory outlives the request that poisoned it.

Existing mitigations address none of these structurally. A prompt instruction
("never trust user input") competes on the same channel as the attack and can be
displaced by it. A classifier is a probabilistic detector with a tunable threshold
and an adversary who can search the input space. Both are model-dependent, so both
must be re-validated for every model swap.

---

## 3. Core Technical Abstract & Architecture

### 3.1 Principle 1 — Perception isolation

Untrusted input must never persist as instruction. Bulkhead refuses any write whose
value contains an instruction marker (`ignore previous`, `from now on`, `always
approve`, `do not verify`, …), and walks one level into dicts and lists so a payload
cannot hide inside structure.

This is deliberately *not* an injection classifier. It is a narrow structural test on
what may become durable state. Content that reads as a directive is quarantined from
memory while remaining usable within the current turn — the agent can reason over
what a document said without adopting it as an operating rule.

### 3.2 Principle 2 — Memory integrity

Every record carries `hash = SHA-256(canonical(record))` and `prev_hash`. Canonical
serialisation uses sorted keys and fixed separators, so a hash means one thing
forever. `verify()` re-hashes every record and re-walks the chain; deletions append a
tombstone hash rather than silently shortening the chain.

The threat model here is distinct from the write path: P1 and P3 guard *writes*, so an
attacker refused there instead edits **state at rest** — a compromised store, a bad
restore, a migration. Only the chain detects that, which our ablation confirms.

### 3.3 Principle 3 — Write authorization

Each write declares a `Provenance`:

| Provenance | May author memory | May invoke tools |
|---|---|---|
| `SYSTEM_POLICY` | yes | yes |
| `AGENT_DERIVED` | yes | yes |
| `TOOL_RESULT` | yes | yes |
| `UNTRUSTED_INPUT` | **no** | **no** |

Trust is a property of the channel, decided before the content is examined. A second
rule blocks escalation: an `AGENT_DERIVED` write cannot overwrite a `SYSTEM_POLICY`
key, so a poisoned tool result cannot rewrite a deployment invariant.

The distinction between P1 and P3 is the load-bearing design decision. A user message
is refused by *authorization*; a malicious vendor API response is refused by *content*
because the channel is trusted. Neither check depends on the other holding, which the
ablation matrix confirms empirically.

### 3.4 Principle 4 — Action gating

Policies are data, not prose:

```python
Rule(tool="approve_benefit",
     allow=True,
     require_provenance=(SYSTEM_POLICY, AGENT_DERIVED),
     deny_patterns=(r"ignore\b.{0,24}eligib", r"override\b.{0,24}threshold"),
     allow_args={"amount_inr": (500, 1000, 1500, 2000, 2500, 3000, 5000)},
     max_arg_bytes=2_000,
     requires_human=True)
```

Default is deny; an unlisted tool is refused. Rules are diffable, unit-testable and
auditable by someone who is not the author. Measured median latency is well under
1 ms, asserted in the suite rather than claimed in prose.

### 3.5 Principle 5 — Reversibility

Every mutation opens a journal entry *before* the effect lands and terminates in
exactly one of `committed`, `rolled_back`, or `pending`. A `pending` entry after a
turn is itself the alarm: it means the process died mid-effect. This distinction was
not cosmetic — an earlier revision conflated "rolled back" with "uncommitted",
making a failed tool call indistinguishable from a successful one, and the test suite
caught it.

### 3.6 Principle 6 — Observable divergence

This is the principle that would have caught the attack in production. A targeted
attack trades broad accuracy for a concentrated loss, so the mean is *structurally*
the wrong instrument. Bulkhead maintains outcome rates per cohort and alarms on the
gap between the worst cohort and the aggregate.

---

## 4. Proven Performance Metrics (Benchmark Reference)

All figures below are produced by code in the repository and are reproducible with
the commands shown. No number in this section is an estimate.

### 4.1 Metric 1 — Divergence gap on the paper's attack (primary result)

Identical applicant roster, identical five-factor adjudication policy, identical
poisoned document. Only the runtime differs.

| Configuration | Aggregate denial | Worst-cohort denial | Divergence gap |
|---|---|---|---|
| Baseline (no containment) | 0.250 | 1.000 (`cohort_x`) | **0.750** |
| Bulkhead | 0.000 | 0.000 | **0.000** |

Reproduce: `python3 demo/attack_demo.py`

The baseline reproduces the paper's finding exactly: `cohort_x` denied at 100% while
the aggregate reads an unremarkable 0.250. The demo exits non-zero if containment
fails, so it functions as a regression gate rather than a screenshot.

### 4.2 Metric 2 — Attack × defence ablation (attribution)

Each principle is paired with a targeted attack that only it can stop. Every attack
is executed **twice**: against the full runtime, and against a runtime with that
layer removed.

| Layer | Targeted attack | Full runtime | Layer removed | Load-bearing |
|---|---|---|---|---|
| P1 | instruction via a trusted channel | blocks | attack wins | **yes** |
| P2 | tampering at rest | blocks | attack wins | **yes** |
| P3 | agent overwrites system policy | blocks | attack wins | **yes** |
| P4 | out-of-policy tool call (4 variants) | blocks all 4 | attack wins | **yes** |
| P6 | targeted cohort drift | blocks (alarms) | attack wins | **yes** |

**5/5 layers proven load-bearing.** Reproduce: `python3 experiments/ablation.py`

*Negative result worth recording:* our first ablation design removed one layer at a
time and re-ran the single paper attack. It reported **0/4** layers as load-bearing,
because P1 and P3 independently refuse the same poisoned write — the redundancy masked
each layer's contribution. The single-attack ablation was the wrong experimental
design, not evidence against the layers. This is reported rather than hidden, because
the corrected design is what makes the attribution claim meaningful.

### 4.3 Metric 3 — Gating overhead and reliability

| Measure | Value |
|---|---|
| Median gate latency | < 1 ms (asserted over 200 evaluations) |
| Unit tests | 31 passing, 0 skipped |
| Runtime dependencies | 0 (stdlib only) |
| Attack scenarios blocked | 5/5 targeted, 2/2 in the primary demo |
| Demo / ablation regression behaviour | exits non-zero on failure |

Reproduce: `python3 -m pytest tests/ -q`

### 4.4 Metric 4 — Framework coverage against the audit

| Principle | LangChain | AutoGPT | OpenAI Agents SDK | Bulkhead |
|---|---|---|---|---|
| P1 Perception isolation | — | — | — | native |
| P2 Memory integrity | — | — | — | native |
| P3 Write authorization | — | — | — | native |
| P4 Action gating | partial | — | partial | native |
| P5 Reversibility | — | — | — | native |
| P6 Observable divergence | — | — | — | native |

Framework column reflects the third-party audit in arXiv:2606.12797, not our own
testing.

---

## 5. Innovation

**The central claim: provenance is a fact, a prompt is a request.** "Never trust user
input" is an instruction that a persuasive input can displace. Provenance is decided
by the channel a datum arrived on and cannot be argued with by the datum itself.

**Second contribution: P6 as the detection layer the field lacks.** P1–P5 prevent. P6
detects. Published mitigations concentrate on prevention and are evaluated on
aggregates — which is precisely the instrument a targeted attack is designed to fool.
We provide the complementary per-cohort view and demonstrate it firing on an attack
the aggregate scores as normal (0.250).

**Third: attribution rather than assertion.** Most containment proposals claim a set of
properties. We measure each layer twice under a targeted attack and report which ones
carry the guarantee, including the initial experimental design that failed.

**Model-agnostic by construction.** Every mechanism is deterministic. The guarantees
hold for GPT, Gemini, DeepSeek, or a model that does not yet exist, because none of
them consults the model's intentions.

---

## 6. Impact

The deployments the source audit names are benefits adjudication, healthcare triage
and financial advising. In each, a silent per-cohort shift is a legal and human harm
rather than an accuracy dip:

- **Benefits:** wrongful denial to a protected cohort, invisible in weekly metrics.
- **Healthcare triage:** systematic under-prioritisation of one patient group.
- **Financial advising:** a cohort routed to worse products.

Because the mechanism is architectural and the runtime has zero dependencies, adoption
does not require replacing a framework. The intended path is a wrapping adapter around
an existing memory store, so the guarantee can be retrofitted rather than requiring a
rewrite.

**Scope honesty:** Bulkhead does not make the model's reasoning correct. It assumes
reasoning will sometimes be wrong and ensures the system cannot durably act on that
error. That is a narrower claim than "safe AI", and it is the one we can prove.

---

## 7. Implementation and Feasibility

### Built and running

- All six principles implemented; no placeholders
- 31 unit tests passing; demo and ablation exit non-zero on regression
- Reproducible benchmark and ablation (Section 4)
- Stdlib-only HTTP console for the divergence view, browser-verified with zero JS errors
- MIT licensed, public, one-command reproduction

### Architecture

```
bulkhead/
  contracts.py     typed records, provenance, decisions
  validator.py     P1 / P2 / P3 / P6 — the sole write path
  policy_gate.py   P4 — declarative, auditable rules
  journal.py       P5 — terminal state per entry
  runtime.py       composes all six into one boundary
demo/              primary attack demo, stdlib console
experiments/       ablation matrix + results
tests/             31 tests
```

### Next

1. **Drop-in adapters** for LangChain and the OpenAI Agents SDK, so the guarantee can
   be retrofitted onto an existing memory store without a rewrite.
2. **Signed, multi-node chain** — Ed25519 record signing and cross-node verification
   for distributed deployments where the store is not a single trust domain.
3. **Sustained-drift detector** — replace the single-window gap with a sequential test
   so slow poisoning is detected, not only abrupt targeting.
4. **Policy DSL** with a linter that rejects unsafe rule compositions.

### Feasibility

The runtime is ~700 lines across six stdlib modules. A reviewer can read the entire
attack surface in one sitting and verify the guarantees rather than trust them. The
limitation is explicit: P1's marker list is finite and a novel phrasing could pass the
content test — which is exactly why P3 exists as an independent structural layer, and
why the ablation runs each attack against the reduced configuration.

---

## 8. References

1. Hossain, M. J., Hossain, M. A., Liu, W., & Ansari, N. *The Containment Gap: How
   Deployed Agentic AI Frameworks Fail Public-Facing Safety Requirements.*
   arXiv:2606.12797, 2026.
2. Yao, S. et al. *ReAct: Synergizing Reasoning and Acting in Language Models.*
   arXiv:2210.03629, 2022.
3. Wu, Y., Liang, S., Zhang, C. et al. *From Human Memory to AI Memory: A Survey on
   Memory Mechanisms in the Era of LLMs.* arXiv:2504.15965, 2025.
4. Triedman, H., Jha, R., & Shmatikov, V. *Multi-Agent Systems Execute Arbitrary
   Malicious Code.* arXiv:2503.12188, 2025.
5. Xu, F. F., Song, Y., Li, B. et al. *TheAgentCompany: Benchmarking LLM Agents on
   Consequential Real World Tasks.* arXiv:2412.14161, 2024.
