# ADR 0001: Deterministic core, model-written prose only

- **Status**: accepted
- **Date**: 2026-12-09

## Context

DriftGuard reviews Terraform plans before merge. A review has to answer three
questions reliably: is this change safe, what does it cost, and has live state
drifted from what the code declares? Engineers will block merges on the answer.

There are two broad ways to build that:

1. **Ask a model to review the plan.** Fast to prototype, and a model is genuinely
   good at reading a diff and writing a paragraph a human understands.
2. **Write deterministic rules and estimates.** Boring, testable, reproducible,
   and terrible at explaining itself in prose.

The failure mode of option 1 is specific and well documented: the model is
confidently wrong at exactly the moment nobody can check. A 3 a.m. reviewer cannot
audit a paragraph, and a model that hallucinates a resource address — or misses a
public ACL — produces a review that *looks* authoritative. For a merge gate, an
unverifiable answer is worse than no answer.

## Decision

**The verdict, findings, counts and cost figures are produced by deterministic
Python. The model writes exactly one paragraph, from a locked context of facts
that are already final, and its output is validated against those facts before it
is shown to anyone.**

Concretely:

- `policy/engine.evaluate` and `pricing/catalog.estimate` are pure functions of
  the plan. Same input, same output, no network.
- `llm.SafeReviewer.summarize` receives a serialised context of addresses, rule
  ids, severities and deltas — never raw plan JSON, and never attribute values.
- `_validate` rejects the paragraph if it names a resource address that is not in
  the plan, contradicts the verdict, contains a credential or account id, or falls
  outside the 2-6 sentence window.
- Any failure — no key, timeout, rate limit, rejected output — falls back to
  `template_headline`, a deterministic paragraph built from the same facts.
- `headline_source` records which path produced the paragraph, so the difference
  is visible in every JSON response.

## Consequences

**Positive**

- A reviewer can verify every number in the comment by reading the code that
  produced it. There is no "trust me" step.
- The test suite can assert the verdict for a given plan, which makes regressions
  in the ruleset visible in CI rather than in production.
- The LLM is optional at every level: no key, no network, no problem.
- Cost: one short completion per review, only when enabled, never on the
  critical path of the decision.

**Negative**

- Rules do not generalise. A new resource type needs a new rule, whereas a model
  would have some opinion about it for free. Mitigated by the ruleset being plain
  Python that any engineer can extend in an afternoon.
- The headline can only describe what the rules found. If the rules miss
  something, the prose will not save the review — which is the correct failure
  mode, because it keeps the gap in the ruleset where it can be tested and fixed.
- Guardrails reject some valid paragraphs (a paragraph that happens to say
  "safe to merge" while discussing a *different*, non-blocking change, for
  example). The fallback is acceptable, and the rejection is logged.

**Alternatives considered**

- *Rego / OPA*: a real policy engine, with a mature ecosystem and a learning
  curve. Rejected for this project because the cross-attribute logic (a security
  group rule that is only a finding when its port range is not HTTP, a cost
  estimate that depends on an instance type) reads worse in Rego than in Python,
  and because it would add a binary dependency to a tool whose value is being
  easy to run in CI.
- *Full model review with a checklist prompt*: rejected for the reasons in the
  context. The model would still be the thing deciding whether a merge is safe.
- *No LLM at all*: a defensible choice, and the tool works that way by default.
  The paragraph is kept because a purely tabular comment is less likely to be
  read by the reviewer who most needs to read it.
