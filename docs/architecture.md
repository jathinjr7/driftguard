# Architecture

```
 terraform show -json plan.out
        │
        ▼
┌───────────────────────────────────────────────────────────────────┐
│ plan.py                                                          │
│   PlanSummary ──▶ ResourceChange ──▶ AttributeChange             │
│   • drops no-op entries                                          │
│   • masks secrets (password / token / key hints)                 │
│   • filters plumbing attributes (id, arn, tags_all)              │
└──────────────────────────────┬────────────────────────────────────┘
                               │
              ┌────────────────┼─────────────────┬──────────────────┐
              ▼                ▼                 ▼                  ▼
┌──────────────────┐  ┌─────────────────┐  ┌──────────────┐  ┌──────────────┐
│ policy/engine.py │  │ pricing/catalog │  │ drift.py     │  │ review.py    │
│ 24 rules         │  │ embedded list   │  │ declared vs  │  │ orchestration│
│ severity order   │  │ prices, region  │  │ live state   │  │ + rendering  │
│ suppression      │  │ multiplier      │  │ risk classes │  │              │
│ posture score    │  │                 │  │              │  │              │
└────────┬─────────┘  └────────┬────────┘  └──────┬───────┘  └──────┬───────┘
         │                     │                  │                 │
         └─────────────────────┴────────┬─────────┴─────────────────┘
                                       ▼
                            ┌────────────────────┐
                            │  verdict + cost    │
                            └─────────┬──────────┘
                                      │
                    ┌─────────────────┴─────────────────┐
                    ▼                                   ▼
          ┌──────────────────┐                 ┌──────────────────┐
          │ llm.py           │                 │ render_pr_comment│
          │ guarded headline │                 │ render_text      │
          │ (optional)       │                 │ (deterministic)  │
          └──────────────────┘                 └──────────────────┘
```

## The design rule

**The verdict, every finding, every count and every dollar figure are computed by
deterministic Python. The LLM is only ever asked to write one opening paragraph,
from a context of already-final facts.**

This is not an accident of scope. It is the point of the project, and it is
enforced in four places:

| Guarantee | Enforced where |
| --- | --- |
| The model never sees raw plan JSON | `llm._build_prompt` serialises a curated context (addresses, rule ids, severities, deltas) — never attribute values |
| The model cannot invent a resource | `SafeReviewer._validate` rejects any `aws_*` address absent from the plan |
| The model cannot flip the verdict | `_validate` rejects prose that contradicts the computed verdict ("safe to merge" on a failed review) |
| The model cannot leak credentials | `_validate` rejects access keys, ARNs and account ids; the prompt context never contains them |
| A model outage is invisible | Any exception or rejected output falls back to `template_headline`, and `headline_source` records which path ran |

`headline_source` is always one of `llm` or `template`, so a reviewer can tell
whether the paragraph they are reading was written by a model or by the template.
The numbers above it are identical either way.

## Modules

### `plan.py` — normalisation

Terraform's plan JSON is large, nested and version-dependent. `parse_plan`
reduces it to a flat `PlanSummary` of `ResourceChange` objects with attribute-level
diffs. Three normalisations happen here and nowhere else:

- **no-op removal** — `no-op` actions are dropped, so a plan that changes nothing
  reviews as an empty plan rather than a wall of noise;
- **secret masking** — any attribute whose name hints at a secret is replaced with
  `<sensitive>` before it reaches a rule, a renderer, or a prompt;
- **plumbing filtering** — `id`, `arn`, `tags_all` and similar computed attributes
  are removed from the diff because they change on every apply and carry no
  review signal.

`load_plan` accepts the output of `terraform show -json` directly.

### `policy/ruleset.py` — the rules

Rules are plain Python objects, not Rego or HCL:

```python
Rule(
    id="SEC001",
    title="S3 bucket with public ACL",
    severity=Severity.CRITICAL,
    category=RuleCategory.SECURITY,
    resource_types=("aws_s3_bucket",),
    check=lambda r, rule: _check_s3_public_acl(rule, r),
    remediation="Remove the ACL and keep public access blocks enabled.",
    framework="CIS AWS Foundations",
    control="2.1.5",
)
```

A rule declares which resource types it applies to, whether it only runs when the
resource actually changes (`change_only`), the severity it reports, and the
remediation text a reviewer will read. Every rule carries a framework and control
so a finding can be traced back to an external benchmark rather than to a
developer's opinion.

See [rules.md](rules.md) for the generated reference table.

### `policy/engine.py` — evaluation

`evaluate(plan, rules, suppress, fail_on)` walks every resource against every
applicable rule, sorts findings by severity, and computes:

- **`verdict`** — `pass`, `warn` or `fail`, driven by the `fail_on` threshold;
- **`posture_score`** — 0-100, where repeated findings of the same rule lose less
  weight than the first one. A plan with twenty instances of the same missing tag
  should not score the same as twenty independent critical findings;
- **`suppressed`** — acknowledged findings, kept visible in the output;
- **`rule_errors`** — exceptions raised by a rule. These are *never* swallowed:
  a rule that raises is a DriftGuard bug, and turning that into a clean pass would
  be the most dangerous possible failure mode.

### `pricing/catalog.py` — cost estimation

A deliberately small, offline price list for the resources that dominate a
typical Terraform plan: EC2 instances, RDS instances, EBS volumes, NAT gateways,
load balancers and CloudWatch log groups. Prices are embedded rather than fetched
so a review is reproducible, fast, and works in an air-gapped CI runner.

`Catalog(region).estimate(change)` returns a `CostEstimate` with
`before_monthly`, `after_monthly`, `delta` and a human-readable `drivers` list.
`total_delta` sums them. The region multiplier covers the difference between
`us-east-1` list prices and the region the plan actually targets.

The estimates are **planning-grade, not billing-grade**. They ignore reserved
capacity, savings plans, enterprise discounts, data transfer and tax. That is the
right trade for a merge gate: the question is "is this change roughly $20 or
roughly $2,000 a month", not "what will the invoice say to the cent".

### `drift.py` — live-state comparison

`detect_drift(declared, live, resource_types)` compares the attributes Terraform
believes it manages against what is actually deployed, and classifies each
difference by kind and risk:

| Kind | Examples | Highest risk |
| --- | --- | --- |
| `security` | ACLs, bucket policies, security group rules, public access | critical |
| `capacity` | instance class, allocated storage, autoscaling bounds | medium |
| `configuration` | anything not otherwise classified | medium |
| `metadata` | tags, descriptions | low |
| `deleted` | resource missing from live state | critical |
| `unmanaged` | resource present live but absent from Terraform | high |

Each item carries an explanation written for an operator: a capacity drift is
flagged as evidence of an emergency manual change that was never codified, which
is usually the more interesting signal than the raw diff.

### `review.py` — orchestration

`Reviewer.review(plan, live_state, use_llm)` runs the pipeline in a fixed order
and returns a `Review` dataclass with everything the renderers need:
`plan_summary`, `policy`, `cost`, `drift`, `headline`, `headline_source`,
`verdict`.

The verdict combines policy and cost:

```
fail   if policy blocks (findings at or above fail_on) or cost exceeds the threshold
pass   otherwise
```

### `app.py` — HTTP surface

A small FastAPI application with the same engine behind it:

| Endpoint | Purpose |
| --- | --- |
| `GET /health` | liveness, rule count, whether an LLM key is configured |
| `GET /api/v1/rules` | the ruleset as JSON |
| `GET /api/v1/fixtures` | bundled scenarios |
| `POST /api/v1/review` | review a plan (bare plan, or `{plan, options}` envelope) |
| `POST /api/v1/review/fixture/{name}` | review a bundled scenario |
| `POST /api/v1/drift` | compare declared and live state |
| `POST /api/v1/render/comment` | the PR comment as `text/plain` markdown |
| `POST /api/v1/github/webhook` | HMAC-verified entry point for a GitHub Action |

Every response carries `x-request-id` and `x-response-time-ms`, and the body is
capped at 8 MB so a CI accident cannot exhaust memory on the service.

### `cli.py`

`driftguard review|drift|rules|serve`, with `--format text|json|markdown`.
Exit codes are part of the contract: **0 = pass, 1 = policy fail, 2 = usage or
parse error**. A CI step can therefore gate a merge on the exit code alone.

## What is deliberately absent

- **No network calls in the review path.** Prices are embedded; the only optional
  call is the LLM headline.
- **No state.** The service is a pure function of the plan it is handed, so it
  scales horizontally and needs no database.
- **No policy engine binary.** No Rego, no OPA server, no HCL parsing. The whole
  ruleset is importable Python that a reviewer can read in one sitting.
