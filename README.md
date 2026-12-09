<p align="center">
  <img src="docs/assets/driftguard-logo.svg" alt="DriftGuard" width="720">
</p>

<h1 align="center">DriftGuard</h1>

<p align="center">
  <b>Terraform plan review that a CI pipeline can block a merge on.</b><br>
  Security policy, cost estimation and live-state drift — with a deterministic core
  and a model that is only allowed to write the first paragraph.
</p>

<p align="center">
  <a href="demo/index.html"><b>▶ Open the interactive demo</b></a> ·
  <a href="docs/architecture.md">Architecture</a> ·
  <a href="docs/rules.md">Rule reference</a> ·
  <a href="docs/runbooks.md">Runbooks</a>
</p>

<p align="center">
  <a href="https://www.python.org/downloads/"><img alt="Python 3.10+" src="https://img.shields.io/badge/python-3.10%2B-blue.svg"></a>
  <a href="https://www.terraform.io/"><img alt="Terraform" src="https://img.shields.io/badge/terraform-%E2%89%A51.6-623CE4"></a>
  <img alt="Tests" src="https://img.shields.io/badge/tests-264-brightgreen.svg">
  <img alt="Coverage" src="https://img.shields.io/badge/coverage-92%25-brightgreen.svg">
  <img alt="License" src="https://img.shields.io/badge/license-MIT-green.svg">
</p>

---

```
$ terraform show -json plan.out > plan.json
$ driftguard review plan.json --cost-threshold 300

==============================================================================
  DriftGuard  |  verdict: FAIL  |  posture: 2/100
==============================================================================
  Changes     +10  ~1  -0  !1
  Findings    16 total, 8 blocking
  Cost        +$1,593.95/mo (+$19,127.40/yr)

  This plan is blocked: 8 of 16 finding(s) are at or above the merge threshold,
  across 12 resource change(s). The highest-risk item is DST001 on
  aws_db_instance.orders: aws_db_instance orders will be replaced (destroy then
  recreate). 1 destructive operation(s) are included, so review the replace/delete
  entries before approving. The estimated monthly cost increase is $1,593.95
  ($19,127 annualised).

------------------------------------------------------------------------------
  FINDINGS
------------------------------------------------------------------------------
  [BLOCK   ] DST001 critical aws_db_instance.orders
             Stateful resource destroyed or replaced: aws_db_instance orders will be replaced
             (destroy then recreate). Stateful services lose their data on delete; confirm a
             backup exists and that the replacement is intentional.
             fix: Take a final snapshot, or use create_before_destroy / deletion protection. If
             the replacement is intended, get a second reviewer to sign off explicitly.
  [BLOCK   ] SEC001 critical aws_s3_bucket.customer_exports
             S3 bucket with public ACL: S3 bucket customer_exports is created with a public ACL
             'public-read'. Anyone on the internet can enumerate or read this bucket.
             fix: Remove the ACL and keep public access blocks enabled. Serve public assets
             through CloudFront with an Origin Access Control.
  [BLOCK   ] SEC007 critical aws_iam_policy.deploy
             IAM policy with wildcard action: IAM policy on deploy grants 'Action: *' with
             Allow. This is full administrative privilege.
  ...

------------------------------------------------------------------------------
  COST DRIVERS
------------------------------------------------------------------------------
    +$1,121.28/mo  aws_instance.jenkins
                            m5.8xlarge on-demand @ $1.5360/hr
      +$373.40/mo  aws_db_instance.orders
                            db.r5.large on-demand @ $0.240/hr
                            Multi-AZ standby doubles instance cost
       +$50.00/mo  aws_ebs_volume.data
                            500 GB gp2 @ $0.10/GB-month
       +$32.85/mo  aws_nat_gateway.az_b
                            $0.045/hr fixed + $0.045/GB processed
       +$16.43/mo  aws_lb.api
                            $0.0225/hr fixed + LCU charges
==============================================================================
  Markdown for a pull request: re-run with --format markdown

$ echo $?
1
```

---

## Why this exists

Terraform plans are read in two places: by a reviewer with ten minutes, and by
nobody at all. The second case is how a public S3 ACL, an `m5.8xlarge` dev box and
a deleted database reach production.

The obvious fix — "ask a model to review the plan" — produces a review that *looks*
authoritative and cannot be checked. A reviewer at 3 a.m. cannot audit a paragraph.
So DriftGuard is built around a different rule:

> **The model writes the first paragraph. The engine makes every decision.**

| Principle | How it is enforced |
| --- | --- |
| Never guess | The verdict is a pure function of the plan: same input, same output, no network. `test_review_is_deterministic` |
| Never leak secrets | Secret-hinted attributes are masked before any rule, renderer or prompt sees them. `test_sensitive_values_are_masked` |
| Never invent resources | LLM prose naming an address that is not in the plan is rejected. `test_invalid_output_is_rejected` |
| Never flip the verdict | Prose contradicting the computed verdict is rejected. `test_llm_cannot_change_the_verdict` |
| Never fail silently | A rule that raises is reported in `rule_errors`, never turned into a pass. `test_rule_errors_are_surfaced_not_swallowed` |
| Always degrade | No key, timeout or bad output → deterministic template paragraph. `test_exception_degrades_to_template` |

---

## What it catches

The bundled risky plan is a realistic "someone is in a hurry" change. DriftGuard
reviews it in half a millisecond of compute, offline:

| | |
| --- | --- |
| Resource changes | 12 |
| Findings | 16 (8 blocking) |
| Posture score | 2 / 100 |
| Cost delta | **+$1,593.95/mo (+$19,127/yr)** at `us-east-1` list prices |
| Verdict | `fail`, exit code 1 |

The blocking findings:

- `DST001` — replacing `aws_db_instance.orders` destroys its storage
- `SEC001` — `aws_s3_bucket.customer_exports` gets a `public-read` ACL
- `SEC007` — an IAM policy grants `Action: "*"` on `Resource: "*"`
- `DST002` — `force_destroy = true` on a data bucket
- `REL001` — deletion protection switched off on a database
- `SEC002` — a bucket created without default encryption
- `SEC004` — SSH open to `0.0.0.0/0` on a bastion security group
- `SEC012` — an unencrypted EBS volume

The same plan reviewed by a human is a wall of JSON. The clean fixture, by
contrast, reviews as `pass` with a +$8.00/mo delta — the tool is not simply
"always red".

Those figures use the `us-east-1` default. `--region ap-south-1` prices the same
plan at +$1,530.20/mo, because the catalog applies a regional multiplier rather
than assuming one global price.

### Drift

`driftguard drift` compares what Terraform declares against what is actually
deployed and ranks the differences by risk:

```
$ driftguard drift fixtures/drift-sample.json

==========================================================================
  Drift  |  4 resource(s)  |  highest risk: critical
==========================================================================

  [CRITICAL] aws_s3_bucket.customer_exports
             acl: private -> public-read
             'acl' changed from private to public-read outside Terraform.
             Security-relevant drift should be investigated as a potential
             unauthorised change, not silently re-applied.

  [CRITICAL] aws_security_group.bastion
             ingress: [{"from_port": 22, "cidr_blocks": ["10.42.0.0/16"]}] -> ...
             'ingress' now allows 0.0.0.0/0 where the code allows 10.42.0.0/16.
             A rule opened to the internet outside Terraform is the classic
             signature of an unauthorised or emergency change.

  [HIGH    ] aws_db_instance.orders
             deletion_protection: true -> false
             'deletion_protection' is true in code but false in the account.
             A destroy would succeed today. Re-apply to restore the protection,
             then find out who turned it off.

  [MEDIUM  ] aws_db_instance.orders
             instance_class: db.r5.large -> db.r5.2xlarge
             Someone resized this outside Terraform, which usually means an
             emergency change that was never codified.
```

A capacity change is the interesting one. It is rarely malicious — it is an
on-call engineer fixing an incident by hand — and it means the next `terraform
apply` will silently undo the fix. Surfacing that before an apply is the point.
---

## Quick start

```bash
git clone https://github.com/jathin-tech/driftguard
cd driftguard
pip install -e ".[dev]"

# Review the bundled scenarios
driftguard review fixtures/plan-risky.json     # exits 1
driftguard review fixtures/plan-clean.json     # exits 0
driftguard drift fixtures/drift-sample.json

# Review a real plan
terraform plan -out=plan.out
terraform show -json plan.out > plan.json
driftguard review plan.json --cost-threshold 300

# Run the API
driftguard serve --port 8080
```

Requirements: Python 3.10+, no AWS credentials, no API key. Everything except the
optional LLM headline works fully offline.

### GitHub Actions

```yaml
- name: Terraform plan
  run: terraform plan -out=plan.out

- name: Review the plan
  id: review
  run: |
    terraform show -json plan.out > plan.json
    pip install -e .
    set +e
    driftguard review plan.json --format markdown --cost-threshold 300 > comment.md
    echo "exit=$?" >> "$GITHUB_OUTPUT"
    set -e

- name: Post the review
  if: always()
  uses: actions/github-script@v7
  with:
    script: |
      const fs = require('fs');
      await github.rest.issues.createComment({
        owner: context.repo.owner,
        repo: context.repo.repo,
        issue_number: context.issue.number,
        body: fs.readFileSync('comment.md', 'utf8'),
      });

- name: Enforce the verdict
  if: steps.review.outputs.exit == '1'
  run: |
    echo "::error::DriftGuard blocked this plan"
    exit 1
```

The repository's own [`terraform.yml`](.github/workflows/terraform.yml) does
exactly this: it plans, pipes the plan through DriftGuard, posts the markdown as a
PR comment, and fails the job when the verdict is `fail`. DriftGuard's own
infrastructure is gated by DriftGuard.

---

## CLI

```
driftguard review <plan.json> [--format text|json|markdown]
                              [--region ap-south-1]
                              [--fail-on critical|high|medium|low|info]
                              [--cost-threshold 300]
                              [--suppress SEC001] [--suppress SEC001:aws_s3_bucket.x]
                              [--live-state state.json] [--llm]

driftguard drift <state.json> [--format text|json]
driftguard rules [--format text|json]
driftguard serve [--host 0.0.0.0] [--port 8080] [--reload]
```

**Exit codes are part of the contract:**

| Code | Meaning |
| --- | --- |
| `0` | plan passes policy and the cost threshold |
| `1` | plan is blocked — a merge gate should stop here |
| `2` | usage error, unreadable file, or not a Terraform plan |

`--format json` emits the whole review, including every finding's remediation and
the per-resource cost estimates:

```json
{
  "verdict": "fail",
  "headline_source": "template",
  "policy": {"posture_score": 2, "total_findings": 16, "blocking_findings": 8},
  "cost": {"delta": 1593.95, "annualized_delta": 19127.46, "exceeds_threshold": true}
}
```

---

## API

```bash
$ curl -s -X POST localhost:8080/api/v1/review/fixture/plan-risky | jq '.verdict, .cost.delta'
"fail"
1593.95
```

| Endpoint | Description |
| --- | --- |
| `GET /health` | Liveness plus rule count and LLM configuration |
| `GET /api/v1/rules` | The ruleset as JSON |
| `GET /api/v1/fixtures` | Bundled scenarios |
| `POST /api/v1/review` | Review a plan — bare plan or `{"plan": ..., "options": ...}` |
| `POST /api/v1/review/fixture/{name}` | Review a bundled scenario |
| `POST /api/v1/drift` | Compare declared against live state |
| `POST /api/v1/render/comment` | The PR comment as markdown |
| `POST /api/v1/github/webhook` | HMAC-verified entry point for CI |

Every response carries `x-request-id` and `x-response-time-ms`. The request body
is capped at 8 MB. `/api/v1/github/webhook` requires `x-hub-signature-256` when
`GITHUB_WEBHOOK_SECRET` is set, so the endpoint cannot be used as an open proxy.

Full module walkthrough: [docs/architecture.md](docs/architecture.md).
Rule catalogue: [docs/rules.md](docs/rules.md).

---

## How the cost estimate works

A Terraform plan does not contain prices, so DriftGuard carries a small embedded
price list for the resources that dominate most plans: EC2, RDS, EBS, NAT
gateways, load balancers and CloudWatch log groups. Prices are embedded rather
than fetched because a merge gate has to be reproducible and has to work in an
air-gapped runner.

```python
from driftguard.pricing import Catalog

estimate = Catalog(region="ap-south-1").estimate(change)
estimate.before_monthly, estimate.after_monthly, estimate.delta
estimate.drivers   # ["m5.8xlarge @ $1.536/hr", ...]
```

The output is **planning-grade, not billing-grade**. It excludes reserved
capacity, savings plans, enterprise discounts, data transfer and tax. For a merge
gate that is the right precision: the question is whether this change is roughly
$20 or roughly $2,000 a month, not what the invoice will say to the cent.

---

## Testing

```bash
make test          # 264 tests
make cov           # coverage by module
make lint          # ruff
make typecheck     # mypy
```

The suite is organised by concern — plan parsing, policy engine, ruleset
(positive *and* negative case for every rule), pricing, drift, review and LLM
guardrails, API, CLI. Two properties are asserted explicitly because they are the
ones most likely to regress silently:

- **every rule fires on an offender and stays silent on the equivalent compliant
  resource** — a rule that can never fire is worse than no rule;
- **a rule that raises is surfaced in `rule_errors`, never converted into a
  clean pass**.

---

## Repository layout

```
driftguard/
  plan.py             Terraform plan -> flat change list (secrets masked)
  policy/ruleset.py   24 rules, severities, frameworks, remediation
  policy/engine.py    evaluation, suppression, posture score
  pricing/catalog.py  embedded price list and region multipliers
  drift.py            declared vs live state, risk classification
  review.py           orchestration and rendering
  llm.py              the only module that calls a model, with guardrails
  cli.py              review | drift | rules | serve
  app.py              FastAPI service
fixtures/             plan-risky, plan-clean, drift-sample
tests/                264 tests, 92% coverage
infra/terraform/      VPC, ALB, ECS Fargate, ECR, IAM, CloudWatch
.github/workflows/    ci, terraform (plan -> review -> apply), release
docs/                 architecture, rules reference, runbooks, ADR
```

---

## AWS deployment

`infra/terraform` deploys the API as a two-task Fargate service behind an
internet-facing ALB, autoscaled on CPU between 2 and 6 tasks:

```bash
cd infra/terraform
cp terraform.tfvars.example terraform.tfvars     # set certificate_arn
terraform init
terraform plan -out=plan.out
terraform show -json plan.out > plan.json
driftguard review plan.json                      # yes, really
terraform apply plan.out
```

Notable choices, all of which are also rules in the DriftGuard ruleset:

- **no static credentials anywhere** — the task role is the identity, and secrets
  land in Secrets Manager (`SEC008`);
- **an encrypted, public-access-blocked, lifecycle-managed log bucket**
  (`SEC001`-`SEC003`, `COST004`);
- **EBS and S3 encryption by default, ECR image scanning on push** (`SEC011`,
  `SEC012`);
- **deletion protection on the load balancer and no `force_destroy` on the
  bucket** (`DST002`, `REL001`).

Cost, roughly: two Fargate tasks at 0.5 vCPU / 1 GB, one ALB and one NAT-free
public subnet layout come to about $45-55/month in `ap-south-1` before data
transfer and the free tier.

---

## Design decisions and trade-offs

| Decision | Alternative | Why this way |
| --- | --- | --- |
| Rules in Python | Rego / OPA | Cross-attribute logic (a security group rule that only fires when the port range is not HTTP) reads worse in Rego, and a policy binary is a bad dependency for a CI gate |
| LLM writes one paragraph | Full model review | A model deciding whether a merge is safe is unverifiable at the moment it matters most |
| Embedded price list | Live Pricing API | Reproducibility and air-gapped CI; the precision needed is order-of-magnitude |
| Posture score with diminishing repeats | Plain finding count | Twenty instances of one missing tag should not look as bad as twenty independent critical findings |
| FastAPI + Fargate | Lambda | The review is CPU-bound for a few hundred milliseconds and needs no state; Fargate keeps cold starts out of the CI path |

The full reasoning, including rejected alternatives, is in
[docs/adr/0001-deterministic-core-guarded-llm.md](docs/adr/0001-deterministic-core-guarded-llm.md).

---

## Roadmap

- [ ] `driftguard init` — write a starter `driftguard.yaml` with team defaults
- [ ] per-environment rule profiles (`dev` allows single-AZ, `prod` does not)
- [ ] SARIF output for Code Scanning
- [ ] a GitHub App so the webhook does not need a shared secret
- [ ] drift checks scheduled by EventBridge rather than run on demand

---

## License

MIT
