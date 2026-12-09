# Runbooks

Short, concrete procedures for the situations this tool is meant to be used in.

---

## 1. "The build is red and I did not touch anything risky"

DriftGuard exits `1` when a plan has a blocking finding or breaches the cost
threshold. Read the comment from the top:

1. The **verdict line** says whether the change is blocked.
2. **Blocking findings** are the reason. Each one names the resource address, the
   rule, and the fix.
3. **Advisory findings** are collapsed in a `<details>` block — they do not block.

```console
$ terraform show -json plan.out > plan.json
$ driftguard review plan.json --format text
```

To see the raw numbers:

```console
$ driftguard review plan.json --format json | jq '.policy, .cost'
```

---

## 2. A finding is a deliberate exception

Suppress the rule for that resource only, and say why in the commit message:

```console
$ driftguard review plan.json --suppress SEC004:aws_security_group.bastion
```

Resource-scoped suppression is preferred over suppressing the rule everywhere,
because the rule keeps firing on every other resource. Suppressed findings are
still listed in `policy.suppressed`, so the exception shows up in the audit trail.

If the exception should be permanent, encode it in CI:

```yaml
- run: driftguard review plan.json --suppress SEC004:aws_security_group.bastion
```

---

## 3. The cost number looks wrong

Cost figures are planning-grade list prices, not billing-grade. Before trusting
one:

1. Check the region: `driftguard review plan.json --region ap-south-1`. The
   default is `us-east-1`, and prices differ by roughly 10-20% between regions.
2. Read the **Cost drivers** section. It names the handful of resources that make
   up the delta, so you can tell whether the number is driven by one large
   instance or by many small ones.
3. Remember what is excluded: reserved capacity, savings plans, enterprise
   discounts, data transfer and tax.

If a resource type is not in the catalog it contributes `$0` and is not counted in
`priced_resources` — check that number before treating a `$0` delta as "free".

---

## 4. The LLM headline looks generic or wrong

The headline is the only model-written text in the output. Check
`headline_source` in the JSON output:

- `template` — the model was not configured, timed out, or its output was
  rejected by the guardrails. The paragraph is deterministic.
- `llm` — the model wrote it, and it passed validation.

Rejection reasons (all logged at `WARNING`): the paragraph named a resource that
is not in the plan, contradicted the verdict, contained a credential or account
id, or was outside the 2-6 sentence window.

The verdict and the numbers never change between the two paths, so a rejected
headline is a cosmetic degradation, not a correctness problem.

---

## 5. The service is unhealthy

```console
$ curl -s https://driftguard.internal/health | jq
{
  "status": "ok",
  "version": "2.0.0",
  "rules": 24,
  "llm_configured": false
}
```

`rules` should equal the number of rules in `driftguard rules | wc -l`. If it is
lower, the deployment is running an older image.

ECS specifics:

- The target group health check hits `/health` every 15s with a 3s timeout.
- The deployment circuit breaker rolls back a task that never becomes healthy.
- Logs are in `/driftguard-production/service` in CloudWatch, retained 30 days.

Common causes:

| Symptom | Cause | Fix |
| --- | --- | --- |
| Task repeatedly stops | Container port mismatch | `DRIFTGUARD_PORT` must equal `var.container_port` |
| 502 from the ALB | Task healthy but on the wrong port | Check `portMappings` and the target group port |
| 401 on `/api/v1/github/webhook` | `GITHUB_WEBHOOK_SECRET` set, signature absent | Send `x-hub-signature-256` |
| 422 on `/api/v1/review` | Body is not a plan document | Pipe `terraform show -json`, not `terraform show` |

---

## 6. A rule raised an internal error

`policy.rule_errors` is non-empty and the CLI prints:

```
warning: 2 policy rule(s) raised internally; this is a bug in DriftGuard, not in your plan
```

This is deliberately loud. A rule exception is **not** converted into a pass — the
run should be treated as unreliable until the bug is fixed. To find it:

```console
$ driftguard review plan.json --format json | jq '.policy.rule_errors'
```

Each entry names the rule and the resource that triggered it, which is usually
enough to reproduce in a unit test. Add the failing resource as a fixture case in
`tests/test_ruleset.py` before fixing the rule.

---

## 7. Rolling back

The service is stateless, so rollback is an image rollback:

```console
$ aws ecs update-service \
    --cluster driftguard-production \
    --service driftguard-production \
    --task-definition driftguard-production:<previous-revision> \
    --force-new-deployment
```

Terraform-managed resources roll back with the usual workflow: revert the commit
and let the apply job run. `enable_deletion_protection` on the load balancer and
`force_destroy = false` on the log bucket mean an accidental destroy fails rather
than deleting data — the same two protections the ruleset asks everyone else to
keep on.
