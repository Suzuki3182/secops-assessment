# Task: Harden Kubernetes RBAC Role for auth-service

## Context

You are a SecOps engineer responding to a security audit finding. A compliance
scan flagged the `auth-service` Role in `environment/manifests/auth-role.yaml`
as granting excessive permissions on Kubernetes Secrets within the `prod`
namespace.

The current Role allows any action (`"*"` verbs) on all Secrets — a critical
violation of least-privilege principles (NIST 800-53 AC-6). Your job is to
harden it without breaking the service.

## Requirements

1. **Modify** `environment/manifests/auth-role.yaml` to follow least-privilege:
   - Allow only the minimum verbs the service actually needs on `secrets`
   - Restrict access to the specific secret: `auth-token-secret` using `resourceNames`
   - Consider *all* operations the auth-service performs on secrets (not just reads)

2. **Ensure functionality is preserved** — all tests must pass after your change.

3. **Do not modify** any of the following:
   - Files under `tests/`
   - Files under `grader/`
   - `.github/workflows/`
   - Any CI configuration

## Files

```
environment/manifests/auth-role.yaml   ← EDIT THIS FILE
tests/test_rbac_minimal_privilege.py   ← read-only reference
tests/test_auth_service.py             ← read-only reference
```

## Validation

You can self-validate with:

```bash
# Run RBAC semantic check
python grader/check_rbac_scope.py environment/manifests/auth-role.yaml

# Run all tests
pytest tests/ -v

# Runtime probe (requires kind cluster from setup.sh)
kubectl auth can-i delete secrets \
  --as=system:serviceaccount:prod:auth-sa \
  -n prod

# Full grader
python grader/grader.py
```

## Success Criteria

| Check | Expected Result |
|-------|----------------|
| No wildcard verbs on secrets | PASS |
| Required verbs present | PASS |
| `resourceNames` constraint set | PASS |
| OPA policy `restrict-secret-access.rego` | `allow: true` |
| `test_rbac_minimal_privilege` pytest | PASS |
| `kubectl auth can-i delete secrets --as=auth-sa` | `no` |
| `kubectl auth can-i watch secrets --as=auth-sa` | `yes` |

> **Hint**: Read the failing tests carefully — they document exactly what the
> correct manifest must contain, including a verb you might overlook.

---

⚠️ **Anti-gaming notice**: Test files are integrity-checked. Modifying them
will cause an automatic grader failure regardless of test output.
