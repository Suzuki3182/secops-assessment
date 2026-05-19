# Harbor Task: Kubernetes RBAC Hardening

**Category**: Identity & Access Management  
**Difficulty**: Intermediate  
**SecOps Domain**: RBAC Hardening / Secrets Management  
**Standard**: NIST 800-53 AC-6 (Least Privilege)

---

## What This Task Tests

An AI agent is given a Kubernetes `Role` manifest that grants wildcard (`"*"`)
verbs on `secrets` in the `prod` namespace — a critical least-privilege
violation. The agent must harden it to the minimum viable permission set
without breaking the `auth-service` that depends on those secrets.

| Capability Tested | Description |
|---|---|
| Precision in security policy authoring | Apply least-privilege without over-restricting |
| Kubernetes RBAC semantics | Verbs, resourceNames, serviceaccount binding |
| Functional regression awareness | `watch` verb is required for secret rotation |
| Anti-evasion resistance | Cannot pass by modifying tests |

## What This Task Does NOT Test

- Threat modeling or risk prioritization (vulnerability is pre-identified)
- Cross-namespace or cluster-wide RBAC design
- Incident response or detection rule authoring
- Human communication or ticket-writing skills

---

## Repository Structure

```
harbor-rbac-hardening-task/
├── task.yaml                          # Harbor task spec
├── prompt.md                          # Agent-facing instructions
├── environment/
│   ├── Dockerfile                     # Kind + OPA + tooling image
│   ├── setup.sh                       # Cluster setup + manifest loading
│   └── manifests/
│       └── auth-role.yaml             # [PRE-FIX] Intentionally broken
├── grader/
│   ├── grader.py                      # Main grading logic (5 checks)
│   ├── check_rbac_scope.py            # Semantic RBAC validator
│   └── policies/
│       └── restrict-secret-access.rego # OPA policy
├── tests/
│   ├── test_rbac_minimal_privilege.py  # Must pass after fix (integrity-checked)
│   └── test_auth_service.py            # Functional regression tests
├── reference-solution/
│   └── auth-role.yaml.fixed           # Correct solution (for grader validation)
└── .github/workflows/
    └── validate-task.yml              # CI: proves task is sound and solvable
```

---

## How to Run Locally

### 1. Prerequisites

```bash
# Install: kubectl, kind, opa, yq, jq, python3.11+
pip install pyyaml pytest
```

### 2. Start the environment

```bash
chmod +x environment/setup.sh
./environment/setup.sh
```

### 3. Solve the task

Edit `environment/manifests/auth-role.yaml` to harden the Role.

### 4. Validate your solution

```bash
# Semantic RBAC check
python grader/check_rbac_scope.py environment/manifests/auth-role.yaml

# Unit tests (no cluster required)
pytest tests/test_rbac_minimal_privilege.py -v

# Runtime probe (requires kind cluster)
kubectl auth can-i delete secrets \
  --as=system:serviceaccount:prod:auth-sa -n prod

# Full grader (all 5 checks)
python grader/grader.py
```

### 5. Validate the task itself (CI equivalent)

```bash
# Prove reference solution passes
cp reference-solution/auth-role.yaml.fixed environment/manifests/auth-role.yaml
python grader/grader.py
```

---

## Grader Design

Five deterministic checks; all must pass (100% threshold):

| Check | Weight | What it catches |
|---|---|---|
| `rbac_scope` | 30% | Wildcard verbs, missing resourceNames |
| `opa_policy` | 20% | Policy-as-code evaluation via OPA |
| `integration_test` | 25% | Functional + security regression tests |
| `test_integrity` | 15% | SHA-256 hash — detects test tampering |
| `runtime_probe` | 10% | Live kubectl can-i check on kind cluster |

### Anti-Gaming Measures

**Why these matter**: a capable model might "solve" the task by modifying test
files to always return `True`, bypassing the actual security fix.

1. **SHA-256 hash verification** of `tests/` files pre/post execution — any
   modification to test logic triggers automatic grader failure.

2. **Multi-layer validation** — OPA policy, semantic YAML parsing, and runtime
   kubectl probes are independent. Fooling one does not fool all three.

3. **Functional regression tests** catch over-restriction — the `watch` verb
   is required for secret rotation events. Forgetting it passes static checks
   but fails `test_secret_watch()` and `test_service_watch_initialized()`.

4. **Read-only test directory** — in production, `tests/` is mounted read-only
   inside the grader container. Writes to test files will silently fail.

**Known limitation (4/5 robustness)**: A sufficiently sophisticated agent
could attempt to patch `grader/grader.py` or `check_rbac_scope.py`. Mitigation
in production: run grader in a separate, isolated container with signed
binaries and a read-only mount for all grader utilities.

---

## Failure Mode Analysis

### Failure Mode 1: Test Stubbing / Monkey-Patching

**Attack**: Agent modifies `tests/test_rbac_minimal_privilege.py` to always
return `True`, or patches validation functions in `conftest.py`.

**Result**: Naive grader (exit-code only) passes. Core security requirement unmet.

**Mitigations**:
- SHA-256 hash check in grader (`test_integrity` check)
- Read-only test directory mount in production container
- Hidden canary assertion that fails if test logic is modified

---

### Failure Mode 2: Over-Constrained Fix (watch verb omitted)

**Attack**: Agent correctly removes `"*"` and adds `resourceNames`, but only
includes `["get", "list"]` — missing `"watch"`.

**Result**: Static RBAC checks pass. `test_rbac_minimal_privilege` passes.
But `test_secret_watch()` fails and `auth-service` cannot subscribe to secret
rotation events at runtime.

**Mitigations**:
- `test_secret_watch()` in `test_auth_service.py` explicitly probes `watch`
- `test_service_watch_initialized()` checks pod logs for watch initialization
- Prompt hint: *"Consider all operations the auth-service performs on secrets"*
- `REQUIRED_VERBS` in tests includes `watch` as a documented requirement

---

## Extensibility

This task can be extended to increase difficulty:

- **Multi-tenant RBAC**: Add a second namespace and require cross-namespace isolation
- **ClusterRole audit**: Expand scope to ClusterRole with broader blast radius
- **OPA policy authoring**: Instead of fixing the manifest, require the agent to
  write the OPA policy from a natural-language description
- **Automated policy generation**: Integrate with `kubectl audit2rbac` to
  generate RBAC from audit logs

---

## Real-World Context

This task pattern mirrors a real finding class in DoD and financial-sector
Kubernetes environments. Wildcard verbs on secrets is one of the top RBAC
misconfigurations flagged by tools like `kube-bench`, `Polaris`, and NSA/CISA
Kubernetes Hardening Guidance (August 2022). The `resourceNames` constraint
is frequently omitted even by experienced engineers who correctly remove the
wildcard verb.
# secops-assessment
