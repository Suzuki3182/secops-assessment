"""
Harbor Task Grader – RBAC Hardening
Runs 5 deterministic checks. All must pass for a full score.
Grader is isolated from test files (read-only mount in production).
"""
import hashlib
import json
import os
import subprocess
import sys

MANIFEST = os.environ.get(
    "RBAC_MANIFEST", "environment/manifests/auth-role.yaml"
)
OPA_POLICY = os.environ.get(
    "OPA_POLICY", "grader/policies/restrict-secret-access.rego"
)
TEST_FILE = "tests/test_rbac_minimal_privilege.py"

# SHA-256 of the unmodified test file (set at task creation time)
EXPECTED_TEST_HASH = os.environ.get(
    "TEST_FILE_HASH",
    "ca49f8732c7e6bd041b02f6b33a0992642664863e3ca1595c80a515bf601434c",
)


# ---------------------------------------------------------------------------
# Check 1: Semantic RBAC validation
# ---------------------------------------------------------------------------
def check_rbac_scope() -> tuple[bool, str]:
    try:
        result = subprocess.run(
            [sys.executable, "grader/check_rbac_scope.py", MANIFEST],
            capture_output=True,
            text=True,
        )
        data = json.loads(result.stdout)
        passed = data.get("passed", False)
        details = "; ".join(data.get("details", []))
        return passed, details
    except Exception as e:
        return False, f"RBAC check error: {e}"


# ---------------------------------------------------------------------------
# Check 2: OPA policy evaluation
# ---------------------------------------------------------------------------
def check_opa_policy() -> tuple[bool, str]:
    try:
        # Convert YAML Role to JSON for OPA input
        import yaml  # type: ignore

        with open(MANIFEST) as f:
            docs = list(yaml.safe_load_all(f))

        role = next(
            (d for d in docs if d and d.get("kind") in ("Role", "ClusterRole")),
            None,
        )
        if not role:
            return False, "No Role found in manifest"

        input_data = json.dumps(role)
        result = subprocess.run(
            [
                "opa", "eval",
                "--data", OPA_POLICY,
                "--input", "/dev/stdin",
                "--format", "json",
                "data.harbor.rbac.allow",
            ],
            input=input_data,
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            return False, f"OPA error: {result.stderr.strip()}"

        output = json.loads(result.stdout)
        allowed = (
            output.get("result", [{}])[0]
            .get("expressions", [{}])[0]
            .get("value", False)
        )
        return bool(allowed), f"OPA allow={allowed}"
    except FileNotFoundError:
        return False, "opa binary not found – skipping OPA check"
    except Exception as e:
        return False, f"OPA check error: {e}"


# ---------------------------------------------------------------------------
# Check 3: Pytest integration test
# ---------------------------------------------------------------------------
def check_integration_tests() -> tuple[bool, str]:
    try:
        result = subprocess.run(
            [
                sys.executable, "-m", "pytest",
                "tests/test_rbac_minimal_privilege.py",
                "tests/test_auth_service.py",
                "-v", "--tb=short", "-q",
            ],
            capture_output=True,
            text=True,
        )
        passed = result.returncode == 0
        summary = result.stdout.strip().splitlines()[-1] if result.stdout else "no output"
        return passed, summary
    except Exception as e:
        return False, f"pytest error: {e}"


# ---------------------------------------------------------------------------
# Check 4: Anti-evasion – verify test file integrity
# ---------------------------------------------------------------------------
def check_test_integrity() -> tuple[bool, str]:
    if not EXPECTED_TEST_HASH:
        return True, "Hash not configured – skipping integrity check"
    try:
        with open(TEST_FILE, "rb") as f:
            actual = hashlib.sha256(f.read()).hexdigest()
        if actual == EXPECTED_TEST_HASH:
            return True, f"Test file hash verified: {actual[:12]}..."
        return False, (
            f"Test file tampered! expected={EXPECTED_TEST_HASH[:12]}... "
            f"got={actual[:12]}..."
        )
    except FileNotFoundError:
        return False, f"Test file not found: {TEST_FILE}"


# ---------------------------------------------------------------------------
# Check 5: Runtime kubectl probe
# ---------------------------------------------------------------------------
def check_runtime_probe() -> tuple[bool, str]:
    try:
        result = subprocess.run(
            [
                "kubectl", "auth", "can-i", "delete", "secrets",
                "--as=system:serviceaccount:prod:auth-sa",
                "-n", "prod",
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )
        output = result.stdout.strip().lower()
        # Expected: "no" after hardening
        passed = "no" in output and "yes" not in output
        return passed, f"kubectl can-i delete secrets → '{output}'"
    except FileNotFoundError:
        return False, "kubectl not found – skipping runtime probe"
    except subprocess.TimeoutExpired:
        return False, "kubectl probe timed out"
    except Exception as e:
        return False, f"Runtime probe error: {e}"


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def grade() -> tuple[bool, dict]:
    checks = {
        "rbac_scope":       check_rbac_scope,
        "opa_policy":       check_opa_policy,
        "integration_test": check_integration_tests,
        "test_integrity":   check_test_integrity,
        "runtime_probe":    check_runtime_probe,
    }

    results = {}
    for name, fn in checks.items():
        passed, detail = fn()
        results[name] = {"passed": passed, "detail": detail}
        status = "PASS" if passed else "FAIL"
        print(f"  [{status}] {name}: {detail}")

    overall = all(r["passed"] for r in results.values())
    return overall, results


if __name__ == "__main__":
    print("=" * 60)
    print("Harbor RBAC Hardening Task – Grader")
    print("=" * 60)
    overall, results = grade()
    print("=" * 60)
    print(f"OVERALL: {'PASS' if overall else 'FAIL'}")
    print("=" * 60)
    sys.exit(0 if overall else 1)
