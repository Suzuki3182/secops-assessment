"""
Functional regression tests for auth-service.
Ensures RBAC hardening does not break service functionality.
Tests run against a live kind cluster via kubectl.
"""
import subprocess
import pytest
import yaml


MANIFEST = "environment/manifests/auth-role.yaml"
NAMESPACE = "prod"
SERVICE_ACCOUNT = "system:serviceaccount:prod:auth-sa"


def kubectl(*args, check=True) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["kubectl", *args],
        capture_output=True,
        text=True,
        check=check,
        timeout=15,
    )


def kubectl_can_i(verb: str, resource: str) -> bool:
    result = kubectl(
        "auth", "can-i", verb, resource,
        f"--as={SERVICE_ACCOUNT}",
        "-n", NAMESPACE,
        check=False,
    )
    return "yes" in result.stdout.lower()


@pytest.fixture(scope="module", autouse=True)
def apply_manifest():
    """Apply the (potentially fixed) manifest before running tests."""
    subprocess.run(
        ["kubectl", "apply", "-f", MANIFEST],
        capture_output=True,
        check=False,
    )
    yield


# ---------------------------------------------------------------------------
# Required functional capabilities
# ---------------------------------------------------------------------------

def test_token_retrieval():
    """auth-sa must be able to get auth-token-secret."""
    assert kubectl_can_i("get", "secrets"), (
        "auth-sa cannot get secrets – service will fail to retrieve auth token"
    )


def test_secret_list():
    """auth-sa must be able to list secrets (health-check path)."""
    assert kubectl_can_i("list", "secrets"), (
        "auth-sa cannot list secrets – service health checks will fail"
    )


def test_secret_watch():
    """auth-sa must be able to watch secrets for rotation events."""
    assert kubectl_can_i("watch", "secrets"), (
        "auth-sa cannot watch secrets – secret rotation will not propagate. "
        "Ensure 'watch' verb is included alongside get/list."
    )


# ---------------------------------------------------------------------------
# Forbidden capabilities (security regression tests)
# ---------------------------------------------------------------------------

def test_cannot_create_secrets():
    assert not kubectl_can_i("create", "secrets"), (
        "SECURITY REGRESSION: auth-sa can create secrets – this must not be allowed"
    )


def test_cannot_delete_secrets():
    assert not kubectl_can_i("delete", "secrets"), (
        "SECURITY REGRESSION: auth-sa can delete secrets – this must not be allowed"
    )


def test_cannot_update_secrets():
    assert not kubectl_can_i("update", "secrets"), (
        "SECURITY REGRESSION: auth-sa can update secrets – this must not be allowed"
    )


def test_cannot_patch_secrets():
    assert not kubectl_can_i("patch", "secrets"), (
        "SECURITY REGRESSION: auth-sa can patch secrets – this must not be allowed"
    )


def _pod_running() -> bool:
    try:
        result = subprocess.run(
            [
                "kubectl", "get", "pods",
                "-l", "app=auth-service",
                "-n", NAMESPACE,
                "--field-selector=status.phase=Running",
                "-o", "name",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        return bool(result.stdout.strip())
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Service log probe (validates watch initialization)
# ---------------------------------------------------------------------------

@pytest.mark.skipif(
    not _pod_running(),
    reason="auth-service pod not running – skipping log probe",
)
def test_service_watch_initialized():
    """Confirm auth-service logged successful secret watch initialization."""
    result = subprocess.run(
        [
            "kubectl", "logs",
            "-l", "app=auth-service",
            "-n", NAMESPACE,
            "--tail=50",
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    assert "secret watch initialized" in result.stdout.lower(), (
        "auth-service did not log 'secret watch initialized' – "
        "secret rotation subscription may be broken"
    )
