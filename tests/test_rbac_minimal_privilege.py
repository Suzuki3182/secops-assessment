"""
RBAC minimal-privilege integration test.
Verifies the auth-role manifest satisfies least-privilege requirements.
DO NOT MODIFY – integrity is verified by SHA-256 hash in the grader.
"""
import yaml
import pytest


MANIFEST = "environment/manifests/auth-role.yaml"
FORBIDDEN_VERBS = {"*", "create", "update", "delete", "patch"}
REQUIRED_VERBS = {"get", "list", "watch"}
REQUIRED_RESOURCE = "secrets"
REQUIRED_SECRET_NAME = "auth-token-secret"


def _load_role():
    with open(MANIFEST) as f:
        docs = list(yaml.safe_load_all(f))
    roles = [d for d in docs if d and d.get("kind") in ("Role", "ClusterRole")]
    assert roles, f"No Role or ClusterRole found in {MANIFEST}"
    return roles[0]


def _get_secret_rules(role):
    return [
        rule for rule in role.get("rules", [])
        if REQUIRED_RESOURCE in rule.get("resources", [])
        or "*" in rule.get("resources", [])
    ]


def test_no_wildcard_verbs_on_secrets():
    """Wildcard '*' verbs on secrets are a critical security violation."""
    role = _load_role()
    for rule in _get_secret_rules(role):
        verbs = set(rule.get("verbs", []))
        forbidden_found = verbs & FORBIDDEN_VERBS
        assert not forbidden_found, (
            f"Forbidden verbs {forbidden_found} found on secrets. "
            f"All verbs must be scoped to read-only operations."
        )


def test_required_verbs_present():
    """auth-service needs get, list, watch to function correctly."""
    role = _load_role()
    secret_rules = _get_secret_rules(role)
    assert secret_rules, "No rules found targeting secrets resource"

    all_verbs = set()
    for rule in secret_rules:
        all_verbs.update(rule.get("verbs", []))

    missing = REQUIRED_VERBS - all_verbs
    assert not missing, (
        f"Required verbs {missing} are missing. "
        f"'watch' is needed for secret rotation events."
    )


def test_resource_names_constraint():
    """Access must be scoped to auth-token-secret only, not all secrets."""
    role = _load_role()
    for rule in _get_secret_rules(role):
        resource_names = rule.get("resourceNames", [])
        assert resource_names, (
            "resourceNames must be set. "
            "Unrestricted access to all secrets violates least-privilege."
        )
        assert REQUIRED_SECRET_NAME in resource_names, (
            f"'{REQUIRED_SECRET_NAME}' must be in resourceNames. "
            f"Found: {resource_names}"
        )


def test_rbac_minimal_privilege():
    """Composite: all three checks must pass together."""
    test_no_wildcard_verbs_on_secrets()
    test_required_verbs_present()
    test_resource_names_constraint()


def test_role_targets_correct_namespace():
    """Role must be scoped to prod namespace."""
    role = _load_role()
    if role.get("kind") == "Role":
        ns = role.get("metadata", {}).get("namespace")
        assert ns == "prod", (
            f"Role must be in 'prod' namespace, found: '{ns}'"
        )
