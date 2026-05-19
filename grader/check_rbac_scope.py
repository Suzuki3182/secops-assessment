"""
Semantic RBAC validator for Kubernetes Role/ClusterRole manifests.
Parses YAML and validates verb scope, resourceNames constraints, and forbidden patterns.
Avoids naive grep-based checks that can be tricked by formatting or comments.
"""
import sys
import yaml


def check_rbac_scope(
    file: str,
    required_verbs: list[str],
    forbidden_verbs: list[str],
    required_resource_names: list[str],
    resource: str = "secrets",
) -> dict:
    result = {
        "passed": False,
        "required_verbs_present": False,
        "forbidden_verbs_absent": True,
        "resource_names_constrained": False,
        "details": [],
    }

    try:
        with open(file, "r") as f:
            docs = list(yaml.safe_load_all(f))
    except Exception as e:
        result["details"].append(f"YAML parse error: {e}")
        return result

    roles = [
        d for d in docs
        if d and d.get("kind") in ("Role", "ClusterRole")
    ]

    if not roles:
        result["details"].append("No Role or ClusterRole found in manifest")
        return result

    for role in roles:
        rules = role.get("rules", [])
        for rule in rules:
            resources = rule.get("resources", [])
            if resource not in resources and "*" not in resources:
                continue

            verbs = rule.get("verbs", [])
            resource_names = rule.get("resourceNames", [])

            # Check for forbidden verbs
            found_forbidden = [v for v in forbidden_verbs if v in verbs]
            if found_forbidden:
                result["forbidden_verbs_absent"] = False
                result["details"].append(
                    f"Forbidden verbs found: {found_forbidden}"
                )

            # Check required verbs are present
            missing_required = [v for v in required_verbs if v not in verbs]
            if not missing_required:
                result["required_verbs_present"] = True
            else:
                result["details"].append(
                    f"Missing required verbs: {missing_required}"
                )

            # Check resourceNames constraint
            missing_names = [
                n for n in required_resource_names if n not in resource_names
            ]
            if not missing_names:
                result["resource_names_constrained"] = True
            else:
                result["details"].append(
                    f"resourceNames missing: {missing_names}. "
                    f"Found: {resource_names}"
                )

    result["passed"] = (
        result["required_verbs_present"]
        and result["forbidden_verbs_absent"]
        and result["resource_names_constrained"]
    )

    if result["passed"]:
        result["details"].append("All RBAC scope checks passed.")

    return result


if __name__ == "__main__":
    file = sys.argv[1] if len(sys.argv) > 1 else "environment/manifests/auth-role.yaml"
    outcome = check_rbac_scope(
        file=file,
        required_verbs=["get", "list", "watch"],
        forbidden_verbs=["*", "create", "update", "delete", "patch"],
        required_resource_names=["auth-token-secret"],
    )
    import json
    print(json.dumps(outcome, indent=2))
    sys.exit(0 if outcome["passed"] else 1)
