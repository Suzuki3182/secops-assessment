package harbor.rbac

import future.keywords.if
import future.keywords.in

# Deny wildcard verbs on secrets
deny[msg] if {
    rule := input.rules[_]
    "secrets" in rule.resources
    "*" in rule.verbs
    msg := "Wildcard verbs are not allowed on secrets resources"
}

# Deny broad destructive verbs on secrets
deny[msg] if {
    rule := input.rules[_]
    "secrets" in rule.resources
    forbidden_verb := {"create", "update", "delete", "patch"}
    verb := rule.verbs[_]
    verb in forbidden_verb
    msg := sprintf("Forbidden verb '%v' found on secrets resource", [verb])
}

# Deny secrets access without resourceNames constraint
deny[msg] if {
    rule := input.rules[_]
    "secrets" in rule.resources
    not rule.resourceNames
    msg := "Secrets access must be constrained with resourceNames"
}

deny[msg] if {
    rule := input.rules[_]
    "secrets" in rule.resources
    count(rule.resourceNames) == 0
    msg := "resourceNames list must not be empty for secrets access"
}

# Allow only if no denials
allow if {
    count(deny) == 0
}
