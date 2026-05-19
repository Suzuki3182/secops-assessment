#!/usr/bin/env bash
set -euo pipefail

echo "[setup] Starting Harbor RBAC hardening task environment..."

# Create kind cluster if not running
if ! kind get clusters 2>/dev/null | grep -q "harbor-task"; then
    echo "[setup] Creating kind cluster..."
    kind create cluster --name harbor-task --image kindest/node:v1.28.0 --wait 60s
fi

export KUBECONFIG="$(kind get kubeconfig --name harbor-task 2>/dev/null || echo ~/.kube/config)"

# Create prod namespace
kubectl create namespace prod --dry-run=client -o yaml | kubectl apply -f -

# Apply the pre-fix (intentionally broken) manifests
echo "[setup] Applying pre-fix manifests (intentionally overly permissive)..."
kubectl apply -f /workspace/environment/manifests/auth-role.yaml

# Deploy a minimal auth-service pod for runtime probes
kubectl apply -f - <<EOF
apiVersion: v1
kind: Secret
metadata:
  name: auth-token-secret
  namespace: prod
type: Opaque
data:
  token: dGVzdC10b2tlbi12YWx1ZQ==
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: auth-service
  namespace: prod
spec:
  replicas: 1
  selector:
    matchLabels:
      app: auth-service
  template:
    metadata:
      labels:
        app: auth-service
    spec:
      serviceAccountName: auth-sa
      containers:
      - name: auth-service
        image: python:3.11-slim
        command: ["python", "-c", "import time; print('auth-service started'); print('secret watch initialized'); time.sleep(3600)"]
EOF

echo "[setup] Waiting for auth-service pod to be ready..."
kubectl rollout status deployment/auth-service -n prod --timeout=120s || true

echo "[setup] Environment ready. Task workspace: /workspace"
echo "[setup] Manifests to fix: /workspace/environment/manifests/auth-role.yaml"
echo ""
echo "[setup] Run grader with: python /workspace/grader/grader.py"
