# Prepare the temporary cluster: the Harness delegate, a namespace, and a random token key.
set -euo pipefail
python tools/delegate.py > "$RUNNER_TEMP/delegate.yml"
kubectl apply -f "$RUNNER_TEMP/delegate.yml" > /dev/null
rm "$RUNNER_TEMP/delegate.yml"

kubectl create namespace bank
python tools/token_secret.py | kubectl apply -f -
kubectl apply -f k8s/trial-service.yaml

echo "waiting for the delegate"
kubectl -n harness-delegate-ng rollout status deployment/release-cluster --timeout=8m
