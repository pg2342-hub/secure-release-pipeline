# Prepare the temporary cluster: the Harness delegate, a namespace, and a random token key.
set -euo pipefail
python tools/delegate.py > "$RUNNER_TEMP/delegate.yml"
kubectl apply -f "$RUNNER_TEMP/delegate.yml" > /dev/null
rm "$RUNNER_TEMP/delegate.yml"

kubectl create namespace bank
python tools/token_secret.py | kubectl apply -f -
kubectl apply -f k8s/trial-service.yaml

echo "waiting for the delegate"
if ! kubectl -n harness-delegate-ng rollout status deployment/release-cluster --timeout=8m; then
  kubectl get pods -A
  kubectl -n harness-delegate-ng get events --sort-by=.lastTimestamp | tail -15
  # Message text only: the delegate's own settings hold a token.
  kubectl -n harness-delegate-ng logs deployment/release-cluster --tail=60 | grep -iE "error|exception|fail|refused" | cut -c1-240 || true
  exit 1
fi
