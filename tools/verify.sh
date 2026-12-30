# Check a running release through its service address. Needs: TARGET (service name),
# LABEL (pods to inspect), WANT_VERSION and WANT_IMAGE. Sets RESULTS and PASSED.
KUBECTL=$(command -v kubectl || ls /opt/harness-delegate/client-tools/kubectl/*/kubectl 2>/dev/null | tail -1)
[ -n "$KUBECTL" ] || { echo "kubectl was not found on the delegate"; exit 1; }
URL="http://$TARGET.bank.svc.cluster.local"
TOKEN=$("$KUBECTL" -n bank get secret payments-token -o jsonpath='{.data.check}' | base64 -d)
ROUNDS=100
PASSED=yes
LINES=""

record() { # name, ok or failed, what was seen
  [ "$2" = ok ] || PASSED=no
  LINES="$LINES$1|$2|$3;"
  echo "$2: $1 ($3)"
}

health=$(curl -s -o /dev/null -m 5 -w '%{http_code}' "$URL/healthz")
[ "$health" = 200 ] && record "Service answers" ok "HTTP $health" || record "Service answers" failed "HTTP $health"

version=$(curl -s -m 5 "$URL/version" | sed 's/.*"version":"\([^"]*\)".*/\1/')
[ "$version" = "$WANT_VERSION" ] && record "Right version" ok "$version" || record "Right version" failed "$version, expected $WANT_VERSION"

images() {
  "$KUBECTL" -n bank get pods -l "$LABEL" -o jsonpath='{range .items[*].status.containerStatuses[*]}{.imageID}{"\n"}{end}' | sed 's/.*@//' | sort -u
}
# Copies of the old version take a few seconds to shut down.
wanted=${WANT_IMAGE##*@}
for i in $(seq 20); do
  running=$(images)
  [ "$running" = "$wanted" ] && break
  sleep 3
done
if [ -n "$wanted" ] && [ "$running" = "$wanted" ]; then
  record "Same image that was scanned" ok "$(echo "$wanted" | cut -c1-19)"
else
  record "Same image that was scanned" failed "$(echo "$running" | tr '\n' ' ' | cut -c1-60)"
fi

noauth=$(curl -s -o /dev/null -m 5 -w '%{http_code}' "$URL/payments")
[ "$noauth" = 401 ] && record "Refuses a caller without a token" ok "HTTP $noauth" || record "Refuses a caller without a token" failed "HTTP $noauth"

# Each round sends a payment and finds it again on the same connection.
work=$(mktemp -d)
good=0
for i in $(seq $ROUNDS); do
  ref="check-$RANDOM-$i"
  codes=$(curl -s -m 5 -o "$work/sent" -w '%{http_code} %{time_total}\n' -X POST "$URL/payments" \
    -H "Authorization: Bearer $TOKEN" -H "Idempotency-Key: $ref-key" -H 'Content-Type: application/json' \
    -d "{\"from_account\":\"CHECK-01\",\"to_account\":\"CHECK-02\",\"amount_cents\":1,\"reference\":\"$ref\"}" \
    --next -s -m 5 -o "$work/found" -w '%{http_code} %{time_total}\n' "$URL/payments?reference=$ref" \
    -H "Authorization: Bearer $TOKEN")
  echo "$codes" >> "$work/codes"
  if [ "$(echo "$codes" | cut -d' ' -f1 | tr '\n' ' ')" = "201 200 " ] && grep -q "$ref" "$work/found"; then
    good=$((good + 1))
  fi
done
[ $good = $ROUNDS ] && record "Payments sent and found again" ok "$good of $ROUNDS" || record "Payments sent and found again" failed "$good of $ROUNDS, answers: $(cut -d' ' -f1 "$work/codes" | sort | uniq -c | awk '{printf "%s x HTTP %s  ", $1, $2}')"

p95=$(cut -d' ' -f2 "$work/codes" | sort -n | awk '{a[NR]=$1} END {i=int(NR*0.95); if (i<1) i=1; printf "%d", a[i]*1000}')
[ "$p95" -le 300 ] && record "95% of calls under 300 ms" ok "$p95 ms" || record "95% of calls under 300 ms" failed "$p95 ms"
rm -r "$work"
RESULTS=$LINES
export RESULTS PASSED
