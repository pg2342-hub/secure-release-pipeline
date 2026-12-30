"""Print the Kubernetes manifest for a Harness delegate. It holds a token: never log it."""

import json
import os

import requests

from harness import BASE, Harness

harness = Harness()
reply = requests.post(
    BASE + "/ng/api/download-delegates/kubernetes",
    params=harness.scope,
    headers={"x-api-key": harness.key, "Content-Type": "application/json"},
    data=json.dumps(
        {
            "name": os.environ["DELEGATE"],
            "description": "Temporary cluster for the example release",
            "clusterPermissionType": "CLUSTER_ADMIN",
        }
    ),
    timeout=60,
)
if not reply.ok:
    reason = reply.json().get("message", "").replace(harness.account, "<account>")
    raise SystemExit(f"Harness refused the delegate: {reply.status_code} {reason}")
print(reply.text)
