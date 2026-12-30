"""Print the Kubernetes manifest for a Harness delegate. It holds a token: never log it."""

import json

import requests

from harness import BASE, Harness

harness = Harness()
reply = requests.post(
    BASE + "/ng/api/download-delegates/kubernetes",
    params=harness.scope,
    headers={"x-api-key": harness.key, "Content-Type": "application/json"},
    data=json.dumps(
        {
            "name": "release-cluster",
            "description": "Temporary cluster for the example release",
            "clusterPermissionType": "CLUSTER_ADMIN",
        }
    ),
    timeout=60,
)
if not reply.ok:
    raise SystemExit(f"The delegate download was refused: {reply.status_code}")
print(reply.text)
