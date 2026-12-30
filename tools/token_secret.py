"""Print a Kubernetes secret with a random signing key and a token for the checks."""

import json
import secrets
import time

from jose import jwt

key = secrets.token_hex(32)
claims = {"sub": "release-check", "exp": int(time.time()) + 6 * 3600}
print(
    json.dumps(
        {
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {"name": "payments-token", "namespace": "bank"},
            "stringData": {
                "key": key,
                "check": jwt.encode(claims, key, algorithm="HS256"),
            },
        }
    )
)
