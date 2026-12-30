"""Small client for the parts of the Harness API this pipeline uses."""

import json
import os

import requests
from requests.adapters import HTTPAdapter
from urllib3.util import Retry

BASE = "https://app.harness.io"


class HarnessError(Exception):
    pass


class Harness:
    def __init__(self, key=None):
        self.key = (key or os.environ["HARNESS_API_KEY"]).strip()
        self.account = self.key.split(".")[1]
        # A run can wait hours for a person, so one dropped reading must not end it.
        self.http = requests.Session()
        again = Retry(total=6, backoff_factor=2, status_forcelist=[429, 500, 502, 503])
        self.http.mount("https://", HTTPAdapter(max_retries=again))
        self.scope = {"accountIdentifier": self.account}
        project = self.call("GET", "/ng/api/projects")["content"][0]["project"]
        self.scope |= {
            "orgIdentifier": project["orgIdentifier"],
            "projectIdentifier": project["identifier"],
        }

    def call(
        self,
        method,
        path,
        body=None,
        params=None,
        missing_ok=False,
        content_type="application/yaml",
    ):
        reply = self.http.request(
            method,
            BASE + path,
            params=self.scope | (params or {}),
            data=body,
            headers={"x-api-key": self.key, "Content-Type": content_type},
            timeout=60,
        )
        if missing_ok and reply.status_code in (400, 404):
            return None
        if not reply.ok:
            text = reply.text.replace(self.account, "<account>")
            raise HarnessError(f"{method} {path}: {reply.status_code} {text[:1500]}")
        return reply.json().get("data")

    def save(self, path, identifier, body, wrap=None):
        """Create the item, or update it when it is already there."""
        json_type = "application/json"
        # An infrastructure is found only when its environment is named too.
        exists = self.call(
            "GET",
            f"{path}/{identifier}",
            params={"environmentIdentifier": body.get("environmentRef")},
            missing_ok=True,
            content_type=json_type,
        )
        ids = {k: self.scope[k] for k in ("orgIdentifier", "projectIdentifier")}
        body = {**ids, **body}
        self.call(
            "PUT" if exists else "POST",
            path,
            body=json.dumps({wrap: body} if wrap else body),
            content_type=json_type,
        )

    def save_pipeline(self, identifier, text):
        path = f"/pipeline/api/pipelines/v2/{identifier}"
        if self.call("GET", f"/pipeline/api/pipelines/{identifier}", missing_ok=True):
            return self.call("PUT", path, body=text)
        return self.call("POST", "/pipeline/api/pipelines/v2", body=text)

    def start(self, identifier, inputs):
        data = self.call(
            "POST", f"/pipeline/api/pipeline/execute/{identifier}", body=inputs
        )
        return data["planExecution"]["uuid"]

    def execution(self, run_id):
        return self.call(
            "GET",
            f"/pipeline/api/pipelines/execution/v2/{run_id}",
            params={"renderFullBottomGraph": "true"},
        )

    def log(self, key):
        reply = self.http.get(
            BASE + "/gateway/log-service/blob",
            params={"accountID": self.account, "key": key},
            headers={"x-api-key": self.key},
            timeout=60,
        )
        if not reply.ok:
            return f"log not available: {reply.status_code}\n"
        lines = [json.loads(x) for x in reply.text.splitlines() if x.startswith("{")]
        text = "".join(x.get("out", "").rstrip("\n") + "\n" for x in lines)
        return text.replace(self.account, "<account>")
