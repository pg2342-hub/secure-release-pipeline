"""Send releases through the pipeline: python tools/run.py person|practice 1.1.0 1.1.1

Prints every step as it finishes and saves each customer report under runs/.
"""

import json
import pathlib
import sys
import time

import yaml

from harness import Harness

DONE = {
    "Success",
    "Failed",
    "Aborted",
    "Expired",
    "Errored",
    "ApprovalRejected",
    "IgnoreFailed",
}
SHOW = {
    "Run",
    "ShellScript",
    "HarnessApproval",
    "K8sCanaryDeploy",
    "K8sCanaryDelete",
    "K8sRollingDeploy",
    "K8sRollingRollback",
    "Gitleaks",
    "Semgrep",
    "OsvScanner",
    "AquaTrivy",
}


def nodes(data):
    graph = (data.get("executionGraph") or {}).get("nodeMap", {})
    return sorted(graph.values(), key=lambda n: n.get("startTs") or 0)


def keys(node):
    found = [
        k
        for r in node.get("executableResponses") or []
        for body in r.values()
        if isinstance(body, dict)
        for k in body.get("logKeys") or []
    ]
    return found or [node.get("logBaseKey")]


def inputs(version, approval):
    values = {"version": version, "approval": approval}
    return yaml.safe_dump(
        {
            "pipeline": {
                "identifier": "secure_release",
                "variables": [
                    {"name": k, "type": "String", "value": v} for k, v in values.items()
                ],
            }
        }
    )


def follow(harness, run_id):
    seen = set()
    while True:
        data = harness.execution(run_id)
        for node in nodes(data):
            waiting = node["status"] == "ApprovalWaiting"
            mark = (node["uuid"], waiting)
            if node["stepType"] not in SHOW or mark in seen:
                continue
            if node["status"] not in DONE and not waiting:
                continue
            seen.add(mark)
            print(f"  {node['status']:16} {node['name']}", flush=True)
            if node["status"] in ("Failed", "Errored", "Expired", "IgnoreFailed"):
                message = (node.get("failureInfo") or {}).get("message") or ""
                print("    " + message.replace(harness.account, "<account>")[:600])
                for key in filter(None, keys(node)):
                    print(harness.log(key)[-2500:], flush=True)
        if data["pipelineExecutionSummary"]["status"] in DONE:
            return data
        time.sleep(10)


def report(harness, data):
    for node in nodes(data):
        if node["identifier"] == "print_report":
            for key in filter(None, keys(node)):
                text = harness.log(key)
                if "REPORT_DATA_START" in text:
                    shown, rest = text.split("REPORT_DATA_START", 1)
                    return shown, json.loads(rest.split("REPORT_DATA_END", 1)[0])
                print(text[-2000:])
    return "", None


def main(approval, versions):
    if approval not in ("person", "practice"):
        raise SystemExit("The approval is either person or practice")
    missing = []
    harness = Harness()
    out = pathlib.Path("runs")
    out.mkdir(exist_ok=True)
    for version in versions:
        run_id = harness.start("secure_release", inputs(version, approval))
        print(f"\n== {version}: run {run_id}", flush=True)
        data = follow(harness, run_id)
        text, facts = report(harness, data)
        print(text, flush=True)
        if not facts:
            missing.append(version)
        else:
            facts["run_id"] = run_id
            facts["seconds"] = round(
                (
                    data["pipelineExecutionSummary"]["endTs"]
                    - data["pipelineExecutionSummary"]["startTs"]
                )
                / 1000
            )
            # The report's own link carries the account id, so the file leaves it out.
            facts["run"] = facts["run"].replace(harness.account, "<account>")
            (out / f"{version}.json").write_text(json.dumps(facts, indent=1) + "\n")
            print("FACTS " + json.dumps(facts), flush=True)
        if facts and facts["outcome"] == "not deployed":
            raise SystemExit(f"{version} was not approved, so the next one has to wait")
    (out / "order.json").write_text(json.dumps(versions) + "\n")
    if missing:
        raise SystemExit(f"No report came back for {', '.join(missing)}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2:])
