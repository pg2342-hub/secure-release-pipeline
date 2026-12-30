"""Show the steps of the newest run, without waiting for it: python tools/show.py [log]"""

import sys

from run import SHOW, keys, nodes

from harness import Harness

harness = Harness()
newest = harness.call(
    "POST",
    "/pipeline/api/pipelines/execution/summary",
    params={"pipelineIdentifier": "secure_release", "size": 3},
    body='{"filterType": "PipelineExecution"}',
    content_type="application/json",
)["content"]
for run in newest:
    print(run["planExecutionId"], run["status"])
for node in nodes(harness.execution(newest[0]["planExecutionId"])):
    if node["stepType"] in SHOW:
        print(f"  {node['status']:16} {node['name']}")
        failed = node["status"] in ("Failed", "Errored", "IgnoreFailed")
        if failed or "log" in sys.argv:
            message = (node.get("failureInfo") or {}).get("message") or ""
            print("    " + message.replace(harness.account, "<account>")[:500])
            for key in filter(None, keys(node)):
                print(harness.log(key)[-1500:])
