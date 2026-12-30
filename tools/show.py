"""Show the steps of the newest run, without waiting for it: python tools/show.py [run id] [log]"""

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
ids = [x for x in sys.argv[1:] if x != "log"] or [newest[0]["planExecutionId"]]
for node in nodes(harness.execution(ids[0])):
    if node["stepType"] in SHOW:
        print(f"  {node['status']:16} {node['name']}")
        failed = node["status"] in ("Failed", "Errored", "IgnoreFailed")
        if failed or "log" in sys.argv:
            message = (node.get("failureInfo") or {}).get("message") or ""
            print("    " + message.replace(harness.account, "<account>")[:500])
            for key in filter(None, keys(node)):
                text = harness.log(key)
                print(text if "REPORT_DATA_START" in text else text[-3500:])
