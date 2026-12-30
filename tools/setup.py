"""Save the pipeline and what it needs to Harness: python tools/setup.py [--print]"""

import os
import pathlib
import sys

import yaml

from harness import Harness

ROOT = pathlib.Path(__file__).resolve().parent.parent
HARNESS = ROOT / "harness"
SCANS = [
    ("Gitleaks", "gitleaks", "repository", "payments-code"),
    ("Semgrep", "semgrep", "repository", "payments-code"),
    ("OsvScanner", "osv", "repository", "payments-code"),
    ("AquaTrivy", "trivy", "container", "payments-image"),
]


def indent(text, spaces):
    return "\n".join(" " * spaces + x if x.strip() else "" for x in text.splitlines())


def results_steps():
    """Send each scanner's file to Harness Security Testing, for its Vulnerabilities tab."""
    steps = []
    for kind, name, target, target_name in SCANS:
        spec = {
            "mode": "ingestion",
            "config": "default",
            "target": {
                "type": target,
                "name": target_name,
                "variant": "<+pipeline.variables.version>",
            },
            "advanced": {"log": {"level": "info"}},
            "ingestion": {"file": f"/harness/out/{name}.sarif"},
        }
        step = {
            "type": kind,
            "name": f"Send {name} results to Harness",
            "identifier": f"send_{name}",
            "spec": spec,
            # The gate below reads the scan files, so this view can fail safely.
            "failureStrategies": [
                {"onFailure": {"errors": ["AllErrors"], "action": {"type": "Ignore"}}}
            ],
        }
        steps.append({"step": step})
    return yaml.safe_dump([{"parallel": steps}], sort_keys=False)


def pipeline_text(org, project):
    text = (HARNESS / "pipeline.yml").read_text()
    verify = (
        'WANT_VERSION="<+pipeline.variables.version>"\n'
        'WANT_IMAGE="<+pipeline.stages.build.spec.execution.steps.push_image'
        '.output.outputVariables.IMAGE>"\n' + (ROOT / "tools/verify.sh").read_text()
    )
    text = text.replace("VERIFY_SCRIPT", indent(verify, 26))
    text = text.replace("STO_STEPS", indent(results_steps(), 14))
    text = text.replace("orgIdentifier: ORG", f"orgIdentifier: {org}")
    return text.replace("projectIdentifier: PROJECT", f"projectIdentifier: {project}")


def save_all(harness):
    # Each run's cluster gets its own name, because Harness keeps the old ones for a while.
    text = (HARNESS / "setup.yml").read_text()
    setup = yaml.safe_load(text.replace("DELEGATE", os.environ["DELEGATE"]))
    org = harness.scope["orgIdentifier"]
    project = harness.scope["projectIdentifier"]
    ids = {"orgIdentifier": org, "projectIdentifier": project}
    for connector in setup["connectors"]:
        harness.save(
            "/ng/api/connectors", connector["identifier"], connector, wrap="connector"
        )
    for path, key, kind in [
        ("/ng/api/servicesV2", "service", "service"),
        ("/ng/api/environmentsV2", "environment", "environment"),
        ("/ng/api/infrastructures", "infrastructure", "infrastructureDefinition"),
    ]:
        item = setup[key]
        definition = {kind: {**item, **(ids if key != "service" else {})}}
        body = {
            k: item[k]
            for k in ("name", "identifier", "type", "environmentRef", "deploymentType")
            if k in item
        }
        body["yaml"] = yaml.safe_dump(definition, sort_keys=False)
        harness.save(path, item["identifier"], body)
        print("saved", key)
    harness.save_pipeline("secure_release", pipeline_text(org, project))
    print("saved pipeline")


if __name__ == "__main__":
    if "--print" in sys.argv:
        print(pipeline_text("org", "project"))
    else:
        save_all(Harness())
