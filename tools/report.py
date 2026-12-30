"""Print the customer report for one release, from what the pipeline recorded.

Reads the values the pipeline passes in, prints the report, and prints the same
data as one JSON line between markers so the web page can be built from it.
"""

import json
import os
import re

CUSTOMER = "Example Bank"
SERVICE = "Payments service"
WIDTH = 78


def value(name):
    """Harness leaves an unfilled expression in place when a step never ran."""
    text = os.environ.get(name, "").strip()
    return "" if text in ("null", "None") or text.startswith("<+") else text


def checks(name):
    rows = [r.split("|") for r in value(name).split(";") if r.count("|") == 2]
    return [{"name": a, "ok": b == "ok", "seen": c} for a, b, c in rows]


def collect():
    scans = value("FINDINGS")
    data = {
        "customer": CUSTOMER,
        "service": SERVICE,
        "version": value("VERSION"),
        "run": value("RUN_URL"),
        "started": value("STARTED"),
        "tests": value("TESTS"),
        "scans": json.loads(scans) if scans.startswith("{") else None,
        "image": value("IMAGE").split("@")[-1],
        "approval": value("APPROVAL"),
        "approval_action": value("APPROVAL_ACTION").upper(),
        "approved_by": value("APPROVED_BY"),
        "commit": value("COMMIT"),
        "approval_note": value("APPROVAL_NOTE"),
        "canary": checks("CANARY"),
        "after": checks("AFTER"),
        "rollback": checks("ROLLBACK"),
        "previous": value("PREVIOUS"),
    }
    data["outcome"] = outcome(data)
    return data


def outcome(data):
    if not data["tests"] or not data["scans"]:
        return "not finished"
    if data["scans"]["blocking"]:
        return "blocked"
    if data["after"] and all(c["ok"] for c in data["after"]):
        return "released"
    if data["rollback"] and all(c["ok"] for c in data["rollback"]):
        return "pulled back"
    if data["canary"] or data["after"] or data["rollback"]:
        return "needs attention"
    return "not deployed"


def headline(data):
    version, back = data["version"], data["previous"] or "the previous version"
    return {
        "blocked": f"Version {version} was stopped before release.",
        "released": f"Version {version} is live and passed every check.",
        "pulled back": f"Version {version} was pulled back. Customers are on {back}.",
        "needs attention": f"Version {version} failed a check and needs a person now.",
        "not deployed": f"Version {version} passed the scans and was not deployed.",
        "not finished": f"Version {version} did not get through build and scans.",
    }[data["outcome"]]


def counts(scans):
    names = {"unknown": "not rated yet"}
    found = [f"{n} {names.get(s, s)}" for s, n in scans["counts"].items()]
    return ", ".join(found) or "nothing"


def version_key(text):
    return [int(n) for n in re.findall(r"\d+", text)]


def next_steps(data):
    failed = [c["name"].lower() for c in data["canary"] + data["after"] if not c["ok"]]
    steps = []
    todo = {}
    for x in (data["scans"] or {}).get("findings", []):
        if x["decision"] == "blocks":
            todo.setdefault(x["where"], []).append(x)
    for where, items in todo.items():
        ids = " and ".join(x["id"] for x in items)
        if items[0]["kind"] in ("code", "secrets"):
            do = "fix the code"
        elif all(x.get("fix") for x in items):
            do = "update to " + max((x["fix"] for x in items), key=version_key)
        else:
            do = "no update fixes this, so replace the package"
        steps.append(("Payments team", f"{where}: {do} ({ids})"))
    for x in (data["scans"] or {}).get("findings", []):
        if x["decision"] == "accepted":
            steps.append(
                (x["owner"], f"Remove {x['id']} in {x['where']} by {x['until']}")
            )
    waiting = (data["scans"] or {}).get("no_fix_yet")
    if waiting and data["outcome"] == "released":
        steps.append(
            (
                "Platform team",
                (
                    f"Rebuild weekly: {waiting} high or critical flaws in the base image "
                    "have no fix yet"
                ),
            )
        )
    if data["outcome"] == "blocked":
        steps.append(("Payments team", "Send the fixed version through again"))
    if data["outcome"] == "pulled back" and failed:
        steps.append(("Payments team", f"Find why this failed: {', '.join(failed)}"))
        steps.append(("Payments team", "Add a test that would have caught it earlier"))
    if data["rollback"] and not failed:
        steps.append(("Payments team", "Find why the trial copy did not start"))
    if data["outcome"] == "needs attention" and failed:
        steps.append(("On-call engineer", f"Look at: {', '.join(failed)}"))
    return steps


def approval_line(data):
    """Say someone approved only when Harness recorded that they did."""
    if data["approval"] == "practice" and data["canary"]:
        return "Skipped in this practice run"
    if data["approval_action"] == "APPROVE" and data["approved_by"]:
        return f"Approved by {data['approved_by']}"
    if data["approval_action"] == "REJECT":
        return f"Rejected by {data['approved_by']}"
    passed_gate = data["scans"] and not data["scans"]["blocking"]
    return "No approval recorded" if passed_gate else "Not reached"


def stages(data):
    scans = data["scans"]

    def result(rows):
        bad = [c for c in rows if not c["ok"]]
        if not rows:
            return "Not reached"
        return f"{len(rows) - len(bad)} of {len(rows)} checks passed"

    gate = "Not reached"
    if scans:
        n = scans["blocking"]
        gate = f"Stopped by {n} finding{'s' * (n != 1)}" if n else "Passed"
    approval = approval_line(data)
    rows = [
        ("Tests", f"{data['tests']} passed" if data["tests"] else "Not finished"),
        ("Scans", f"{scans['total']} findings" if scans else "Not finished"),
        ("Release gate", gate),
        ("Approval", approval),
        ("One trial copy, live traffic", result(data["canary"])),
        ("Full release", result(data["after"])),
    ]
    if data["rollback"]:
        rows.append(("After pulling back", result(data["rollback"])))
    return rows


def text(data):
    out = [
        "=" * WIDTH,
        f"RELEASE REPORT  {data['customer']} (made up), {data['service']}",
        "=" * WIDTH,
        "",
        headline(data),
        "",
        "WHAT HAPPENED",
    ]
    out += [f"  {name:32} {seen}" for name, seen in stages(data)]
    scans = data["scans"]
    if scans:
        out += ["", "WHAT THE SCANS FOUND", f"  {counts(scans)}"]
        for x in scans["findings"]:
            if x["decision"] == "noted":
                continue
            out.append(f"  [{x['decision']}] {x['severity']}: {x['title']}")
            out.append(f"      {x['id']} in {x['where']}, found by {x['scanner']}")
            if x.get("why"):
                out.append(f"      {x['why']}")
        noted = scans["total"] - sum(
            x["decision"] != "noted" for x in scans["findings"]
        )
        out.append(f"  {noted} are recorded and do not stop a release.")
    for title, key in [
        ("CHECKS ON THE TRIAL COPY", "canary"),
        ("CHECKS AFTER THE FULL RELEASE", "after"),
        ("CHECKS AFTER PULLING BACK", "rollback"),
    ]:
        if data[key]:
            out += ["", title]
            out += [
                f"  {'ok    ' if c['ok'] else 'FAILED'} {c['name']}: {c['seen']}"
                for c in data[key]
            ]
    steps = next_steps(data)
    out += ["", "WHO ACTS NEXT"]
    out += [f"  {who}: {what}" for who, what in steps] or ["  Nobody. No open action."]
    out += [
        "",
        "PROOF",
        f"  Run:   {data['run']}",
        f"  Code:  {data['commit'] or '-'}",
        f"  Image: {data['image'] or '-'}",
    ]
    return "\n".join(out + ["=" * WIDTH])


if __name__ == "__main__":
    release = collect()
    print(text(release))
    print("REPORT_DATA_START" + json.dumps(release) + "REPORT_DATA_END")
