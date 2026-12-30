"""Merge the four scanners' results and decide what stops the release.

python tools/findings.py <folder with the scan files> <output file>
"""

import datetime
import json
import pathlib
import re
import sys

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
ORDER = ["critical", "high", "medium", "low", "unknown"]
SEMGREP = {
    "CRITICAL": "critical",
    "ERROR": "high",
    "HIGH": "high",
    "WARNING": "medium",
    "MEDIUM": "medium",
    "INFO": "low",
    "LOW": "low",
}


def load(folder, name):
    """A missing or empty file means the scanner did not run, which must not pass."""
    path = pathlib.Path(folder) / name
    if not path.exists() or not path.read_text().strip():
        raise SystemExit(f"{name} is missing, so the scan did not finish")
    return json.loads(path.read_text())


def gitleaks(data):
    return [
        {
            "kind": "secrets",
            "scanner": "Gitleaks",
            "id": x["RuleID"],
            "title": x["Description"],
            "severity": "critical",
            "where": f"{x['File']}:{x['StartLine']}",
        }
        for x in data or []
    ]


def semgrep(data):
    broken = [e for e in data.get("errors") or [] if e.get("level") == "error"]
    if broken:
        raise SystemExit(f"Semgrep could not check {len(broken)} files or rules")
    found = []
    for x in data["results"]:
        found.append(
            {
                "kind": "code",
                "scanner": "Semgrep",
                "id": x["check_id"].split(".")[-1],
                "title": " ".join(x["extra"]["message"].split()),
                "severity": SEMGREP.get(x["extra"]["severity"], "unknown"),
                "where": f"{x['path']}:{x['start']['line']}",
            }
        )
    return found


def score_name(score):
    try:
        value = float(score)
    except (TypeError, ValueError):
        return "unknown"
    limits = [(9, "critical"), (7, "high"), (4, "medium"), (0.1, "low")]
    return next((name for low, name in limits if value >= low), "unknown")


def version_key(text):
    return [int(n) for n in re.findall(r"\d+", text)]


def fixed_versions(vuln, package):
    return sorted(
        {
            event["fixed"]
            for hit in vuln.get("affected", [])
            if hit.get("package", {}).get("name", "").lower() == package.lower()
            for span in hit.get("ranges", [])
            if span.get("type") == "ECOSYSTEM"
            for event in span.get("events", [])
            if "fixed" in event
        },
        key=version_key,
    )


def osv(data):
    found = []
    for result in data.get("results") or []:
        for item in result["packages"]:
            vulns = {v["id"]: v for v in item.get("vulnerabilities", [])}
            for group in item.get("groups", []):
                known = [vulns[i] for i in group["ids"] if i in vulns]
                names = sorted(
                    set(group["ids"]) | {a for v in known for a in v.get("aliases", [])}
                )
                titles = [v["summary"] for v in known if v.get("summary")]
                # One advisory without a fix means updating does not clear the group.
                each = [fixed_versions(v, item["package"]["name"]) for v in known]
                fixes = (
                    max(each, key=lambda x: version_key(x[-1]))
                    if each and all(each)
                    else []
                )
                found.append(
                    {
                        "kind": "dependencies",
                        "scanner": "OSV",
                        "id": next((n for n in names if n[:4] == "CVE-"), names[0]),
                        "names": names,
                        "title": titles[0] if titles else names[0],
                        "severity": score_name(group.get("max_severity")),
                        "where": "{name} {version}".format(**item["package"]),
                        "package": item["package"]["name"].lower(),
                        "fix": fixes[-1] if fixes else None,
                        "no_fix": not fixes,
                    }
                )
    return found


def trivy(data):
    found = []
    for result in data.get("Results") or []:
        ours = result.get("Class") == "lang-pkgs"
        for x in result.get("Vulnerabilities") or []:
            found.append(
                {
                    "kind": "dependencies" if ours else "image",
                    "scanner": "Trivy",
                    "id": x["VulnerabilityID"],
                    "names": [x["VulnerabilityID"]],
                    "title": x.get("Title") or x["VulnerabilityID"],
                    "severity": x["Severity"].lower(),
                    "where": f"{x['PkgName']} {x['InstalledVersion']}",
                    # One flaw often sits in many packages built from one source.
                    "package": x["PkgName"].lower() if ours else "base image",
                    "fix": x.get("FixedVersion") or None,
                }
            )
    return found


def merge(found):
    """One entry per problem, naming every scanner that saw it, worst severity kept."""
    merged = []
    for item in found:
        for old in merged:
            same = set(old.get("names", [])) & set(item.get("names", []))
            if same and old["package"] == item["package"]:
                old["scanner"] = " and ".join(
                    sorted({*old["scanner"].split(" and "), item["scanner"]})
                )
                old["severity"] = min(
                    old["severity"], item["severity"], key=ORDER.index
                )
                if not old.get("no_fix"):
                    old["fix"] = old["fix"] or item["fix"]
                break
        else:
            merged.append(dict(item))
    return sorted(merged, key=lambda x: (ORDER.index(x["severity"]), x["where"]))


def decide(found, policy, today):
    """Mark each finding as blocks, accepted or noted, with the reason."""
    accepted = {a["id"]: a for a in policy.get("accepted") or []}
    for item in found:
        rule = policy["block"][item["kind"]]
        risk = accepted.get(item["id"])
        item["decision"] = "noted"
        if rule != "any" and item["severity"] not in rule:
            continue
        if item["kind"] == "image" and not item["fix"]:
            item["why"] = "in the base image, and no fix is published yet"
            continue
        item["decision"] = "blocks"
        if risk and risk["until"] >= today:
            item["decision"] = "accepted"
            item["why"] = risk["reason"]
            item["owner"] = risk["owner"]
            item["until"] = risk["until"].isoformat()
        elif risk:
            item["why"] = f"the acceptance ended on {risk['until']}"
    return found


def main(folder, out):
    found = (
        gitleaks(load(folder, "gitleaks.json"))
        + semgrep(load(folder, "semgrep.json"))
        + osv(load(folder, "osv.json"))
        + trivy(load(folder, "trivy.json"))
    )
    policy = yaml.safe_load((ROOT / "security/policy.yml").read_text())
    found = decide(merge(found), policy, datetime.date.today())
    counts = {
        s: sum(1 for x in found if x["severity"] == s)
        for s in ORDER
        if any(x["severity"] == s for x in found)
    }
    keep = [x for x in found if x["decision"] != "noted"]
    for x in keep:
        x.pop("names", None)
        x.pop("no_fix", None)
        x["title"] = x["title"][:160]
    result = {
        "total": len(found),
        "counts": counts,
        "blocking": sum(x["decision"] == "blocks" for x in found),
        "no_fix_yet": sum("no fix" in x.get("why", "") for x in found),
        "findings": keep,
    }
    pathlib.Path(out).write_text(json.dumps(result, separators=(",", ":")))
    print(f"{len(found)} findings: {counts}")
    for x in found:
        if x["severity"] not in ORDER[:2] and x["decision"] == "noted":
            continue
        fix = f", fixed in {x['fix']}" if x.get("fix") else ""
        print(f"{x['decision']:8} {x['severity']:8} {x['id']} in {x['where']}{fix}")
    print(f"{result['blocking']} stop this release")


if __name__ == "__main__":
    main(*sys.argv[1:])
