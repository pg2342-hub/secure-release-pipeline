import datetime
import json
import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "tools"))
import findings
import report

TODAY = datetime.date(2026, 12, 30)
POLICY = {
    "block": {
        "secrets": "any",
        "code": ["high", "critical"],
        "dependencies": ["high", "critical"],
        "image": ["high", "critical"],
    },
    "accepted": [],
}


def finding(**changes):
    base = {
        "kind": "dependencies",
        "scanner": "OSV",
        "id": "CVE-1",
        "names": ["CVE-1", "GHSA-1"],
        "title": "A flaw",
        "severity": "high",
        "where": "lib 1.0",
        "package": "lib",
        "fix": "1.1",
    }
    return base | changes


def decision(item, policy=POLICY):
    return findings.decide([item], policy, TODAY)[0]["decision"]


def test_high_flaw_blocks_and_medium_does_not():
    assert decision(finding()) == "blocks"
    assert decision(finding(severity="medium")) == "noted"


def test_any_secret_blocks():
    assert decision(finding(kind="secrets", severity="low")) == "blocks"


def test_base_image_flaw_blocks_only_when_a_fix_exists():
    assert decision(finding(kind="image")) == "blocks"
    assert decision(finding(kind="image", fix=None)) == "noted"


def test_our_own_dependency_blocks_even_without_a_fix():
    assert decision(finding(fix=None)) == "blocks"


@pytest.mark.parametrize("days, expected", [(1, "accepted"), (-1, "blocks")])
def test_accepted_risk_ends_on_its_date(days, expected):
    until = TODAY + datetime.timedelta(days=days)
    risk = {"id": "CVE-1", "until": until, "owner": "Sam", "reason": "not reachable"}
    assert decision(finding(), POLICY | {"accepted": [risk]}) == expected


def test_two_scanners_seeing_one_flaw_count_once():
    trivy = finding(scanner="Trivy", names=["CVE-1"], severity="critical")
    merged = findings.merge([finding(), trivy])
    assert len(merged) == 1
    assert merged[0]["scanner"] == "OSV and Trivy"
    assert merged[0]["severity"] == "critical"


def test_a_second_scanner_cannot_add_a_fix_that_does_not_clear_the_flaw():
    osv = finding(fix=None, no_fix=True)
    merged = findings.merge([osv, finding(scanner="Trivy", names=["CVE-1"])])
    assert merged[0]["fix"] is None


def test_a_missing_scan_file_never_passes(tmp_path):
    with pytest.raises(SystemExit):
        findings.load(tmp_path, "semgrep.json")


def facts(monkeypatch, **values):
    for name in [
        "TESTS",
        "FINDINGS",
        "CANARY",
        "AFTER",
        "ROLLBACK",
        "PREVIOUS",
        "IMAGE",
    ]:
        monkeypatch.setenv(name, "<+never.ran>")
    monkeypatch.setenv("VERSION", "2.0")
    monkeypatch.setenv("TESTS", "10")
    clean = {"total": 0, "counts": {}, "blocking": 0, "findings": []}
    monkeypatch.setenv("FINDINGS", json.dumps(clean))
    for name, value in values.items():
        monkeypatch.setenv(name, value)
    return report.collect()


def test_released_needs_checks_after_the_full_release(monkeypatch):
    good = "Service answers|ok|HTTP 200;"
    assert facts(monkeypatch, CANARY=good)["outcome"] == "needs attention"
    assert facts(monkeypatch, CANARY=good, AFTER=good)["outcome"] == "released"


def test_pulled_back_needs_proof_the_old_version_answers(monkeypatch):
    bad = "Service answers|failed|HTTP 500;"
    back = "Every answer comes from 1.0|ok|40 of 40;"
    pulled = facts(monkeypatch, CANARY=bad, ROLLBACK=back, PREVIOUS="1.0")
    assert pulled["outcome"] == "pulled back"
    assert "Customers are on 1.0" in report.text(pulled)
    still_bad = back.replace("ok", "failed")
    stuck = facts(monkeypatch, CANARY=bad, ROLLBACK=still_bad)
    assert stuck["outcome"] == "needs attention"


def test_scan_that_never_ran_is_not_a_pass(monkeypatch):
    assert facts(monkeypatch, FINDINGS="<+x>")["outcome"] == "not finished"


def test_two_flaws_in_one_package_become_one_task(monkeypatch):
    flaws = [
        finding(decision="blocks", id="CVE-1", fix="1.9.0"),
        finding(decision="blocks", id="CVE-2", fix="1.10.0"),
    ]
    scans = {"total": 2, "counts": {"high": 2}, "blocking": 2, "findings": flaws}
    steps = report.next_steps(facts(monkeypatch, FINDINGS=json.dumps(scans)))
    assert steps[0][1] == "lib 1.0: update to 1.10.0 (CVE-1 and CVE-2)"
    assert len(steps) == 2


def test_one_base_image_flaw_in_two_packages_counts_once():
    flaw = {"VulnerabilityID": "CVE-9", "Severity": "HIGH", "InstalledVersion": "1"}
    packages = [flaw | {"PkgName": "mount"}, flaw | {"PkgName": "login"}]
    found = findings.trivy({"Results": [{"Vulnerabilities": packages}]})
    assert len(findings.merge(found)) == 1


def test_an_unrated_flaw_in_our_own_package_blocks():
    policy = findings.yaml.safe_load(
        (findings.ROOT / "security/policy.yml").read_text()
    )
    assert decision(finding(severity="unknown"), policy) == "blocks"


def test_newest_fix_is_picked_by_number():
    spans = [{"type": "ECOSYSTEM", "events": [{"fixed": "1.9.0"}, {"fixed": "1.10.0"}]}]
    vuln = {"affected": [{"package": {"name": "Lib"}, "ranges": spans}]}
    assert findings.fixed_versions(vuln, "lib")[-1] == "1.10.0"


def test_semgrep_errors_stop_the_run():
    with pytest.raises(SystemExit):
        findings.semgrep({"results": [], "errors": [{"level": "error"}]})


@pytest.mark.parametrize(
    "action, who, expected",
    [
        ("APPROVE", "Pat", "Approved by Pat"),
        ("REJECT", "Pat", "Rejected by Pat"),
        ("<+x>", "Pat", "No approval recorded"),
        ("APPROVE", "", "No approval recorded"),
    ],
)
def test_approval_is_only_claimed_when_recorded(monkeypatch, action, who, expected):
    values = {"APPROVAL": "person", "APPROVAL_ACTION": action, "APPROVED_BY": who}
    assert report.approval_line(facts(monkeypatch, **values)) == expected


def test_first_release_that_fails_has_nothing_to_return_to(monkeypatch):
    none = "There is an earlier version to return to|failed|this was the first release;"
    bad = "Service answers|failed|HTTP 500;"
    data = facts(monkeypatch, CANARY=bad, ROLLBACK=none)
    assert data["outcome"] == "needs attention"
