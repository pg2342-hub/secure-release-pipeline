# Secure release pipeline

A Harness pipeline that takes one customer service from a code change to a checked release, and writes the customer a report. The customer is a made-up bank and the service takes payments. The pipeline, the scans and the runs are real.

The three reports are at [pranavgudise.dev/secure-release-pipeline](https://pranavgudise.dev/secure-release-pipeline/).

## The three releases

| Release | What is in it | What happened |
|---|---|---|
| 1.1.0 | A new search | Blocked by five findings from the scans |
| 1.1.1 | The fixes | Released. All six checks passed on the trial copy and again after the full release |
| 1.2.0 | A total limit per customer | Pulled back. It failed 100 of 100 test payments on the trial copy, and all 40 answers afterwards came from 1.1.1 |

Three problems were planted. 1.1.0 builds its search query out of the caller's text, which lets one customer read another's payments, and uses a token library with a critical flaw (CVE-2024-33663). 1.2.0 reads a setting that is missing from the Kubernetes file. It passes its tests and every scan, reports itself healthy, and fails on the first payment.

What I did not plan:

- The public Semgrep rules missed the planted query, because it is split over two strings. [`security/semgrep.yml`](security/semgrep.yml) adds a rule that finds it.
- The scans found two high flaws in the web framework, so 1.1.1 updates it.
- The newest `python-jose` still had the critical flaw, and it brings along `ecdsa`, which has a high one with no fix. 1.1.1 moves to PyJWT.

## What the pipeline does

1. **Test and build.** Harness runs the service's tests and builds the image.
2. **Scan.** Four open source scanners run side by side: Gitleaks for secrets, Semgrep for unsafe code, OSV-Scanner for the packages, Trivy for the image. Their results also go to Harness Security Testing.
3. **Gate.** `tools/findings.py` merges the results, so a flaw two scanners saw counts once, and applies [`security/policy.yml`](security/policy.yml). A secret or a high or critical flaw stops the release. A flaw in the base image stops it only when a fix exists. A person can accept a risk with a reason and an end date, and it blocks again after that date. A scan that did not finish never counts as a pass.
4. **Approve.** A named person approves in Harness.
5. **One trial copy.** Harness puts one copy of the new version next to the old ones. [`tools/verify.sh`](tools/verify.sh) checks that it answers, is the right version, is the same image that was scanned, refuses a caller without a token, sends and finds 100 payments, and answers 95% of calls within 300 ms.
6. **Release or go back.** If the checks pass, the rest follow and the same checks run again. If one fails, Harness takes the new version down, puts the old one back where it was replaced, and the pipeline asks the service 40 times which version it is.
7. **Report.** [`tools/report.py`](tools/report.py) prints what happened, what was found, and who acts next. It runs after a failure too.

The rules come from `main` and the service from its own release branch, and any list of findings to skip that a release brings along is ignored, so a release cannot change the rules it is judged by. The Kubernetes file comes from the exact commit that was scanned.

## Run it

You need a Harness account and its API key as the repository secret `HARNESS_API_KEY`. The **Run releases** workflow saves the pipeline to Harness, starts a temporary Kubernetes cluster, connects it and sends the releases through. `person` waits for an approval in Harness. `practice` skips that step, and the report says so.

```
python -m pytest tests     # the gate and report rules
```

## What a real customer would need changed

- Anyone in the Harness account can approve, including the person who started the run. A bank would name the approvers and keep the two apart.
- The image goes to a public registry that deletes it after a day. A bank would use its own private one.
- The cluster is new for each run and each copy of the service keeps its own small database.
- The checks take a minute or two. A real rollout would watch live traffic for longer.
- The scanners use their latest versions and rules, so a release that passes today can be stopped tomorrow by a newly published flaw.
