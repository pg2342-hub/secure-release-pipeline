"""Build docs/index.html from the saved runs: python scripts/build_page.py"""

import html
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "scripts"))
from demo_chrome import chrome
from report import counts, headline, next_steps, stages

REPO = "secure-release-pipeline"
STEPS = [
    "Tests",
    "Four scans",
    "Release gate",
    "Approval",
    "Trial copy",
    "Full release",
]
BADGE = {"released": "RELEASED", "blocked": "BLOCKED", "pulled back": "PULLED BACK"}
SCANNERS = {
    "Gitleaks": "passwords and keys in the code",
    "Semgrep": "unsafe code",
    "OSV": "known flaws in the packages it uses",
    "Trivy": "known flaws in the finished image",
}


def esc(value):
    return html.escape(str(value))


def reached(data):
    """State of each of the six steps: ok, stop or not reached."""
    if data["outcome"] == "blocked":
        return ["ok", "ok", "stop", "", "", ""]
    approval = "ok" if data["approval_action"] == "APPROVE" else "skip"
    before = ["ok", "ok", "ok", approval]
    if data["outcome"] == "pulled back":
        trial_ok = data["canary"] and all(c["ok"] for c in data["canary"])
        return before + (["ok", "stop"] if trial_ok else ["stop", ""])
    return [*before, "ok", "ok"]


def track(data):
    cells = []
    for name, state in zip(STEPS, reached(data), strict=True):
        word = {
            "ok": "passed",
            "skip": "skipped",
            "stop": "stopped here",
            "": "not reached",
        }[state]
        cells.append(
            f'<li class="{state or "off"}"><i></i><span>{name}</span><em>{word}</em></li>'
        )
    return f'<ol class="track">{"".join(cells)}</ol>'


def checks(title, rows):
    if not rows:
        return ""
    body = "".join(
        f'<tr><td>{esc(c["name"])}</td><td class="n">{esc(c["seen"])}</td>'
        f'<td class="v {"ok" if c["ok"] else "bad"}">{"Pass" if c["ok"] else "Fail"}</td></tr>'
        for c in rows
    )
    return (
        f'<h3>{title}</h3><div class="scroll"><table class="t"><tbody>{body}</tbody>'
        "</table></div>"
    )


def what_to_do(item):
    if item.get("fix"):
        return f"Update to {esc(item['fix'])}"
    return "Fix the code" if item["kind"] == "code" else "Replace the package"


def found(data):
    scans = data["scans"]
    items = [x for x in scans["findings"] if x["decision"] != "noted"]
    rows = "".join(
        f"<tr><td><b>{esc(x['id'])}</b><div class='ch'>{esc(x['title'])}</div></td>"
        f"<td>{esc(x['where'])}<div class='ch'>found by {esc(x['scanner'])}</div></td>"
        f"<td><span class='sev sev-{x['severity']}'>{x['severity']}</span></td>"
        f"<td>{what_to_do(x)}</td></tr>"
        for x in items
    )
    table = (
        "<div class='scroll'><table class='t'><thead><tr><th>Finding</th><th>Where</th>"
        f"<th>Severity</th><th>What to do</th></tr></thead><tbody>{rows}</tbody></table></div>"
        if rows
        else ""
    )
    rest = scans["total"] - len(items)
    others = f"The other {rest} are" if items else "All of them are"
    return (
        f"<h3>What the scans found</h3><p>{counts(scans)}. {others} recorded and "
        f"do not stop a release.</p>{table}"
    )


def panel(data, first):
    rows = "".join(f"<dt>{esc(a)}</dt><dd>{esc(b)}</dd>" for a, b in stages(data))
    steps = "".join(
        f"<li><b>{esc(who)}</b> {esc(what)}</li>" for who, what in next_steps(data)
    )
    return f"""<article class="report" id="r-{data["version"]}"{"" if first else " hidden"}>
<header><p>Release report for Example Bank (made up), payments service</p>
<h2>{esc(headline(data))}</h2></header>
<dl>{rows}</dl>
{found(data)}
{checks("Checks on the trial copy", data["canary"])}
{checks("Checks after the full release", data["after"])}
{checks("After pulling it back", data["rollback"])}
<h3>Who acts next</h3><ul>{steps or "<li>Nobody. No open action.</li>"}</ul>
<p class="ch">Image {esc(data["image"][:19] or "was never published")}. The run took {round(data["seconds"] / 60)} minutes.</p>
</article>"""


def main():
    order = json.loads((ROOT / "runs/order.json").read_text())
    runs = [json.loads((ROOT / f"runs/{v}.json").read_text()) for v in order]
    page = (ROOT / "scripts/template.html").read_text()
    rows = "".join(
        f'<button type="button" class="rel" aria-pressed="{"true" if i == 0 else "false"}" '
        f'data-r="r-{d["version"]}"><b>{d["version"]}</b>{track(d)}'
        f'<span class="gate {"go" if d["outcome"] == "released" else "nogo"}">'
        f"{BADGE[d['outcome']]}</span></button>"
        for i, d in enumerate(runs)
    )
    scanners = "".join(
        f"<li><b>{k}</b> looks for {v}.</li>" for k, v in SCANNERS.items()
    )
    page = page.replace("{{ROWS}}", rows).replace("{{SCANNERS}}", scanners)
    page = page.replace(
        "{{REPORTS}}", "".join(panel(d, i == 0) for i, d in enumerate(runs))
    )
    (ROOT / "docs/index.html").write_text(chrome(page, REPO))


if __name__ == "__main__":
    main()
