#!/usr/bin/env python3
"""Runs scripts/home-image-gate.sh against a stand-in for the GitHub API, one case at a time."""
import json, os, pathlib, re, subprocess, sys, tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
GATE = ROOT / "scripts/home-image-gate.sh"
# Each poll of the gate reads the run, its jobs, then the run again. `answers` holds the replies in that order; the last
# two or three repeat for ever. A reply of None is an API failure.
GH = """#!/usr/bin/env python3
import json, os, pathlib, subprocess, sys
d = pathlib.Path(os.environ["CASE"])
kind = "runs" if "head_sha=" in sys.argv[2] else "jobs"
answers = json.loads((d / kind).read_text())
seen = d / (kind + ".seen"); n = int(seen.read_text()) if seen.exists() else 0
seen.write_text(str(n + 1))
reply = answers[min(n, len(answers) - 1)]
if reply is None: sys.exit("HTTP 502")
query = sys.argv[sys.argv.index("--jq") + 1]
sys.exit(subprocess.run(["jq", "-r", query], input=json.dumps(reply), text=True).returncode)
"""
NEEDED = ("rust-core", "wasm-and-js", "home-and-relay")


def run(status, number=1, attempt=1, event="push", at="2026-01-01T00:00:00Z"):
    return dict(id=number * 10, run_number=number, run_attempt=attempt, event=event, status=status, created_at=at)


def runs(*items):
    return {"workflow_runs": list(items)}


def jobs(swift=None, **changed):
    """Every needed job passed, except those named: rust_core="failure", or None for one still queued."""
    out = []
    for name in NEEDED:
        end = changed.get(name.replace("-", "_"), "success")
        if end != "absent":
            out.append(dict(name=name, status="completed" if end else "queued", conclusion=end))
    out.append(dict(name="swift-apple", status="completed" if swift else "queued", conclusion=swift))
    return {"jobs": out}


going, over = runs(run("in_progress")), runs(run("completed"))
CASES = {
    "Swift still queued": ([going], [jobs()], True),
    "Swift cancelled": ([over], [jobs(swift="cancelled")], True),
    "Swift failed": ([over], [jobs(swift="failure")], True),
    "Rust failed": ([going], [jobs(rust_core="failure")], False),
    "home job cancelled": ([over], [jobs(home_and_relay="cancelled")], False),
    "web job skipped": ([over], [jobs(wasm_and_js="skipped")], False),
    "a job missing from a finished run": ([over], [jobs(home_and_relay="absent")], False),
    "a job not listed yet": ([going], [jobs(home_and_relay="absent"), jobs()], True),
    "no jobs listed yet": ([going], [{"jobs": []}, jobs()], True),
    "all queued, never finish": ([going], [jobs(rust_core=None, wasm_and_js=None, home_and_relay=None)], False),
    "CI starts late": ([runs(), going], [jobs()], True),
    "only a pull request's run": ([runs(run("completed", event="pull_request"))], [jobs()], False),
    "same second, the newer run failed": (
        [runs(run("completed", number=2), run("completed", number=1))], [jobs(rust_core="failure")], False),
    "a re-run starts between two reads": (
        [over, runs(run("in_progress", attempt=2))], [jobs(rust_core="failure"), jobs()], True),
    "a newer run starts between two reads": (
        [over, runs(run("in_progress", number=2), run("completed"))], [jobs(), jobs(rust_core="failure")], False),
    "one API failure": ([None, going], [jobs()], True),
    "jobs unreadable once": ([going], [None, jobs()], True),
    "the API stays down": ([None], [None], False),
}


def main():
    bad = []
    with tempfile.TemporaryDirectory() as tmp:
        tools = pathlib.Path(tmp) / "bin"; tools.mkdir()
        for name, text in (("gh", GH), ("sleep", "#!/bin/sh\n")):
            (tools / name).write_text(text); (tools / name).chmod(0o755)
        for number, (name, (run_answers, job_answers, publishes)) in enumerate(CASES.items()):
            case = pathlib.Path(tmp) / str(number); case.mkdir()
            (case / "runs").write_text(json.dumps(run_answers)); (case / "jobs").write_text(json.dumps(job_answers))
            env = {**os.environ, "PATH": f"{tools}:{os.environ['PATH']}", "CASE": str(case),
                   "GITHUB_REPOSITORY": "o/r", "GITHUB_SHA": "0" * 40}
            done = subprocess.run(["bash", str(GATE)], env=env, capture_output=True, text=True)
            right = (done.returncode == 0) == publishes and (publishes or "::error::" in done.stdout)
            print("ok " if right else "BAD", name)
            if not right:
                bad.append(name); print(done.stdout + done.stderr)

    # The jobs it waits for exist, and the workflow asks before each job that writes to the registry.
    ci = (ROOT / ".github/workflows/ci.yml").read_text()
    bad += [f"ci.yml has no job {job}" for job in NEEDED if not re.search(rf"^  {job}:$", ci, re.M)]
    image = (ROOT / ".github/workflows/home-image.yml").read_text()
    parts = dict(zip(*[iter(re.split(r"^  ([a-z]+):$", image.split("\njobs:\n")[1], flags=re.M)[1:])] * 2))
    for job, write in (("gate", None), ("build", "id: build"), ("manifest", "imagetools create")):
        asked = parts[job].find("run: scripts/home-image-gate.sh")
        if asked < 0 or (write and asked > parts[job].find(write)):
            bad.append(f"home-image.yml: {job} does not ask the gate first")
    for problem in bad:
        print("FAILED:", problem)
    sys.exit(bool(bad))


if __name__ == "__main__":
    main()
