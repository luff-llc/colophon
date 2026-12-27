#!/usr/bin/env python3
"""Runs scripts/home-image-gate.sh against a stand-in for the GitHub API, and checks that the workflow obeys it."""
import json, os, pathlib, re, subprocess, sys, tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
SHA = "5e1f" * 10
NEEDED = ("rust-core", "wasm-and-js", "home-and-relay", "workspace-with-home")

# `gh` and `sleep` over a world: the runs that exist, each with its jobs. A request that names another commit, event, run
# or attempt gets what GitHub would give it, which is nothing or a 404. A case is a list of worlds; the next one begins
# when the gate sleeps, or right after it read some jobs when the world says so. The last one lasts.
STAND_IN = r'''#!/usr/bin/env python3
import json, os, pathlib, re, subprocess, sys
case = pathlib.Path(os.environ["CASE"])
worlds, now = json.loads((case / "worlds").read_text()), int((case / "now").read_text())
world = worlds[now]
def move_on(): (case / "now").write_text(str(min(now + 1, len(worlds) - 1)))
if sys.argv[0].endswith("sleep"):
    move_on(); sys.exit()
path, query = sys.argv[2], sys.argv[sys.argv.index("--jq") + 1]
listing = re.fullmatch(r"repos/o/r/actions/workflows/ci\.yml/runs\?(.*)", path)
jobs = re.fullmatch(r"repos/o/r/actions/runs/(\d+)/attempts/(\d+)/jobs\?per_page=100", path)
kind = "runs" if listing else "jobs"
if world["down"] in (kind, "all"): sys.exit("HTTP 502")
if listing:
    asked = dict(part.split("=") for part in listing[1].split("&"))
    reply = {"workflow_runs": [r for r in world["runs"] if r["head_sha"] == asked.get("head_sha", r["head_sha"])
                               and r["event"] == asked.get("event", r["event"])][:int(asked.get("per_page", 30))]}
elif jobs:
    found = [r["attempts"].get(jobs[2]) for r in world["runs"] if str(r["id"]) == jobs[1]]
    if not found or found[0] is None: sys.exit("HTTP 404")
    reply = {"jobs": found[0]}
    if world["moves"] == "after jobs": move_on()
else:
    sys.exit("HTTP 404: " + path)
sys.exit(subprocess.run(["jq", "-r", query], input=json.dumps(reply), text=True).returncode)
'''


def jobs(swift=None, **changed):
    """Every needed job passed, except those named: rust_core="failure", None for queued, "absent" for not listed."""
    ends = {name: changed.get(name.replace("-", "_"), "success") for name in NEEDED} | {"swift-apple": swift}
    return [dict(name=name, status="completed" if end else "queued", conclusion=end)
            for name, end in ends.items() if end != "absent"]


def run(status, *attempts, number=1, event="push", sha=SHA):
    """A run and the jobs of each of its attempts; the last attempt is the current one. Ids do not follow numbers."""
    return dict(id=1000 - number, run_number=number, run_attempt=len(attempts), event=event, status=status, head_sha=sha,
                created_at="2026-01-01T00:00:00Z", attempts={str(n): a for n, a in enumerate(attempts, 1)})


def world(*items, moves="on sleep", down=None):
    return dict(runs=list(items), moves=moves, down=down)


GOOD, BAD_RUST = jobs(), jobs(rust_core="failure")
CASES = {
    "Swift still queued": ([world(run("in_progress", GOOD))], True),
    "Swift cancelled": ([world(run("completed", jobs(swift="cancelled")))], True),
    "Swift failed": ([world(run("completed", jobs(swift="failure")))], True),
    "a manual run passed": ([world(run("completed", GOOD, event="workflow_dispatch"))], True),
    "Rust failed": ([world(run("in_progress", BAD_RUST))], False),
    "web job skipped": ([world(run("completed", jobs(wasm_and_js="skipped")))], False),
    "home job cancelled": ([world(run("completed", jobs(home_and_relay="cancelled")))], False),
    "the workspace's tests cancelled": ([world(run("completed", jobs(workspace_with_home="cancelled")))], False),
    "a job missing from a finished run": ([world(run("completed", jobs(home_and_relay="absent")))], False),
    "a job not listed yet": ([world(run("in_progress", jobs(home_and_relay="absent"))),
                              world(run("in_progress", GOOD))], True),
    "no jobs listed yet": ([world(run("queued", [])), world(run("in_progress", GOOD))], True),
    "never finishes": ([world(run("in_progress", jobs(rust_core=None, wasm_and_js=None, home_and_relay=None)))], False),
    "CI starts late": ([world(), world(run("in_progress", GOOD))], True),
    "no CI run": ([world()], False),
    "only a pull request's run": ([world(run("completed", GOOD, event="pull_request"))], False),
    "only another commit's run": ([world(run("completed", GOOD, sha="0" * 40))], False),
    "the newer push failed, listed first": ([world(run("completed", BAD_RUST, number=12),
                                                   run("completed", GOOD, number=9))], False),
    "the newer push failed, listed last": ([world(run("completed", GOOD, number=9),
                                                  run("completed", BAD_RUST, number=12))], False),
    "the newer push passed": ([world(run("completed", GOOD, number=12), run("completed", BAD_RUST, number=9))], True),
    "a newer manual run failed": ([world(run("completed", GOOD), run("completed", BAD_RUST, number=2,
                                                                      event="workflow_dispatch"))], False),
    "a newer push failed after a manual run": ([world(run("completed", GOOD, event="workflow_dispatch"),
                                                      run("completed", BAD_RUST, number=2))], False),
    "a re-run passed": ([world(run("completed", BAD_RUST, GOOD))], True),
    "a re-run failed": ([world(run("completed", GOOD, BAD_RUST))], False),
    "a passing re-run starts while its jobs are read": (
        [world(run("completed", BAD_RUST), moves="after jobs"), world(run("in_progress", BAD_RUST, GOOD))], True),
    "a failing run starts while the jobs are read": (
        [world(run("completed", GOOD), moves="after jobs"),
         world(run("completed", GOOD), run("completed", BAD_RUST, number=2))], False),
    "many pull request runs first": ([world(*[run("completed", BAD_RUST, number=n, event="pull_request")
                                              for n in range(2, 130)], run("completed", GOOD))], True),
    "runs unreadable once": ([world(down="runs"), world(run("in_progress", GOOD))], True),
    "jobs unreadable once": ([world(run("in_progress", GOOD), down="jobs"), world(run("in_progress", GOOD))], True),
    "a run is over before its last job says so": (
        [world(run("completed", jobs(home_and_relay=None))), world(run("completed", GOOD))], True),
    "another job's name starts the same, and failed": (
        [world(run("completed", GOOD + [dict(name="rust-core extra", status="completed", conclusion="failure")]))], True),
    "only a job whose name starts the same passed": (
        [world(run("completed", BAD_RUST + [dict(name="rust-core extra", status="completed", conclusion="success")]))],
        False),
    "the API stays down": ([world(down="all")], False),
}

ASK = """
        env:
          GH_TOKEN: ${{ github.token }}
        run: scripts/home-image-gate.sh
"""
WAIT = "      - name: Wait for the Colophon CI jobs that cover the image" + ASK
AGAIN = "      - name: Ask again, since CI may have been re-run after the gate" + ASK

# The build job pushes each architecture by digest, with no tag. Only the manifest job sets tags.
PUSH = "          outputs: type=image,name=${{ env.IMAGE }},push-by-digest=true,name-canonical=true,push=true\n"
OTHER_WRITES = r"tags:|--tag|\s-t\s|imagetools|docker push|buildx build|docker build |push: "


def gate_cases():
    wrong = []
    with tempfile.TemporaryDirectory() as tmp:
        tools = pathlib.Path(tmp) / "bin"
        tools.mkdir()
        for name in ("gh", "sleep"):
            (tools / name).write_text(STAND_IN)
            (tools / name).chmod(0o755)
        started = []
        for number, (name, (worlds, publishes)) in enumerate(CASES.items()):
            case = pathlib.Path(tmp) / str(number)
            case.mkdir()
            (case / "worlds").write_text(json.dumps(worlds))
            (case / "now").write_text("0")
            env = {**os.environ, "PATH": f"{tools}:{os.environ['PATH']}", "CASE": str(case), "GITHUB_REPOSITORY": "o/r",
                   "GITHUB_SHA": SHA, "HOME_IMAGE_GATE_POLLS": "12"}
            gate = os.environ.get("HOME_IMAGE_GATE", str(ROOT / "scripts/home-image-gate.sh"))
            started.append((name, publishes, subprocess.Popen(["bash", gate], env=env, text=True, stdout=subprocess.PIPE,
                                                              stderr=subprocess.STDOUT)))
        for name, publishes, process in started:
            said, _ = process.communicate()
            right = process.returncode == 0 if publishes else process.returncode != 0 and "::error::" in said
            if name == "a job missing from a finished run":
                right = right and "is missing" in said  # refused by the second look, not after 90 minutes
            print("ok " if right else "BAD", name)
            if not right:
                wrong.append(name)
                print(said)
    return wrong


def workflow_obeys():
    """The gate's steps are written exactly as above (no `if`, no `|| true`), and no tag is set before the second."""
    wrong = []
    ci = (ROOT / ".github/workflows/ci.yml").read_text()
    for job in NEEDED:
        found = re.search(rf"^  {job}:\n((?:    .*\n|\n)*)", ci, re.M)
        if not found or re.search(r"^    (name|strategy|uses):", found[1], re.M):
            wrong.append(f"ci.yml has no job that GitHub lists as {job}")
    image = (ROOT / ".github/workflows/home-image.yml").read_text()
    parts = re.split(r"^  ([a-z-]+):$", image.split("\njobs:\n")[1], flags=re.M)[1:]
    part = dict(zip(parts[::2], parts[1::2]))
    gate = "".join(line for line in part["gate"].splitlines(True) if line.strip() and not line.startswith("  #"))
    if not gate.endswith(WAIT):
        wrong.append("the gate job does not end by running the gate")
    build = "".join(line for line in part["build"].splitlines(True) if not line.lstrip().startswith("#"))
    if build.count(PUSH) != 1 or re.search(OTHER_WRITES, build):
        wrong.append("the build job does not push by digest only, with no tag")
    if part["manifest"].count(AGAIN + "      - name: Publish the multi-architecture image\n") != 1 or \
            "imagetools create" in part["manifest"].split(AGAIN)[0]:
        wrong.append("the manifest job does not ask the gate right before it tags")
    for job, needs in (("build", "    needs: gate\n"), ("manifest", "    needs: [gate, build]\n")):
        if needs not in part[job]:
            wrong.append(f"the {job} job does not need the gate")
    for job in ("gate", "build", "manifest"):
        if re.search(r"continue-on-error|always\(\)|!cancelled\(\)|failure\(\)", part[job]):
            wrong.append(f"the {job} job goes on after a failure")
        if job != "gate" and re.search(r"^ +(- )?if:", part[job], re.M):
            wrong.append(f"the {job} job has a condition")
    return wrong


if __name__ == "__main__":
    problems = gate_cases() + workflow_obeys()
    for problem in problems:
        print("FAILED:", problem)
    sys.exit(bool(problems))
