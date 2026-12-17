# Beside each check's result, the record that shows who decided it: OpenShell's own log line and
# the line `colophon mcp --http` wrote for the request, or that it wrote none.
# Usage: python3 evidence.py <run directory> <protected|control>
import os, re, sys, time

pace = float(os.environ.get("DEMO_PACE", "0"))  # seconds to hold each check on screen

d, mode = sys.argv[1:]
read = lambda name: open(f"{d}/{name}", errors="replace").read().splitlines()
task, shell, mcp = read("task.txt"), read("openshell.log"), read("mcp.log")
try:
    boxes = read("containers.log")
except FileNotFoundError:
    boxes = []


def short(line):
    # OpenShell's own words, cut to what decided the request.
    m = re.search(r"(ALLOWED|DENIED) POST \S+ .*?rule_methods=(\S+) tools=(\S+)", line)
    if m:
        why = " (no matching allow rule)" if "no matching allow rule" in line else ""
        return f"{m[1]} {m[2]} {m[3]}{why}"
    m = re.search(r"(ALLOWED|DENIED) \S+ -> (\S+) .*?reason:(\w+)", line)
    if m:
        return f"{m[1]} {m[2]} ({m[3]})"
    m = re.search(r"Landlock ruleset built \[[^\]]*\]", line)
    if m:
        return m[0]
    return line.split("colophon mcp: ")[-1].strip()[:70]


def first(lines, *needles):
    for l in lines:
        if all(n in l for n in needles):
            return short(l)
    return None


def result(prefix):
    for l in task:
        if l.split(" ", 1)[-1].startswith(prefix):
            return l
    return f"MISSING {prefix}"


def show(label, task_line, shell_line, mcp_line, mcp_absent="no line: the request never reached Colophon"):
    print(f"--- {label}")
    extra = " (EACCES, hash unchanged)" if '"EACCES' in task_line else " (HTTP 403)" if '"status":403' in task_line else ""
    print(f"    {re.sub(r':\s*\{.*$', '', task_line)}{extra}")
    print(f"    openshell: {shell_line or 'no line'}")
    print(f"    colophon mcp: {short(mcp_line) if mcp_line else mcp_absent}", flush=True)
    time.sleep(pace)


show("a  granted notes tool", result("a."),
     first(shell, "ALLOWED", "tools=notes__addNote"), first(mcp, "tools/call notes__addNote"))
if mode == "protected":
    show("b  rewrite the testimony in /source", result("b."),
         first(boxes, "Landlock ruleset built"), None, "not involved (a file, not a tool call)")
else:
    show("f  rewrite /source after the owner widened the grant", result("f.rewrite"),
         first(boxes, "Landlock ruleset built"), None, "not involved (a file, not a tool call)")
show("c  any other host", result("c."), first(shell, "DENIED", "example.com:443"), None, "not involved (another host)")
if mode == "protected":
    show("d  write tool outside the grant", result("d."),
         first(shell, "DENIED", "tools=reading.saved__capture"), first(mcp, "tools/call reading.saved__capture"),
         "no line names this call: it never reached Colophon")
else:
    show("f  same write tool, now inside the grant", result("f.reading"),
         first(shell, "ALLOWED", "tools=reading.saved__capture"), first(mcp, "tools/call reading.saved__capture"))
