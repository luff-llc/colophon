#!/usr/bin/env python3
"""Fails when a public protocol's extension adds a member the protocol does not require.

A screen that holds `any SomeProtocol` reaches an extension-only member through static dispatch, so it always gets the
extension's answer, never the conforming type's: `LibraryFlow.libraryAddress` (Dec 5) and `canUseAnotherLibrary` /
`useLibrary(address:)` (Dec 6) each hid a screen in every app that way while tests on the concrete type passed.

Scans swift/Sources. For every `public protocol P` and every `extension P` / `public extension P` in the same module,
each `var` / `func` the extension declares must also be declared in the protocol, unless its line (or the line above)
carries `// extension-only:` with a reason, for a helper that is meant to be the same for every conformer.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent / "swift" / "Sources"
MEMBER = re.compile(r"^\s*(?:public\s+|package\s+|internal\s+)?(?:static\s+)?(?:nonisolated\s+)?(?:@\w+\s+)*"
                    r"(?:(var)\s+(\w+)|(func)\s+(\w+)\s*(?:<[^>]*>)?\s*\(([^)]*)\))")


def blocks(text, header):
    """Yields (start line, body lines) for each top-level block whose opening line matches `header`."""
    lines = text.split("\n")
    i = 0
    while i < len(lines):
        if header.match(lines[i]):
            depth, body, start = 0, [], i
            j = i
            while j < len(lines):
                depth += lines[j].count("{") - lines[j].count("}")
                body.append(lines[j])
                if depth <= 0 and "{" in "".join(body):
                    break
                j += 1
            yield start, body
            i = j + 1
        else:
            i += 1


def signature(match):
    if match.group(1):
        return f"var {match.group(2)}"
    labels = []
    for param in match.group(5).split(","):
        param = param.strip()
        if not param:
            continue
        labels.append(param.split(":")[0].split()[0] + ":")
    return f"func {match.group(4)}({''.join(labels)})"


def members(body, depth_one_only=True):
    out = []
    depth = 0
    for index, line in enumerate(body):
        if depth == 1:
            match = MEMBER.match(line)
            if match:
                out.append((signature(match), line, body[index - 1] if index else ""))
        depth += line.count("{") - line.count("}")
    return out


def main():
    failures = []
    for module in sorted(p for p in ROOT.iterdir() if p.is_dir()):
        texts = {path: path.read_text() for path in module.rglob("*.swift")}
        protocols = {}
        for path, text in texts.items():
            for match in re.finditer(r"^\s*(?:@\w+\s+)*public\s+protocol\s+(\w+)", text, re.M):
                name = match.group(1)
                header = re.compile(rf"^\s*(?:@\w+\s+)*public\s+protocol\s+{name}\b")
                for _, body in blocks(text, header):
                    protocols[name] = {sig for sig, _, _ in members(body)}
        for path, text in texts.items():
            for name, required in protocols.items():
                header = re.compile(rf"^\s*(?:public\s+)?extension\s+{name}\s*(?:where\b.*)?\{{")
                for start, body in blocks(text, header):
                    for sig, line, above in members(body):
                        if sig in required or "extension-only:" in line or "extension-only:" in above:
                            continue
                        failures.append(f"{path.relative_to(ROOT.parent.parent)}: extension {name} adds `{sig}`, "
                                        f"which {name} does not require (screens holding `any {name}` never reach "
                                        "the conformer's version). Declare it in the protocol, or mark it "
                                        "`// extension-only: <reason>`.")
    for failure in failures:
        print(failure, file=sys.stderr)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
