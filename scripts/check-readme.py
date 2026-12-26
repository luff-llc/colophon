#!/usr/bin/env python3
"""Fails when README.md no longer says what the source says.

It works out from the source the version main builds as, the state of the 1.0 format, how many cases there are, the
tools a build needs, the crates and the Apple products, and looks for each in README.md. Every link and every path in
README.md and docs/known-issues.md must exist. A failure says what the README should say.

    python3 scripts/check-readme.py              # check
    python3 scripts/check-readme.py --self-test  # each check goes red on a README that is stale in its way
"""
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
PAGES = ["README.md", "docs/known-issues.md"]


def read(path):
    return (ROOT / path).read_text(encoding="utf-8")


def found(pattern, path, flags=re.M):
    match = re.search(pattern, read(path), flags)
    if not match:
        sys.exit(f"check-readme: {path} no longer has what {pattern!r} looks for; change scripts/check-readme.py with it")
    return match.group(1)


def cases(path):
    return len(json.loads(read(path))["cases"])


def sentences():
    """What README.md must say, each with where it comes from. Line breaks don't matter."""
    listed = json.loads(read("conformance/1.0/format.json"))
    state = {"candidate": "a candidate and not frozen yet", "frozen": "frozen"}[listed["state"]]
    # A law case is a file of its own, as the second reader counts them. The others are lists.
    law = len(list((ROOT / "conformance/1.0/law").glob("*.json")))
    imports = sum(cases(p.relative_to(ROOT)) for p in (ROOT / "conformance/1.0/import").glob("*.json"))
    founding = cases("conformance/1.0/founding/genesis.json")
    replayed = found(r"(\d+) in scope, \d+ pass, 0 fail", "conformance/0.5/README.md")
    rust = found(r"dtolnay/rust-toolchain@([\d.]+)", ".github/workflows/ci.yml")
    node = found(r'"node": ">=(\d+)"', "js/package.json")
    bindgen = found(r'^wasm-bindgen = \{ version = "=([\d.]+)"', "Cargo.toml")
    ndk = found(r"ndk/(\d[\d.]+)", "scripts/build-android.sh")
    version = found(r'^\[workspace\.package\]\s*\nversion = "([^"]+)"', "Cargo.toml")
    yield f"Main builds as {version}.", "Cargo.toml"
    yield f"The format of a library is {listed['format']}, {state}.", "conformance/1.0/format.json"
    yield f"{law} law cases, {imports} imports, {founding} first entries", "conformance/1.0"
    yield f"{replayed} cases, still replayed", "conformance/0.5/README.md"
    yield f"Rust {rust}, Bun, Node {node} with npm, wasm-bindgen CLI {bindgen};", "ci.yml, js/package.json, Cargo.toml"
    yield f"NDK `{ndk}`", "scripts/build-android.sh"
    products = re.findall(r'\.library\(\s*name: "(\w+)"', read("Package.swift"))
    if not products:
        sys.exit("check-readme: Package.swift no longer lists products as this script reads them; change it")
    for product in products:
        yield f"`{product}`", "Package.swift"


def expand(path):
    """`a/{b,c}` as a/b and a/c."""
    match = re.search(r"\{([^}]*)\}", path)
    if not match:
        return [path]
    return [path[:match.start()] + part + path[match.end():] for part in match.group(1).split(",")]


def paths(page, text):
    """Each repository path a page links to or names, as written and from the root."""
    here = (ROOT / page).parent
    for target in re.findall(r"\]\(([^)\s]+)\)", text):
        if not re.match(r"[a-z]+:", target):
            yield target, (here / target.split("#")[0] if target.split("#")[0] else ROOT / page)
    top = {p.name for p in ROOT.iterdir() if p.is_dir()} - {"target"}
    for code in re.findall(r"`([^`\n]+)`", text) + re.findall(r"^bash (\S+)", text, re.M):
        for one in expand(code):
            built = one.startswith("sdk/apple/ColophonFFI.xcframework")
            if re.fullmatch(r"[\w./-]+", one) and "/" in one and one.split("/")[0] in top and not built:
                yield one, ROOT / one


def anchors(text):
    """The names GitHub gives a page's headings, and the ones it sets itself."""
    text = re.sub(r"^```.*?^```", "", text, flags=re.M | re.S)
    given = set(re.findall(r'<a (?:id|name)="([^"]+)"', text))
    seen = {}
    for heading in re.findall(r"^#+ +(.+?) *$", text, re.M):
        plain = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", heading).lower()
        name = re.sub(r"[^\w\- ]", "", plain).replace(" ", "-")
        given.add(f"{name}-{seen[name]}" if name in seen else name)
        seen[name] = seen.get(name, 0) + 1
    return given


def problems(pages):
    flat = " ".join(pages["README.md"].split())
    for sentence, source in sentences():
        if sentence not in flat:
            yield f"README.md should say: {sentence}  (from {source})"
    layout = pages["README.md"].partition("### Layout")[2].partition("\n## ")[0]
    named = {one for code in re.findall(r"`([^`]+)`", layout) for one in expand(code)}
    for crate in sorted(p.parent.name for p in (ROOT / "crates").glob("*/Cargo.toml")):
        if f"crates/{crate}" not in named:
            yield f"README.md's Layout should name crates/{crate}"
    for page, text in pages.items():
        for written, path in paths(page, text):
            if not path.exists():
                yield f"{page} names {written}, which does not exist"
            elif "#" in written and path.suffix == ".md":
                if written.split("#")[1] not in anchors(path.read_text(encoding="utf-8")):
                    yield f"{page} links to {written}, and no heading there has that name"


def self_test(pages):
    """Makes the README stale one way at a time. Each must be noticed."""
    readme = pages["README.md"]
    stale = [re.sub(r"\s+".join(map(re.escape, s.split())), "", readme) for s, _ in sentences()]
    stale.append(readme.replace("`crates/colophon-translate`", "`crates/`"))
    stale.append(readme + "\n[gone](docs/no-such-page.md)\n")
    stale.append(readme + "\n[gone](docs/known-issues.md#no-such-heading)\n")
    stale.append(readme + "\n`scripts/no-such-script.sh`\n")
    missed = [i for i, text in enumerate(stale) if text == readme or not list(problems({**pages, "README.md": text}))]
    if missed:
        sys.exit(f"check-readme: self-test: not noticed: {missed}")
    print(f"check-readme: self-test: {len(stale)} stale pages noticed")


pages = {page: read(page) for page in PAGES}
wrong = list(problems(pages))
for line in wrong:
    print(f"check-readme: {line}", file=sys.stderr)
if wrong:
    sys.exit(1)
if sys.argv[1:] == ["--self-test"]:
    self_test(pages)
print("check-readme: README.md says what the source says")
