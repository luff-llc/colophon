// OpenShell's base policy for the sandbox (`openshell policy get --base`) against the compiled one.
const [basePath, compiledPath] = Bun.argv.slice(2);
const base = Bun.YAML.parse(await Bun.file(basePath).text());
const compiled = JSON.parse(await Bun.file(compiledPath).text());
const sorted = (v: unknown) => JSON.stringify(v, (_k, x) =>
  x && typeof x === "object" && !Array.isArray(x) ? Object.fromEntries(Object.entries(x).sort()) : x);
const diffs: string[] = [];
function walk(a: any, b: any, at: string) {
  if (sorted(a) === sorted(b)) return;
  if (a && b && typeof a === "object" && typeof b === "object" && !Array.isArray(a) && !Array.isArray(b)) {
    for (const k of new Set([...Object.keys(a), ...Object.keys(b)])) walk(a[k], b[k], `${at}.${k}`);
  } else diffs.push(`${at}: openshell ${JSON.stringify(a)} / compiled ${JSON.stringify(b)}`);
}
walk(base, compiled, "policy");
console.log(diffs.length ? `openshell base policy differs from the compiled one:\n${diffs.join("\n")}` : "openshell policy get --base: identical to the compiled policy");
process.exit(diffs.length ? 1 : 0);
