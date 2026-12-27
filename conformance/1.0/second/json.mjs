// Canonical JSON with the numbers of §2.1 kept as they are written: a whole number is a BigInt and
// any other a double, so that 1 and 1.0 stay two values. The verifier needs none of this: what it
// reads has whole numbers only.
import { need } from "../verifier/law.mjs";

const NESTING = 64;
const inOrder = (a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b));

/** §2.1: the shortest decimal that gives the double back, as Ryū writes it. */
export function writeDouble(n) {
  const sign = n < 0 || Object.is(n, -0) ? "-" : "";
  if (n === 0) return `${sign}0.0`;
  const [, whole, part = "", e] = /^(\d)(?:\.(\d+))?e([+-]\d+)$/.exec(Math.abs(n).toExponential());
  const digits = whole + part;
  const point = Number(e) + 1; // digits before the decimal point
  if (point > 0 && point <= 16)
    return sign + (digits.length <= point ? `${digits.padEnd(point, "0")}.0` : `${digits.slice(0, point)}.${digits.slice(point)}`);
  if (point > -5 && point <= 0) return `${sign}0.${"0".repeat(-point)}${digits}`;
  return `${sign}${whole}${part ? `.${part}` : ""}e${point - 1}`;
}

/** The one spelling of a value that `canonicalJson` read. */
export function write(v) {
  if (typeof v === "bigint") return String(v);
  if (typeof v === "number") return writeDouble(v);
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(write).join(",")}]`;
  return `{${Object.keys(v).sort(inOrder).map((k) => `${JSON.stringify(k)}:${write(v[k])}`).join(",")}}`;
}

/** The value of canonical JSON bytes. Any other spelling is refused: a space, another order, a name
 *  twice, half of a surrogate pair, a number written another way. */
export function canonicalJson(raw) {
  let text;
  try {
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(raw);
    JSON.parse(text);
  } catch {
    need(false, "not JSON");
  }
  const tokens = text.match(/"(?:[^"\\]|\\.)*"|-?\d[\d.eE+-]*|true|false|null|[{}[\]:,]/g);
  let at = 0;
  // JSON.parse has seen that it is JSON, so only what each token is worth is left to say.
  const value = (depth) => {
    const token = tokens[at++];
    if (token === "{" || token === "[") {
      need(depth < NESTING, "nested too deep");
      const [made, end] = token === "[" ? [[], "]"] : [Object.create(null), "}"];
      while (tokens[at] !== end) {
        if (tokens[at] === ",") at++;
        if (token === "[") made.push(value(depth + 1));
        else {
          const name = JSON.parse(tokens[at]);
          at += 2;
          made[name] = value(depth + 1);
        }
      }
      at++;
      return made;
    }
    if (token[0] === '"') return ((t) => need(t.isWellFormed(), "half a pair") ?? t)(JSON.parse(token));
    if (!/^[-\d]/.test(token)) return JSON.parse(token);
    if (/^-?\d+$/.test(token)) {
      const whole = BigInt(token);
      if (whole >= -(2n ** 63n) && whole < 2n ** 64n) return whole;
    }
    need(Number.isFinite(Number(token)), "a number too large");
    return Number(token);
  };
  const read = value(0);
  need(Buffer.from(write(read)).equals(raw), "another spelling");
  return read;
}
