// What a rule for the engine `cedar/4` says, read without Cedar: the part of the language that
// `ruleEngines["cedar/4"]` of the format lists, its limits, and the answer to one question.
//
// "yes", "no", or "unknown" where the engine cannot tell.
import { canonical, isObject } from "../verifier/law.mjs";

export const LIMITS = { sourceBytes: 4096, tokens: 512, depth: 16, settingsBytes: 4096, nameBytes: 1024 };
export const NOT_HERE = ["is", "like", "?", "@"];
const LONG = { least: -(2n ** 63n), most: 2n ** 63n - 1n };
const DAY = 86_400_000n;
const UNITS = { d: DAY, h: 3_600_000n, m: 60_000n, s: 1_000n, ms: 1n };

/** The source is no rule of this engine: there is no answer. */
class NoRule extends Error {}
/** A policy fails while it is asked: the answer is no. */
class Failed extends Error {}
const read = (ok, why) => {
  if (!ok) throw new NoRule(why);
};
const holds = (ok, why) => {
  if (!ok) throw new Failed(why);
};

// ---- values --------------------------------------------------------------------------------------
// A number is a BigInt, a text a string, a truth a boolean. The others are {set}, {record}, {entity: [kind, id]},
// {datetime: ms} and {duration: ms}.
const typeOf = (v) => (typeof v === "object" ? Object.keys(v)[0] : typeof v);
const long = (n) => {
  holds(n >= LONG.least && n <= LONG.most, "past 64 bits");
  return n;
};
function equal(a, b) {
  const type = typeOf(a);
  if (type !== typeOf(b)) return false;
  if (typeof a !== "object") return a === b;
  if (type === "set") return a.set.every((x) => has(b, x)) && b.set.every((x) => has(a, x));
  if (type === "record")
    return a.record.size === b.record.size && [...a.record].every(([name, v]) => b.record.has(name) && equal(v, b.record.get(name)));
  return type === "entity" ? a.entity.every((x, i) => x === b.entity[i]) : a[type] === b[type];
}
const has = ({ set }, x) => set.some((y) => equal(x, y));
const as = (type, v) => {
  holds(typeOf(v) === type, `expected ${type}`);
  return typeof v === "object" ? v[type] : v;
};

function datetime(text) {
  const parts = /^(\d{4})-(\d\d)-(\d\d)(?:T(\d\d):(\d\d):(\d\d)(?:\.(\d{3}))?(?:Z|([+-])(\d\d)(\d\d)))?$/.exec(text);
  holds(parts && !text.endsWith("\n"), "a date");
  const [year, month, day, hour, minute, second, ms, , ahead, more] = parts.slice(1).map((x) => Number(x ?? 0));
  const at = new Date(0);
  at.setUTCFullYear(year, month - 1, day);
  holds(at.getUTCFullYear() === year && at.getUTCMonth() === month - 1 && at.getUTCDate() === day, "a day there is not");
  holds(hour < 24 && minute < 60 && second < 60 && ahead < 24 && more < 60, "a time there is not");
  const offset = (ahead * 60 + more) * 60_000 * (parts[8] === "-" ? -1 : 1);
  return { datetime: BigInt(at.getTime() + ((hour * 60 + minute) * 60 + second) * 1000 + ms - offset) };
}
function duration(text) {
  const parts = /^(-?)(?:(\d+)d)?(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?(?:(\d+)ms)?$/.exec(text);
  holds(parts && /\d/.test(text) && !text.endsWith("\n"), "a length of time");
  const sign = parts[1] === "-" ? -1n : 1n;
  return { duration: long(Object.values(UNITS).reduce((sum, unit, i) =>
    long(sum + long(long(sign * BigInt(parts[i + 2] ?? 0)) * unit)), 0n)) };
}
const floor = (ms) => ms - (((ms % DAY) + DAY) % DAY);

const spans = Object.fromEntries([["toMilliseconds", "ms"], ["toSeconds", "s"], ["toMinutes", "m"], ["toHours", "h"], ["toDays", "d"]]
  .map(([name, unit]) => [name, [1, (v) => as("duration", v) / UNITS[unit]]]));
/** What is called before a bracket, and what after a value, each with how many values it takes in all. */
const CALLS = {
  datetime: [1, (v) => datetime(as("string", v))],
  duration: [1, (v) => duration(as("string", v))],
};
const METHODS = {
  contains: [2, (set, x) => (as("set", set), has(set, x))],
  containsAll: [2, (a, b) => (as("set", a), as("set", b).every((x) => has(a, x)))],
  containsAny: [2, (a, b) => (as("set", a), as("set", b).some((x) => has(a, x)))],
  offset: [2, (at, by) => ({ datetime: long(as("datetime", at) + as("duration", by)) })],
  durationSince: [2, (at, from) => ({ duration: long(as("datetime", at) - as("datetime", from)) })],
  toDate: [1, (at) => ({ datetime: long(floor(as("datetime", at))) })],
  toTime: [1, (at) => ({ duration: as("datetime", at) - floor(as("datetime", at)) })],
  ...spans,
};
export const FUNCTIONS = [...Object.keys(CALLS), ...Object.keys(METHODS)].sort();

// ---- the source ----------------------------------------------------------------------------------
const BLANK = " \t\n\r";
const isPrinted = (c) => c >= "!" && c <= "~";
const BEFORE_BRACKET = ["permit", "forbid", "if", "then", "else", "in"];
const RESERVED = ["true", "false", "if", "then", "else", "in", "is", "like", "has", "__cedar"];
const SIGNS = ["::", "==", "!=", "<=", ">=", "&&", "||", ..."(){}[],;.:<>+-*!"];

/** Its words, texts and signs, within the limits. Each character but those of words and texts counts as one. */
function tokensOf(source) {
  read(Buffer.byteLength(source) <= LIMITS.sourceBytes, "too long");
  const tokens = [];
  let [count, depth] = [0, 0];
  const one = () => read((count += 1) <= LIMITS.tokens, "too many words and signs");
  for (let at = 0; at < source.length; ) {
    const c = source[at];
    if (BLANK.includes(c)) at += 1;
    else if (source.startsWith("//", at)) {
      const [comment] = /^[^\n\r]*/.exec(source.slice(at));
      read([...comment].every((x) => isPrinted(x) || x === " " || x === "\t"), "a character past ASCII");
      at += comment.length;
    } else if (c === '"') {
      const [text] = /^"(?:[^"\\]|\\[^])*"/.exec(source.slice(at)) ?? [];
      read(text, "a text without an end");
      tokens.push({ text: unescaped(text.slice(1, -1)) });
      one();
      at += text.length;
    } else if (/[A-Za-z0-9_]/.test(c)) {
      const [word] = /^\w+/.exec(source.slice(at));
      read(!/^\d/.test(word) || /^\d+$/.test(word), "a word that starts with a digit");
      read(!NOT_HERE.includes(word), "a word that is not here");
      tokens.push(/^\d/.test(word) ? { number: BigInt(word) } : { word });
      one();
      at += word.length;
    } else {
      read(isPrinted(c) && !NOT_HERE.includes(c), "a sign that is not here");
      const sign = SIGNS.find((s) => source.startsWith(s, at));
      read(sign, "a sign that Cedar does not have");
      if ("([{".includes(sign)) read((depth += 1) <= LIMITS.depth, "nested too deep");
      if (")]}".includes(sign)) depth = Math.max(0, depth - 1);
      tokens.push({ sign });
      for (const _ of sign) one();
      at += sign.length;
    }
  }
  return tokens;
}
function unescaped(text) {
  read(!text.includes("\r"), "a carriage return in a text");
  const named = { n: "\n", r: "\r", t: "\t", "\\": "\\", 0: "\0", "'": "'", '"': '"' };
  return text.replace(/\\(?:x([0-7][0-9A-Fa-f])|u\{((?:[0-9A-Fa-f]_*){1,6})\}|([^]))/g, (_, hex, point, name) => {
    if (name !== undefined) {
      read(Object.hasOwn(named, name), "an escape there is not");
      return named[name];
    }
    const code = parseInt((hex ?? point).replaceAll("_", ""), 16);
    read(code < 0xd800 || (code > 0xdfff && code <= 0x10ffff), "a character there is not");
    return String.fromCodePoint(code);
  });
}

/** The policies of a source. Each expression is a function of the question that gives its value. */
function parse(source) {
  const tokens = tokensOf(source);
  let at = 0;
  const is = (sign) => tokens[at]?.sign === sign;
  const isWord = (word) => tokens[at]?.word === word;
  const take = (sign) => is(sign) && Boolean((at += 1));
  const takeWord = (word) => isWord(word) && Boolean((at += 1));
  const expect = (sign) => read(take(sign), `expected ${sign}`);
  const name = () => {
    const { word } = tokens[at] ?? {};
    read(word !== undefined && !RESERVED.includes(word), "a name");
    at += 1;
    return word;
  };
  /** Values with a comma between them, and one more or not after the last. */
  const list = (end, item) => {
    const out = [];
    while (!take(end)) {
      out.push(item());
      if (!take(",")) {
        expect(end);
        break;
      }
    }
    return out;
  };
  /** `A::B::"id"`, after its first name. */
  const entity = (first) => {
    const kind = [first];
    while (take("::")) {
      if (tokens[at]?.text !== undefined) return { entity: [kind.join("::"), tokens[at++].text] };
      kind.push(name());
    }
    return read(false, "a name with its kind");
  };

  const expression = () => {
    if (!takeWord("if")) return or();
    const test = expression();
    read(takeWord("then"), "then");
    const yes = expression();
    read(takeWord("else"), "else");
    const no = expression();
    return (q) => (as("boolean", test(q)) ? yes(q) : no(q));
  };
  const either = (sign, part, stops) => () => {
    let left = part();
    while (take(sign)) {
      const [a, b] = [left, part()];
      left = (q) => (as("boolean", a(q)) === stops ? stops : as("boolean", b(q)));
    }
    return left;
  };
  const relation = () => {
    const left = sum();
    if (takeWord("has")) return hasField(left);
    if (takeWord("in")) {
      const right = sum();
      return (q) => {
        const one = left(q);
        const what = right(q);
        as("entity", one);
        const all = typeOf(what) === "set" ? what.set : [what];
        all.forEach((x) => as("entity", x));
        return all.some((x) => equal(one, x));
      };
    }
    const sign = ["==", "!=", "<=", ">=", "<", ">"].find(take);
    if (!sign) return left;
    const right = sum();
    return (q) => {
      const [a, b] = [left(q), right(q)];
      if (sign === "==" || sign === "!=") return equal(a, b) === (sign === "==");
      const type = typeOf(a);
      holds(["bigint", "datetime", "duration"].includes(type), "no order");
      const [x, y] = [as(type, a), as(type, b)];
      return { "<": x < y, "<=": x <= y, ">": x > y, ">=": x >= y }[sign];
    };
  };
  const hasField = (of) => {
    const names = [];
    if (tokens[at]?.text !== undefined) names.push(tokens[at++].text);
    else do names.push(name()); while (take("."));
    return (q) => {
      let v = of(q);
      return names.every((field) => {
        if (typeOf(v) === "entity") return false;
        const there = as("record", v);
        v = there.get(field);
        return v !== undefined;
      });
    };
  };
  const arithmetic = (signs, part) => () => {
    let left = part();
    for (let sign; (sign = signs.find(take)); ) {
      const [a, b, by] = [left, part(), sign];
      left = (q) => {
        const [x, y] = [as("bigint", a(q)), as("bigint", b(q))];
        return long({ "+": x + y, "-": x - y, "*": x * y }[by]);
      };
    }
    return left;
  };
  const unary = () => {
    const sign = is("!") ? "!" : "-";
    let count = 0;
    while (take(sign)) count += 1;
    read(count <= 4, "too many signs");
    if (sign === "!") {
      const of = member();
      if (count === 0) return of;
      return (q) => as("boolean", of(q)) === (count % 2 === 0);
    }
    if (count > 0 && tokens[at]?.number !== undefined) {
      // The least number has no other way to be written.
      const { number } = tokens[at];
      read(number <= -LONG.least, "a number too large");
      if (tokens[at + 1]?.sign !== "." && tokens[at + 1]?.sign !== "[") {
        at += 1;
        return (q) => Array(count - 1).fill().reduce((n) => long(-n), -number);
      }
    }
    const of = member();
    return (q) => Array(count).fill().reduce((n) => long(-as("bigint", n)), of(q));
  };
  const call = (known, method, args) => {
    read(Object.hasOwn(known, method), "a function that is not here");
    const [takes, run] = known[method];
    // What a set is asked is counted while the source is read, and the rest when it is asked.
    if (args.length !== takes) return (read(!method.startsWith("contains"), "too many values or too few"), () => holds(false, "too many values or too few"));
    return (q) => run(...args.map((a) => a(q)));
  };
  const member = () => {
    let of = primary();
    for (;;) {
      const from = of;
      let field;
      if (take(".")) {
        field = name();
        if (take("(")) {
          of = call(METHODS, field, [from, ...list(")", expression)]);
          continue;
        }
      } else if (take("[")) {
        field = tokens[at++]?.text;
        read(field !== undefined, "a field by its text");
        expect("]");
      } else return of;
      of = (q) => {
        const found = as("record", from(q)).get(field);
        holds(found !== undefined, "no such field");
        return found;
      };
    }
  };
  const primary = () => {
    const token = tokens[at];
    read(token, "a value");
    at += 1;
    if (token.text !== undefined) return () => token.text;
    if (token.number !== undefined) {
      read(token.number <= LONG.most, "a number too large");
      return () => token.number;
    }
    if (token.sign === "(") {
      const inner = expression();
      expect(")");
      return inner;
    }
    if (token.sign === "[") {
      const items = list("]", expression);
      return (q) => ({ set: items.map((x) => x(q)) });
    }
    if (token.sign === "{") {
      const fields = list("}", () => {
        const field = tokens[at]?.text === undefined ? name() : tokens[at++].text;
        expect(":");
        return [field, expression()];
      });
      read(new Set(fields.map(([field]) => field)).size === fields.length, "a field twice");
      return (q) => ({ record: new Map(fields.map(([field, x]) => [field, x(q)])) });
    }
    read(token.word !== undefined, "a value");
    if (token.word === "true" || token.word === "false") return () => token.word === "true";
    read(!RESERVED.includes(token.word), "a word in another's place");
    if (is("::")) {
      const v = entity(token.word);
      return () => v;
    }
    if (take("(")) return call(CALLS, token.word, list(")", expression));
    read(["principal", "action", "resource", "context"].includes(token.word), "a name that means nothing");
    return (q) => q[token.word];
  };
  const product = arithmetic(["*"], unary);
  const sum = arithmetic(["+", "-"], product);
  const and = either("&&", relation, false);
  const or = either("||", and, true);

  /** One of the three of a policy's head. */
  const head = (of) => {
    read(takeWord(of), of);
    const sign = take("==") ? "==" : takeWord("in") ? "in" : undefined;
    if (!sign) return () => true;
    const one = () => entity(name());
    const listed = of === "action" && sign === "in" && take("[");
    const all = listed ? list("]", one) : [one()];
    if (of === "action") read(all.every(({ entity: [kind] }) => kind.split("::").at(-1) === "Action"), "an act");
    return (q) => all.some((x) => equal(x, q[of]));
  };
  const policies = [];
  while (at < tokens.length) {
    const permits = takeWord("permit");
    read(permits || takeWord("forbid"), "permit or forbid");
    expect("(");
    const heads = ["principal", "action", "resource"].map((of, i) => {
      if (i > 0) expect(",");
      return head(of);
    });
    take(",");
    expect(")");
    const conditions = [];
    while (isWord("when") || isWord("unless")) {
      const wanted = tokens[at++].word === "when";
      expect("{");
      const inner = expression();
      expect("}");
      conditions.push((q) => as("boolean", inner(q)) === wanted);
    }
    expect(";");
    policies.push({ permits, applies: (q) => heads.every((h) => h(q)) && conditions.every((c) => c(q)) });
  }
  return policies;
}

// ---- the question --------------------------------------------------------------------------------
/** A setting as a value: no null, and whole numbers of 64 bits. */
function valueOf(v) {
  if (typeof v === "number") {
    read(Number.isSafeInteger(v) && !Object.is(v, -0), "a number that is not whole");
    return BigInt(v);
  }
  read(v !== null, "null");
  if (Array.isArray(v)) return { set: v.map(valueOf) };
  return isObject(v) ? { record: new Map(Object.entries(v).map(([name, x]) => [name, valueOf(x)])) } : v;
}

/** What the rule says: may `act` be done on `account` at this second? */
export function cedar(source, settings, { act, account, at }) {
  try {
    read(isObject(settings) && Buffer.byteLength(canonical(settings)) <= LIMITS.settingsBytes, "settings");
    read([act, account].every((name) => Buffer.byteLength(name) <= LIMITS.nameBytes), "a name too long");
    read(at < 253_402_300_800, "past the year 9999");
    const whose = { entity: ["Account", account] };
    const context = { record: new Map([["act", act], ["now", { datetime: BigInt(at) * 1000n }], ["settings", valueOf(settings)]]) };
    const q = { principal: whose, action: { entity: ["Action", act] }, resource: whose, context };
    // All are asked, for one that fails makes the answer no.
    const applying = parse(source).filter((p) => p.applies(q));
    return applying.some((p) => p.permits) && applying.every((p) => p.permits) ? "yes" : "no";
  } catch (error) {
    if (error instanceof NoRule) return "unknown";
    if (error instanceof Failed) return "no";
    throw error;
  }
}
