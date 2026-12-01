/**
 * JSON shape readers for the domain kits. They check shapes and normalise optional fields; domain policy and
 * validation of writes belong to the core. Every reader throws a `TypeError` for a value of the wrong shape.
 *
 * Optional fields: an absent field, an `undefined` one and an explicit `null` all read as absent and are not
 * written again. The exception is a patch field whose type is nullable (`nullable(...)`), where `null` is a value
 * (clear the field) and is kept.
 */
export type Reader<T> = (input: unknown) => T;
export type ValueOf<R> = R extends Reader<infer T> ? T : never;
export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };

function invalid(expected: string): never { throw new TypeError(`Expected ${expected}`); }

function plainObject(v: object): boolean {
  const prototype = Object.getPrototypeOf(v);
  return prototype === Object.prototype || prototype === null;
}
// Checks what `JSON.stringify` would otherwise change silently: undefined, functions, BigInt, symbols, holes,
// non-finite numbers (written as null), cycles and non-plain objects (Date, Map, class instances).
function checkJson(v: unknown, path: Set<object>): void {
  if (v === null || typeof v === 'string' || typeof v === 'boolean') return;
  if (typeof v === 'number') { if (!Number.isFinite(v)) invalid('finite number'); return; }
  if (typeof v !== 'object') invalid('JSON value');
  if (path.has(v)) invalid('acyclic JSON value');
  path.add(v);
  if (Array.isArray(v)) {
    for (let index = 0; index < v.length; index++) checkJson(v[index], path);
  } else {
    if (!plainObject(v)) invalid('plain JSON object');
    for (const value of Object.values(v)) checkJson(value, path);
  }
  path.delete(v);
}
export const json: Reader<Json> = v => { checkJson(v, new Set()); return v as Json; };
export const string: Reader<string> = v => typeof v === 'string' ? v : invalid('string');
export const number: Reader<number> = v => typeof v === 'number' && Number.isFinite(v) ? v : invalid('finite number');
export const integer: Reader<number> = v => Number.isSafeInteger(v) ? v as number : invalid('integer');
export const boolean: Reader<boolean> = v => typeof v === 'boolean' ? v : invalid('boolean');
export function literals<const T extends string>(...values: T[]): Reader<T> {
  return v => values.includes(v as T) ? v as T : invalid(values.join(' | '));
}
const keepsNull = new WeakSet<Reader<unknown>>();
/** Reads JSON Schema's null type; an optional property can still be omitted. */
export const nullValue: Reader<null> = v => v === null ? null : invalid('null');
keepsNull.add(nullValue);
/** A value that may be `null`. As an optional record field, `null` is kept rather than read as absent. */
export function nullable<T>(read: Reader<T>): Reader<T | null> {
  const reader: Reader<T | null> = v => v === null ? null : read(v);
  keepsNull.add(reader);
  return reader;
}
export function array<T>(read: Reader<T>): Reader<T[]> {
  return v => Array.isArray(v) ? Array.from(v, item => read(item)) : invalid('array');
}
function fields(v: unknown): Record<string, unknown> {
  return v !== null && typeof v === 'object' && !Array.isArray(v) ? v as Record<string, unknown> : invalid('object');
}
export function dictionary<T>(read: Reader<T>): Reader<Record<string, T>> {
  return v => Object.fromEntries(Object.entries(fields(v)).map(([k, x]) => [k, read(x)]));
}
type Shape = Record<string, Reader<unknown>>;
type Properties<S extends Shape> = { [K in keyof S]: ValueOf<S[K]> };
/** Reads an object into a normalised copy. Unknown fields are kept and must be JSON values. */
export function record<R extends Shape, O extends Shape>(required: R, optional: O):
    Reader<Properties<R> & Partial<Properties<O>> & Record<string, unknown>> {
  return v => {
    const obj = fields(v);
    for (const key of Object.keys(required)) if (!Object.hasOwn(obj, key)) invalid(`field ${key}`);
    const entries: [string, unknown][] = [];
    for (const [key, value] of Object.entries(obj)) {
      const mandatory = Object.hasOwn(required, key) ? required[key] : undefined;
      const read = Object.hasOwn(optional, key) ? optional[key] : undefined;
      if (mandatory) {
        entries.push([key, mandatory(value)]);
      } else if (read) {
        if (value === undefined || (value === null && !keepsNull.has(read))) continue;
        entries.push([key, read(value)]);
      } else if (value !== undefined) {
        entries.push([key, json(value)]);
      }
    }
    // fromEntries defines own properties, so a "__proto__" key stays an ordinary field.
    return Object.fromEntries(entries) as Properties<R> & Partial<Properties<O>>;
  };
}
export function union<T extends readonly Reader<unknown>[]>(...choices: T): Reader<ValueOf<T[number]>> {
  return v => {
    for (const read of choices) {
      try { return read(v) as ValueOf<T[number]>; } catch (error) { if (!(error instanceof TypeError)) throw error; }
    }
    return invalid('domain variant');
  };
}
export const foldOrder: Reader<[number, string, string]> = v =>
  Array.isArray(v) && v.length === 3 ? [integer(v[0]), string(v[1]), string(v[2])] : invalid('fold-order triple');
export function page<T>(row: Reader<T>) {
  return record({ rows: array(row), total: integer }, { next: string });
}
/** The expected domain outcomes a query reports instead of a value: the same closed set as Swift's. */
export const DomainQueryFailure = literals('notFound', 'deleted', 'notGranted', 'unavailable', 'invalidArgument',
  'staleCursor', 'contentTooLarge');
export type DomainQueryFailure = ValueOf<typeof DomainQueryFailure>;
export type DomainResult<T> = { revision: string; value: T } | { outcome: DomainQueryFailure };
export function result<T>(text: string, read: Reader<T>): DomainResult<T> {
  const obj = fields(JSON.parse(text));
  const nested = obj.value;
  for (const candidate of [obj, nested]) {
    if (candidate !== null && typeof candidate === 'object' && !Array.isArray(candidate)) {
      const value = candidate as Record<string, unknown>;
      if (value.outcome !== undefined && value.outcome !== null) return { outcome: DomainQueryFailure(value.outcome) };
      if (value.ok === false) return { outcome: DomainQueryFailure(value.reason) };
    }
  }
  if (!Object.hasOwn(obj, 'value')) invalid('value');
  return { revision: string(obj.revision), value: read(obj.value) };
}
/** Reads `payload` before encoding it, so a value the reader refuses never becomes a command. */
export function command<T>(namespace: string, kind: string, read: Reader<T>, payload: T) {
  return { namespace, kind, payloadJson: JSON.stringify(read(payload)) };
}
/** Reads `args` before encoding them, so arguments the reader refuses never become a query. */
export function query<A, T>(namespace: string, name: string, readArgs: Reader<A>, args: A, read: Reader<T>) {
  return { namespace, name, argumentsJson: JSON.stringify(readArgs(args)), decode: (text: string) => result(text, read) };
}

/** The engine outcome for a manifest query whose successful value has the declared result schema. */
export type ModuleQueryResult<T> = { ok: true; value: T } | { ok: false; reason: string; detail?: string };

export interface ModuleQuerySession {
  queryOutcome(namespace: string, name: string, argumentsJson: string): Promise<string>;
}

export function moduleResult<T>(text: string, read: Reader<T>): ModuleQueryResult<T> {
  const obj = fields(JSON.parse(text));
  if (boolean(obj.ok)) {
    if (!Object.hasOwn(obj, 'value')) invalid('value');
    return { ok: true, value: read(obj.value) };
  }
  const reason = string(obj.reason);
  if (Object.hasOwn(obj, 'detail')) return { ok: false, reason, detail: string(obj.detail) };
  return { ok: false, reason };
}

export function moduleQuery<A, T>(namespace: string, name: string, readArgs: Reader<A>, args: A, read: Reader<T>) {
  const argumentsJson = JSON.stringify(readArgs(args));
  const decode = (text: string) => moduleResult(text, read);
  return { namespace, name, argumentsJson, decode,
    execute: async (session: ModuleQuerySession) => decode(await session.queryOutcome(namespace, name, argumentsJson)) };
}
