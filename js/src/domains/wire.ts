/** JSON shape decoders. Domain policy and validation of writes belong to the core. */
type Reader<T> = (input: unknown) => T;
export type ValueOf<R> = R extends Reader<infer T> ? T : never;
export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };

function invalid(expected: string): never { throw new TypeError(`Expected ${expected}`); }
export const json: Reader<Json> = v => v as Json;
export const string: Reader<string> = v => typeof v === 'string' ? v : invalid('string');
export const number: Reader<number> = v => typeof v === 'number' ? v : invalid('number');
export const integer: Reader<number> = v => Number.isSafeInteger(v) ? v as number : invalid('integer');
export const boolean: Reader<boolean> = v => typeof v === 'boolean' ? v : invalid('boolean');
export function literals<const T extends string>(...values: T[]): Reader<T> {
  return v => values.includes(v as T) ? v as T : invalid(values.join(' | '));
}
export function nullable<T>(read: Reader<T>): Reader<T | null> {
  return v => v === null ? null : read(v);
}
export function array<T>(read: Reader<T>): Reader<T[]> {
  return v => Array.isArray(v) ? v.map(read) : invalid('array');
}
function fields(v: unknown): Record<string, unknown> {
  return v !== null && typeof v === 'object' && !Array.isArray(v) ? v as Record<string, unknown> : invalid('object');
}
export function dictionary<T>(read: Reader<T>): Reader<Record<string, T>> {
  return v => Object.fromEntries(Object.entries(fields(v)).map(([k, x]) => [k, read(x)]));
}
type Shape = Record<string, Reader<unknown>>;
type Properties<S extends Shape> = { [K in keyof S]: ValueOf<S[K]> };
export function record<R extends Shape, O extends Shape>(required: R, optional: O):
    Reader<Properties<R> & Partial<Properties<O>> & Record<string, unknown>> {
  return v => {
    const obj = fields(v);
    for (const [key, read] of Object.entries(required)) {
      if (!Object.hasOwn(obj, key)) invalid(`field ${key}`);
      read(obj[key]);
    }
    for (const [key, read] of Object.entries(optional)) if (Object.hasOwn(obj, key)) read(obj[key]);
    return obj as Properties<R> & Partial<Properties<O>>;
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
  return record({ rows: array(row), total: integer }, { next: nullable(string) });
}
export type DomainResult<T> = { revision: string; value: T } | { outcome: string };
export function result<T>(text: string, read: Reader<T>): DomainResult<T> {
  const obj = fields(JSON.parse(text));
  const nested = obj.value;
  for (const candidate of [obj, nested]) {
    if (candidate !== null && typeof candidate === 'object') {
      const value = candidate as Record<string, unknown>;
      if (typeof value.outcome === 'string') return { outcome: value.outcome };
      if (value.ok === false) return { outcome: string(value.reason) };
    }
  }
  if (!Object.hasOwn(obj, 'value')) invalid('value');
  return { revision: string(obj.revision), value: read(obj.value) };
}
export function command<T>(namespace: string, kind: string, payload: T) {
  return { namespace, kind, payloadJson: JSON.stringify(payload) };
}
export function query<T>(namespace: string, name: string, args: unknown, read: Reader<T>) {
  return { namespace, name, argumentsJson: JSON.stringify(args), decode: (text: string) => result(text, read) };
}
