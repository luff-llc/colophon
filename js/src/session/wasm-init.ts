export type WasmSource = URL | string | Response | BufferSource | WebAssembly.Module;

/** Concurrent callers share the same initialization. A failed load can be retried. */
export function initializeOnce(load: (source?: WasmSource) => Promise<unknown>): (source?: WasmSource) => Promise<void> {
  let initialization: Promise<void> | undefined;
  return source => initialization ??= load(source).then(() => {}, error => {
    initialization = undefined;
    throw error;
  });
}
