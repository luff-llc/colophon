import wasmInit, * as glue from '../../dist/verify-wasm/colophon_verify_wasm.js';
import { initializeOnce } from '../session/wasm-init.js';
import { CallVerifier as Verifier, type CallVerifierOptions } from '../server/verifier.js';

export * from '../server/verifier.js';
export { keyText, retained, RETENTION_MS } from '../server/replay.js';

/** Load the verifier from a compiled module, bytes, response or URL. Defaults to the URL beside its glue. */
export const init = initializeOnce(source => wasmInit(source === undefined ? undefined : { module_or_path: source }));

export class CallVerifier extends Verifier {
  constructor(options: CallVerifierOptions) {
    super(options, async () => { await init(); return glue; });
  }
}
