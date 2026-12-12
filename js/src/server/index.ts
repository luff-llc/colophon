import { glue, init } from '../session/wasm.js';
import { CallVerifier as Verifier, type CallVerifierOptions } from './verifier.js';

export * from './verifier.js';
export { FileReplayStore, type FileReplayOptions } from './file-replay.js';

export class CallVerifier extends Verifier {
  constructor(options: CallVerifierOptions) {
    super(options, async () => { await init(); return glue; });
  }
}
