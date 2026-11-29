// The canonical bytes of a now-playing anchor, made by the core (the shipped wasm module's machine, whose `update`
// stamps the anchor at the clock it is given). Test worlds that publish anchors on a raw cell use it, so what they
// publish is exactly what a player publishes. Needs `init()` first.
import { glue } from '../src/session/index.js';
import type { NowPlayingAnchor } from '../src/listening/index.js';

export function anchorBytes(a: NowPlayingAnchor): Uint8Array {
  const core = new glue.NowPlayingCore('f'.repeat(64), glue.session_default_policy(),
    new glue.NowPlayingOptions('Encoder', glue.NowPlayingHandoffPolicy.Automatic, false, true), undefined, new Uint8Array(16));
  try {
    core.update(new glue.NowPlayingPlayback(a.episode, a.show, BigInt(a.positionMs), BigInt(a.ratePermille), a.playing), BigInt(a.at));
    const bytes = core.local_anchor();
    if (!bytes) throw new Error('the core kept no anchor');
    return bytes;
  } finally { core.free(); }
}
