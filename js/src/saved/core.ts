import { glue, init } from '../session/wasm.js';
import type { RetainImages, RetainSource } from './index.js';

type Manifest = RetainSource['manifest'];
type Candidate = RetainImages['assets'][number]['candidate'];

export async function sourceId(manifest: Pick<Manifest, 'metadata' | 'original'>): Promise<string> {
  await init();
  return glue.saved_source_id(JSON.stringify(manifest));
}

export async function imageCandidateId(candidate: Pick<Candidate, 'itemID' | 'source' | 'index' | 'sourceURL'>): Promise<string> {
  await init();
  return glue.saved_image_candidate_id(JSON.stringify(candidate));
}

/** Checks the manifest schema and content-derived identity. The host checks plaintext bytes. */
export async function verifySourceManifest(manifest: Manifest): Promise<void> {
  await init();
  glue.saved_verify_source_manifest(JSON.stringify(manifest));
}
