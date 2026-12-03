import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { putBlob, type ColophonSession, type WriteReceipt } from '../session/index.js';
import { CliError } from './args.js';
import { errorInfo } from './members.js';
import { read, write } from './records.js';

export const savedNamespace = 'reading.saved';

type Fields = Record<string, unknown>;
export interface SavedRow {
  id: string; title: string; creator: string | null; url: string | null;
  consumption: string | null; retention: string; noteCount: number;
}
interface SavedDetail {
  outcome?: string;
  item?: Fields;
  selectedSource?: string | null;
  heads?: { source: string | null };
}
interface BlobDescriptor { digest: string; size: number; mediaType: string }

export async function savedQuery<T>(session: ColophonSession, name: string, args: Fields = {}): Promise<T> {
  const { value } = JSON.parse(await read(session, savedNamespace, name, JSON.stringify(args))) as
    { value: T & { outcome?: string } };
  if (value.outcome && !['notFound', 'deleted'].includes(value.outcome)) {
    throw new CliError(value.outcome, 'The saved library query could not be completed.');
  }
  return value;
}

const encoder = new TextEncoder();
const sha256 = (data: Uint8Array) => createHash('sha256').update(data).digest('hex');
const object = (value: unknown): value is Fields => value !== null && typeof value === 'object' && !Array.isArray(value);

function sourceId(value: unknown): string {
  const id = Number.isSafeInteger(value) ? String(value) : value;
  if (typeof id !== 'string' || !id.length || /\p{Cc}/u.test(id) || encoder.encode(id).length > 1000) {
    throw new CliError('invalidId', 'Expected a valid Reader ID.');
  }
  return id;
}

function validUrl(value: unknown): value is string {
  return typeof value === 'string' && /^https?:\/\/[^/]/.test(value) &&
    !/[\p{White_Space}\p{Cc}\\]/u.test(value) && !value.split('/')[2]!.includes('@') && URL.canParse(value);
}

function instant(value: unknown): string | undefined {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || Math.abs(value) > 8.64e15) return;
  const date = new Date(value).toISOString();
  if (/^(?!0000)\d{4}-/.test(date)) return date;
}

function bounded(value: unknown, field: string, max: number): string | undefined {
  if (value == null || value === '') return;
  if (typeof value !== 'string') throw new CliError('invalidField', `Invalid ${field}.`);
  if (encoder.encode(value).length > max) throw new CliError(`${field}TooLarge`, `${field} exceeds ${max} bytes.`);
  return value;
}

function blob(data: Uint8Array, mediaType: string, max: number, code: string): BlobDescriptor {
  if (data.length > max) throw new CliError(code, `The source blob exceeds ${max} bytes.`);
  return { digest: sha256(data), size: data.length, mediaType };
}

const statuses: Record<string, Fields> = {
  unread: { consumption: 'notStarted' },
  reading: { consumption: 'inProgress' },
  finished: { consumption: 'completed' },
  archived: { retention: 'released' },
};

export async function importSaved(session: ColophonSession, path: string, dryRun: boolean) {
  let input: unknown;
  try { input = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(readFileSync(path))); }
  catch { throw new CliError('invalidArguments', 'Could not read the Reader export as JSON.'); }
  if (!object(input) || !Array.isArray(input.articles)) {
    throw new CliError('invalidArguments', 'Expected an object with an articles array.');
  }
  const denial = await session.writeDenial(savedNamespace);
  if (denial) throw new CliError(`denied:${denial.reasonRaw ?? 'notGranted'}`, denial.detail);

  const summary = { dryRun, imported: 0, unchanged: 0, skipped: Object.create(null) as Record<string, number>,
    notes: { imported: 0, unchanged: 0, skipped: Object.create(null) as Record<string, number> } };
  let wrote = false;

  function skipped(counts: Record<string, number>, error: unknown) {
    const { code } = errorInfo(error);
    counts[code] = (counts[code] ?? 0) + 1;
  }

  function saved(receipt: WriteReceipt) {
    if (receipt.kind !== 'saved') throw new CliError('notSaved', 'The record write did not complete.');
    wrote = true;
  }

  async function save(kind: string, payload: Fields) {
    const encoded = JSON.stringify(payload);
    if (encoder.encode(encoded).length > 1024 * 1024) {
      throw new CliError('commandTooLarge', 'The saved record exceeds 1 MiB.');
    }
    if (!dryRun) saved(await write(session, savedNamespace, kind, encoded));
  }

  async function store(data: Uint8Array, descriptor: BlobDescriptor, reference: string) {
    if (dryRun) return descriptor;
    const { receipt, digest, size, mediaType } = await putBlob(session, data, {
      namespace: savedNamespace, reference, mediaType: descriptor.mediaType,
    });
    saved(receipt);
    return { digest, size, mediaType };
  }

  const seen = new Set<string>();
  const seenNotes = new Set<string>();
  for (const row of input.articles) {
    try {
      if (!object(row) || !Array.isArray(row.notes)) throw new CliError('invalidArticle', 'Expected an article with a notes array.');
      const documentID = sourceId(row.id);
      const id = `reader:${documentID}`;
      if (seen.has(id)) throw new CliError('duplicateId', 'Duplicate article ID in the export.');
      seen.add(id);

      const title = bounded(row.title, 'title', 16_384);
      const url = validUrl(row.url) ? bounded(row.url, 'url', 8192) : undefined;
      if (!title && !url) throw new CliError('missingTitleAndUrl', 'An article needs a title or a valid URL.');
      const creator = bounded(row.author, 'author', 1024);
      const status = typeof row.status === 'string' && Object.hasOwn(statuses, row.status) ? statuses[row.status] : undefined;
      if (!status) throw new CliError('invalidStatus', 'Unknown Reader article status.');

      const { notes, content_html, content_md, ...article } = row;
      const html = typeof content_html === 'string' ? content_html : '';
      const markdown = typeof content_md === 'string' ? content_md : '';
      const originalData = encoder.encode(html || markdown);
      const original = originalData.length
        ? blob(originalData, html ? 'text/html' : 'text/plain', 128_000_000, 'articleBodyTooLarge') : undefined;
      // The blob keeps Reader's source fields verbatim, including Markdown when HTML is the original.
      const metadataData = encoder.encode(JSON.stringify(html && markdown ? { ...article, content_md: markdown } : article));
      const metadata = blob(metadataData, 'application/json', original ? 16 * 1024 * 1024 : 128_000_000, 'articleMetadataTooLarge');
      const source = original
        ? sha256(encoder.encode(JSON.stringify(['colophon/reading.saved/source/1', original.digest, metadata.digest])))
        : `reader-metadata:${documentID}`;
      const sourceName = original ? undefined : bounded(row.site_name, 'siteName', 1024);

      let detail = await savedQuery<SavedDetail>(session, 'item', { id, includeDeleted: true });
      if (detail.item?.deleted === true) throw new CliError('deleted', 'The saved item was deleted.');
      let changed = false;
      if (!detail.item) {
        await save('capture', { id, title, url, ...status });
        changed = true;
        if (!dryRun) detail = await savedQuery<SavedDetail>(session, 'item', { id });
      }
      if (creator !== undefined && detail.item?.creator === undefined) {
        await save('editMetadata', { id, creator });
        changed = true;
      }

      const { rows: sources } = await savedQuery<{ rows?: Fields[] }>(session, 'sources', { item: id, kind: 'versions', source });
      if (!sources?.length) {
        const captureTime = typeof detail.item?.added === 'string' ? detail.item.added : new Date().toISOString();
        const capturedAt = instant(row.added_at) ?? captureTime;
        if (original) {
          const manifest = { id: source, original: await store(originalData, original, `${id}:original`),
            metadata: await store(metadataData, metadata, `${id}:metadata`), mediaType: original.mediaType,
            origin: { kind: 'reader', documentID }, capturedAt, extractionVersion: 1, coverage: 'readerExport' };
          await save('retainSource', { id: source, item: id, manifest,
            ...(detail.selectedSource == null && { select: true, expect: detail.heads?.source ?? null }) });
        } else {
          const raw = await store(metadataData, metadata, `${id}:metadata`);
          await save('retainSourceMetadata', { id: source, item: id, kind: 'readerMetadata', raw, value: {
            version: 1, provenance: { version: 1, documentID, sourceRecordDigest: raw.digest, rawExport: raw,
              sourceSavedAt: instant(row.added_at), importedAt: captureTime },
            values: { title: title ?? url, author: creator ?? '', summary: '', sourceName: sourceName ?? '', url, tags: [],
              published: instant(row.published_at), lastOpened: instant(row.read_at) },
          } });
        }
        changed = true;
      }

      for (const note of notes) {
        try {
          if (!object(note) || typeof note.note_md !== 'string') throw new CliError('invalidNote', 'Expected a Reader note.');
          const thread = `reader-note:${sourceId(note.id)}`;
          if (seenNotes.has(thread)) throw new CliError('duplicateId', 'Duplicate note ID in the export.');
          seenNotes.add(thread);
          const annotation = await savedQuery<{ outcome?: string }>(session, 'annotation', { thread });
          if (annotation.outcome !== 'notFound') { summary.notes.unchanged++; continue; }
          const text = bounded(note.note_md, 'note', 262_144) ?? '';
          const anchor = Number.isSafeInteger(note.page_number)
            ? { kind: 'unresolved', quote: '', location: String(note.page_number), reason: 'Reader page number' }
            : { kind: 'item' };
          await save('reviseAnnotation', { id: thread, thread, item: id, source, parents: [], action: 'create', anchor, text });
          summary.notes.imported++;
        } catch (error) { skipped(summary.notes.skipped, error); }
      }
      if (changed) summary.imported++;
      else summary.unchanged++;
    } catch (error) { skipped(summary.skipped, error); }
  }
  return { summary, wrote };
}
