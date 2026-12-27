// Smaller parts: grants that let someone hand out records, links by a key that speaks through an
// account, several first entries, and imports that are taken back.
import { controllers, readsAt } from "../verifier/history.mjs";
import { kindAt } from "../verifier/kinds.mjs";
import { Refused } from "../verifier/law.mjs";

/** The acts a grant has to list for its holder to give someone these records. */
const ACTS = { read: ["read"], propose: ["read", "propose"], write: ["read", "propose", "write", "accept"] };
export const recordsUnderAGrant = (records) =>
  records.flatMap(({ namespace, access }) => ACTS[access].map((act) => `${namespace}.${act}`));

/** Every key that `sensitive` or `amend` names, also through the accounts they name. */
export const linkByAccount = (s, world) => [...controllers(s, world)];

/** The history has no start that this reader can choose. */
export class NoStart extends Error {}
/** Of several first entries the one that is valid. Two are two libraries, and nobody can say which is meant. */
export function oneFirstEntry(starts, read) {
  const valid = starts.filter((envelopes) => envelopes.some((e) => {
    try {
      return read(e);
    } catch (error) {
      if (error instanceof Refused) return false;
      throw error;
    }
  }));
  if (valid.length === 1) return valid[0];
  throw new NoStart(valid.length > 1 ? "fork" : "nothing");
}

/** The batches that these requests take back: they count as if they had never been written. */
export function takeBack(requests, batches, documents) {
  /** May who asks write each field that is there, as who made the record if they brought it in? */
  const mayUndo = (request, batch) => batch.plain.payload.children.every((child) => {
    const { member, h, owners } = request;
    if (member.held && !member.held.lets(child, readsAt(member, h.namespace, h.authority))) return false;
    if (child.kind.startsWith("colophon.blob")) return true;
    const document = kindAt(documents, child.kind, h.authority);
    if (!document) return false;
    const isWriter = (who) => who === "any" || who === h.author || (who === "controllers" && owners) ||
      (who === "maker" && batch.h.author === h.author);
    return Object.entries(document.rules?.writers ?? {}).every(([field, writers]) =>
      writers.some(isWriter) || (document.merge !== "replace" && !Object.hasOwn(child.payload, field)));
  });
  return batches.filter((batch) => requests.some((request) => {
    const { sourceLibrary, publications } = request.plain.payload;
    return publications.includes(batch.digest) && batch.plain.payload.evidence.sourceLibrary === sourceLibrary &&
      batch.h.authority <= request.h.authority && batch.h.clock < request.h.clock &&
      ["device", "app"].includes(request.member.kind) && mayUndo(request, batch);
  }));
}
