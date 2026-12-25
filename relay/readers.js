// Who follows a library (`colophon_core::v05::readers`): how far each key and app has read, by its
// own calls. I/O only. What a call says, how the rows change, their cap and who may list them are
// the home module's; this file keeps the rows in `readers.json` beside the slot's other files.

/** How long a row whose only news is the time of its last call waits to be written. */
const LAZY_MS = 5 * 60_000;

export class Readers {
  /** @param {import('./home.js').HomeSlot} home */
  constructor(home) {
    this.home = home;
    this.since = null; // when this home began keeping them
    this.rows = [];
    this.changed = false; // something here is not on disk
    this.due = false; // and must not wait
    this.savedAt = 0;
    this.saving = null;
  }

  /** What was kept. The list is a convenience: a missing or damaged one never stops a home from
   * opening. It then begins again, and `since` says so. */
  async open() {
    let held = null;
    try { held = await this.home.readOptionalJson('readers.json'); }
    catch (error) { this.home.note('readers', `readers.json cannot be read, the list begins again: ${error.message}`); }
    const whole = Number.isSafeInteger(held?.since) && Array.isArray(held.readers)
      && held.readers.every((r) => typeof r?.signer === 'string' && Number.isSafeInteger(r.seq) && Number.isSafeInteger(r.at));
    this.since = whole ? held.since : this.home.clock();
    this.rows = whole ? held.readers : [];
  }

  row(signer, app) { return this.rows.find((r) => r.signer === signer && r.app === app); }

  /** Note an accepted call (`access`'s answer; without `head` there is nothing to note). Never fails
   * the call and never waits for the disk. */
  note({ reader, head }) {
    if (!reader || head === undefined) return;
    try {
      const before = this.row(reader.signer, reader.app);
      this.rows = this.home.wasm.call({ op: 'note_reader', readers: this.rows, reader, head }).readers;
      const after = this.row(reader.signer, reader.app);
      const news = !before || ['seq', 'version', 'reads', 'behindSince'].some((k) => before[k] !== after?.[k]);
      this.touch(news);
    } catch (error) { this.home.note('readers', `a reader could not be noted: ${error.message}`); }
  }

  /** Connections that are open and answering count as seen, `[{signer, app, at}]`. Only for one
   * that has read all there is: an open connection alone doesn't show that a reader behind tried. */
  seen(open) {
    const head = this.home.lastHead?.seq ?? Infinity;
    let any = false;
    for (const { signer, app, at } of open) {
      const row = this.row(signer, app);
      if (!row || row.at >= at || row.seq < head || row.behindSince !== undefined) continue;
      row.at = at;
      any = true;
    }
    if (any) this.touch(false);
  }

  touch(news) {
    this.changed = true;
    if (news || Math.abs(this.home.clock() - this.savedAt) >= LAZY_MS) this.due = true;
    this.save();
  }

  /** One write at a time; what changes during one that must not wait goes with the next. */
  save() {
    if (this.due && !this.home.slot.released) this.saving ??= this.write();
    return this.saving;
  }

  async write() {
    try {
      while (this.due && !this.home.slot.released) {
        this.due = false;
        this.changed = false;
        this.savedAt = this.home.clock();
        await this.home.writeJson('readers.json', this.list());
        this.home.note('readers', '');
      }
    } catch (error) {
      this.changed = true; // tried again with the next news, or after LAZY_MS
      this.home.note('readers', `readers.json could not be saved: ${error.message}`);
    } finally { this.saving = null; }
  }

  /** At shutdown and before the slot's directory goes: nothing is being written after this. */
  async flush() {
    if (this.changed) this.due = true;
    await this.save();
  }

  /** The answer to `GET /readers`. */
  list() { return { since: this.since, readers: this.rows }; }
}
