import { writeFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';

const [database, output, ...extra] = process.argv.slice(2);
if (!database || !output || extra.length) {
  console.error('Usage: node scripts/export-reader.mjs <data.db> <out.json>');
  process.exit(1);
}

function validUrl(value) {
  if (typeof value !== 'string' || !/^https?:\/\/[^/]/.test(value) ||
      /[\p{White_Space}\p{Cc}\\]/u.test(value) || value.split('/')[2].includes('@')) return false;
  return URL.canParse(value);
}

const db = new DatabaseSync(database, { readOnly: true });
let articles;
try {
  db.exec('BEGIN');
  articles = db.prepare(`
    SELECT CAST(id AS TEXT) AS id, url, url_hash, title, author, site_name, published_at, content_md,
           content_html, word_count, estimated_read_min, status, current_page, total_pages,
           ingestion_status, added_at, read_at, updated_at
    FROM articles ORDER BY articles.id
  `).all().filter(article => article.ingestion_status === 'complete' || validUrl(article.url));
  const byId = new Map(articles.map(article => [article.id, Object.assign(article, { notes: [] })]));
  const notes = db.prepare(`
    SELECT CAST(id AS TEXT) AS id, CAST(article_id AS TEXT) AS article_id, page_number, note_md,
           source, created_at, updated_at
    FROM article_notes ORDER BY article_notes.id
  `);
  for (const note of notes.iterate()) byId.get(note.article_id)?.notes.push(note);
  db.exec('COMMIT');
} finally {
  db.close();
}
writeFileSync(output, JSON.stringify({ articles }) + '\n', { flag: 'wx', mode: 0o600 });
