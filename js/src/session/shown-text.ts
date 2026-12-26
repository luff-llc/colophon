/**
 * Text that a suggester wrote, for a line people read, by the core's own rule for a name that is shown
 * (`account_shown_name`). That rule gives at most 60 characters, so longer text goes through it a word at a time.
 */
import { glue } from './wasm.js';

const BLANK = '(no name)';
/** `exact`: every character of it shows as it was written, but for the space between words and the shape of its double quotes. @internal */
export function shownText(value: string): { text: string; exact: boolean } {
  let exact = true;
  const words = value.split(/\s+/u).filter(Boolean).map(word => {
    const characters = [...word];
    let shown = '';
    for (let at = 0; at < characters.length; at += 60) {
      const piece = characters.slice(at, at + 60).join(''), line = glue.account_shown_name(piece);
      // The rule's own words for a piece that shows nothing: no word has a space in it.
      if (line === BLANK) { exact = false; continue; }
      if (line.includes(' ') || line.length !== piece.length) exact = false;
      shown += line;
    }
    return shown;
  });
  return { text: words.filter(Boolean).join(' '), exact };
}
