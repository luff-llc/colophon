/**
 * A library address as people copy it: `<library ID> <home>`, the line an app's Library page shows and the CLI prints.
 * The same rule as Swift's `DeviceLibraryFlow.parseAddress` and the CLI: a home given as its origin (`https://host`)
 * names the library's place there by its ID, `https://host/v1/libraries/<library ID>`; a home with any other path is
 * taken exactly as given.
 */
export interface LibraryAddress {
  /** The library's ID: 64 lowercase hex. */
  libraryId: string;
  /** The library's place on its home, the endpoint a session is given. */
  home: string;
}

const libraryPlace = (libraryId: string) => `/v1/libraries/${libraryId}`;

/** `<library ID> <https home>` (any whitespace between), or undefined when the text is not one. */
export function parseAddress(text: string): LibraryAddress | undefined {
  const parts = text.trim().split(/\s+/);
  if (parts.length !== 2) return undefined;
  const [id, place] = parts as [string, string];
  if (!/^[0-9a-fA-F]{64}$/.test(id) || /[?#\\]/.test(place)) return undefined;
  let url: URL;
  try { url = new URL(place); } catch { return undefined; }
  if (url.protocol !== 'https:' || !url.hostname || url.username || url.password) return undefined;
  const libraryId = id.toLowerCase();
  if (url.pathname !== '' && url.pathname !== '/') return { libraryId, home: place };
  return { libraryId, home: url.origin + libraryPlace(libraryId) };
}

/** A home the person typed for a library they already named: a home's origin, or a whole library address. */
export function parseHome(text: string, libraryId: string): LibraryAddress | undefined {
  return parseAddress(text) ?? parseAddress(`${libraryId} ${text}`);
}

/** The address another device or app takes: the home's origin when the library's place there is named by its ID. */
export function libraryAddress(libraryId: string, home: string): string {
  const place = home.replace(/\/+$/, '');
  try {
    const url = new URL(place);
    if (url.pathname.replace(/^\/+|\/+$/g, '') === libraryPlace(libraryId).slice(1)) return `${libraryId} ${url.origin}`;
  } catch { /* Not a URL: given as it is. */ }
  return `${libraryId} ${home}`;
}
