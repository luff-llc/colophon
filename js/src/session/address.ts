import { glue, needsInit } from './wasm.js';

/**
 * A library address as people copy it: `<library ID> <home>`, the line an app's Library page shows and the CLI prints.
 * The same rule as Swift's `DeviceLibraryFlow.parseAddress` and the CLI: a home given as its origin (`https://host`)
 * names the library's place there by its ID, `https://host/v1/libraries/<library ID>`; a home with any other path is
 * taken as given. The core gives the home its one spelling, or none (`account_typed_library`).
 */
export interface LibraryAddress {
  /** The library's ID: 64 lowercase hex. */
  libraryId: string;
  /** The library's place on its home, the endpoint a session is given. */
  home: string;
}

const libraryPlace = (libraryId: string) => `/v1/libraries/${libraryId}`;

/** `<library ID> <https home>` (any whitespace between), or undefined when the text is not one. Call `init()` first. */
export function parseAddress(text: string): LibraryAddress | undefined {
  needsInit();
  const library = glue.account_typed_library(text, false);
  return library === undefined ? undefined : { libraryId: library.slice(0, 64), home: library.slice(65) };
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
