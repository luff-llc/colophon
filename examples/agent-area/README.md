# An agent area, a card and a showcase

A small app without a key, for docs/agent-access.md §5.1 and §5.2. An agent puts links from a chat on a card, may add and
untick, and the card lights up what it did. Sending leaves a suggestion, and only the person saves, in the reading app. "Show me how" plays the same on sample data.

- `server.mjs`: the app's program. It asks Colophon's rules for every press (`colophon agent rule`) and stores nothing.
- `page.html`: the card and the player. It draws the frames that `colophon agent play` makes, and has no rules of its own.
- The page alone also has a card of changes: one yes for those that are ticked, one that can't be undone, and Undo only where the
  rules say so.
- The areas and showcases are the ones in `crates/colophon-agent/conformance/`.

It needs Node or Bun, and `colophon` on the path (or `AGENT_AREA_COLOPHON=/path/to/colophon`).

```sh
node examples/agent-area/server.mjs --page > showcase.html     # the showcase alone, with the shopping list too: open it anywhere
colophon mcp --relay <origin> --through "node $PWD/examples/agent-area/server.mjs"     # the card in a chat app
```

"Send" goes nowhere here. A real app leaves its list as suggestions there (`colophon/call` with `groups`), and its own screen
asks the person before it saves.
