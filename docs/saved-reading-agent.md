# Saved reading through an agent

The shared Colophon agent host can read the shelves, highlights and saved text in `reading.saved`. A person approves the agent as a separate member of their account. Tawny writes the library records, including the extracted passages a reader sees. Home synchronizes the encrypted records. Colophon resolves the caller's grant and authenticates the saved extraction on the member's machine.

## Local agent

Use the invitation the person's device displays. From a CLI built with agent access, request a read grant and have the person approve the request on an authorized device.

```sh
colophon --as reader join invite.json --label "Reading assistant" --ask reading.saved:read
# After approval, repeat the join command to finish.
colophon --as reader tools
colophon --as reader query reading.saved__items --input '{"query":{"shelf":"all"},"limit":25}'
colophon --as reader query reading.saved__articleText --input '{"id":"ITEM"}'
colophon --as reader query reading.saved__annotations --input '{"limit":25}'
colophon --as reader query reading.saved__annotation --input '{"thread":"THREAD"}'
```

Use the IDs returned by the preceding queries. For `items` and `annotations`, the answer page is at `result.value.value`. Resubmit the same query with `cursor` set to the page's `next` until it is null. A `staleCursor` outcome means the projection changed during traversal. Restart the list to get a consistent result. Omitting `item` from `annotations` includes the live threads across the library. For a single article's current reader view, pass `item` and select threads with the item's current source. Fetch `annotation` for the complete quote, note and anchor. If a thread has competing heads, use `annotationHistory` and its cursor to inspect the revisions.

For `articleText`, `result.value` contains the item ID, selected source ID, passage fragments and `next`. Pass the entire `next` object as the next call's input. The article header carries the captured title, byline, site, excerpt, publication date, language and final URL when recorded. A section’s first fragment carries its heading level (zero for the lead section). Each fragment carries a stable passage ID and a UTF-16 offset within that passage, matching highlight anchors. Join fragments within one passage in order. An individual page holds up to 64 fragments and 32 KiB of UTF-8 text. `limit` may be reduced to any value from 4 through 32768. A changed source returns `conflict`. An item containing only a link, an unsynced required extraction, or an unsupported source returns an explicit failure. Version 1 supports the saved HTML reader extraction in the `tawny.article` format.

## Remote agent

Run `colophon --as reader mcp` as the upstream of the Ligature device adapter. Each tool accepts the same JSON arguments as the local command. The read result is available as MCP `structuredContent`. Give each independently permissioned remote agent its own Colophon member and Ligature adapter state. Keys issued by one adapter share its upstream member's permissions. Keep distinct member directories for a simultaneously running CLI and MCP server because a session locks its member directory.

Ligature handles remote pairing and transport. Home supplies encrypted account data to the granted member. Concordance records how a UI interaction maps to the tool and what result a parity check should observe. A read-only member can see the finished shelf. To let an agent mark an article as read, approve a separate `reading.saved:write` grant limited to `setState`. Supply the item's current `heads.state` as `expect` when calling `reading.saved__setState`.

## Rehearsal

The development owner example can publish synthetic unread, read and archived links, a retained article with encrypted original and extraction blobs, and an anchored highlight with a note. Run `rehearsal_owner --dir TEST_OWNER_DIR seed-tawny` on a fresh test account. The `saved_article_reads_follow_the_member_grant` test exercises these records against a Home and compares agents with different grants. The test-hooks build also supports an isolated process rehearsal: `COLOPHON_TEST_HOME_PORT` maps the reserved fixture origin `https://home-r.example/` to the specified loopback port when loopback HTTP is enabled.
