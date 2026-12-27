# Agent access: one CLI and tool surface for every domain

**Status:** design and implementation notes. The Rust core dispatcher, CLI and MCP server
implement the tool surface. This document extends
[Colophon 0.5](../spec/colophon-0.5.md) §9–§11 and the 0.6 work in
[hosts-06](hosts-06.md) and [the stream design](colophon-0.6-stream.md); it changes no wire format.

## 1. The problem

A person's agents (a coding CLI on a laptop, a long-running assistant on a home server) should be
able to read and write the same library the person's apps use: save a link, log a finished book,
add a note, look something up. The protocol provides the controls for shared access.

- The protocol already has what is needed: `agent` members whose records are signed and shown as
  written by AI (§9.1), terms scoped by namespace, access and kind (§10), proposals that a person's
  device accepts or declines (§11.6), and a role fence that keeps some kinds for apps and devices
  (`domain::role_allows`).
- The core already derives a tool list from the domain modules, filtered by the caller's grant and
  kind (`Account::tools`).
- The Rust CLI and MCP server use the same dispatcher to read, write and propose through a
  member's replica. The member's grant governs which tools are available.

## 2. What this adds

One implementation, in Rust, used by every domain and every agent harness.

| Piece | Where | What it is |
| --- | --- | --- |
| `call(tool, input)` | `colophon-core` | Sans-IO dispatcher from a tool name to a query, a write or a proposal. |
| Tool effects | `colophon-core` | Each tool spec says whether calling it reads, writes or proposes for this member. |
| `colophon` | new crate `crates/colophon-cli` (`[[bin]]`) | The command-line program and its small IO host: key file, replica on disk, HTTP to the home, polling now and the 0.6 stream later. It links the core directly, not the FFI. `colophon mcp` serves the same tools over stdio. |
| Agent surface check | conformance | Vectors that pin the tool list and call outcomes per grant, so every binding agrees. |

No domain gets its own agent CLI. A domain contributes operation and query specs, as it does now,
and those become tools for a browser, a terminal and an MCP client alike. The JS session's
`tools()` and `call()` move onto the core dispatcher so there is one behaviour, not two.

## 3. Core changes

### 3.1 Tool effects

`Spec` gains an `effect` and the list covers `propose` access:

```json
{"name":"reading.books__setPlan","description":"…","inputSchema":{…},
 "effect":"propose"}
```

- `effect` is `read` for a query, `write` when the member may write the kind, and `propose` when
  the member holds `propose` access or the domain makes the kind `ProposeOnly`. Terms hold one
  entry per namespace, so `kinds` limits both levels. A kind the grant's `kinds` excludes, or the
  domain withholds, is not listed.
- A tool the grant does not cover is absent rather than listed and refused, as today.
- The list is a pure function of the account state and the member, so it is conformance-testable.

### 3.2 `call`

```rust
pub fn begin_tool_call(&mut self, tool: &str, input: Value, request_id: Option<&str>, seed: Seed)
    -> Result<Outcome<ToolCall>>;      // Done(result) | Sign(pending) | InFlight { operation }
pub fn finish_tool_call(&mut self, pending: PendingToolCall, signatures: Signatures)
    -> Result<ToolFinished>;           // the records to store and publish, and the result

pub enum CallResult {
    Read { value: Value },                          // the query's answer
    Written { namespace: String, operation: OperationId },
    Proposed { namespace: String, proposal: OperationId }, // awaiting colophon.accept / decline
}

// The member-local request ledger, persisted by the host beside the replica.
pub fn tool_ledger(&self) -> Vec<ToolLedgerEntry>;
pub fn restore_tool_ledger(&mut self, entries: Vec<ToolLedgerEntry>) -> Result<Vec<String>>;
pub fn settle_tool_calls(&mut self) -> Vec<String>;
pub fn release_tool_call(&mut self, request_id: &str) -> ToolRelease;
pub fn prune_tool_receipts(&mut self, before_ms: i64) -> usize;
```

The core holds no keys, so a call that signs is a begin and a finish, like every other write.

- The name resolves to exactly one of: a named query or an operation kind. Should a domain ever
  use one name for both, the query wins, and the tool list shows only the query. Resolving
  proposals (`colophon.accept`, `colophon.decline`) is not offered to agents.
- Input is bounded before it is hashed or validated, by what the record it becomes can carry:
  its canonical encoding is at most the largest payload that fits a record once wrapped in the
  plaintext, sealed and carried as base64 in the header and the record (about 9 MiB), and it
  nests at most 63 containers deep, since the plaintext object adds one. Past either, the call
  is refused `invalidPayload`; within both, the record never fails later for size or depth.
- Input is validated against the spec before anything is signed. A refusal carries the same
  reason codes a merge would give (`outOfScope`, `invalidPayload`, `budget…`), so an agent learns
  why without writing a record.
- `request_id` makes a call repeatable. The member keeps a local ledger of request IDs, each with
  a digest of the tool and input and either a reservation (prepared, not finished) or a receipt
  (finished). Only a finished write or proposal has a receipt; a refusal or a failed finish is
  not stored, so the same call can be asked again. Reads keep nothing.
  - The digest is SHA-256 of the core's canonical JSON of `{"input","tool"}`: object keys sorted
    recursively by their UTF-8 bytes, no insignificant whitespace, numbers as serde_json writes
    them, and strings exactly as given (not Unicode-normalised). Inputs that differ only in key
    order are the same call; inputs that differ in a string's normalisation are not.
  - `begin_tool_call` reserves a new request ID for the record it prepares. The host saves the
    ledger **before** it signs. While the reservation stands, the same ID with the same input is
    answered `InFlight` and nothing is prepared; the same ID with different input is refused
    `conflict`, reserved or finished.
  - `finish_tool_call` turns the reservation into a receipt in the same state change that yields
    the record. The host stores the record and the ledger together, then publishes. A retry with
    the same ID and input then returns the receipt without signing again.
  - The `addBook` and `addNote` tools fill in a fresh object ID when the caller omits `id`. Their
    results include `id` whether supplied or generated. The reservation and receipt preserve it
    across retries and restarts.
  - After a crash or a restore, a reservation whose record the replica holds is settled into a
    receipt. One whose record is absent stays reserved until the host has synced this member's
    own records from the home and still does not find it; the host then releases it and the call
    can be prepared again. A receipt is never written before the record is signed and finished.
- A call prepared on a chain tip that has moved by the time it finishes (another of the member's
  records finished first) is refused `fork` at finish and yields no record, so two calls in
  flight do not fork the member's author chain. A host still signs one call per member and
  namespace at a time, as §11.2 requires of every writer.
- The ledger holds at most 4,096 request IDs. At capacity a new request ID is refused
  `unavailable` and nothing is evicted; held IDs are still answered and calls without an ID are
  unaffected. The host decides how long receipts are kept and prunes them. **At-most-once holds
  only for request IDs still in the ledger.**
- Trust model: the ledger is the member's own local state, kept by the host process that also
  holds the key. Restoring an older ledger, or tampering by that process, can suppress a call or
  let it run twice. The ledger protects against retries, not against a hostile host. Restoring
  a ledger checks its shape, not its authenticity, so these remain host-trust and liveness risks:
  a forged `finished` result is returned as the outcome of a call that never ran; a rolled-back
  ledger forgets receipts and lets their calls run again; a reservation released before its
  record arrives (published by an earlier attempt but not yet synced) lets the call run twice;
  and a ledger filled with abandoned reservations refuses every new request ID until the host
  releases them.
- Operation IDs and nonces stay random: deriving them from a request ID would reuse a nonce if a
  first attempt was signed but never stored.
- Request IDs are one mechanism for every domain. Domains do not add their own command ID
  fields. The ledger is local to one member on one machine; a receipt that other devices can
  verify would be part of the signed record, which is a spec revision.
- A write under `propose` access becomes a proposal record (§11.6). It is never folded until a
  device or app accepts it, and it is attributed to the agent with `acceptedBy` when it is.

### 3.3 What domains must declare

The role fence is a `match` inside `domain.rs` today. It moves into each domain module so the rule
sits beside the kinds it governs:

```rust
fn agent_policy(&self, kind: &str) -> AgentPolicy; // Allowed | ProposeOnly | Withheld
```

- `Withheld`: not offered to an agent or server on the tool surface, whatever the grant (today's
  protected kinds: deletions of a person's records, `setCopyLoan`, `reviewProposal`).
- `ProposeOnly`: offered and dispatched only as a proposal, even under a `write` grant. Suggested
  for edits that overwrite a person's own words.
- `Allowed`: governed by the grant alone.

Agent policy is enforced in two places: the tool list and the tool-call dispatcher. It governs
what the list offers and what `call` will sign. It is not an admission rule, and verifiers do not
enforce it: 0.5 admission checks terms, not this policy, so a member that signs a record through
the lower-level write path is bound by its grant and by today's protected kinds only. The
security boundary today is the grant. Making the policy an admission rule is a spec revision
(open question 6).

A kind a module does not name is `Withheld`. A domain opts each kind in, so a kind added later
(a restore, an import, a checkpoint) does not reach agents by default. The existing domains list
their kinds so that what agents can do today does not change.

Two rules for domain authors follow from attribution being signed:

1. **An agent's output is its own kind of record.** A summary, an enrichment or a recommendation is
   written by a kind that says so, and a domain's projection keeps it apart from what the person
   wrote. A domain must not offer a tool that lets an agent author a record that later reads as the
   person's note or decision.
2. **A payload never claims an author.** Who wrote a record is the signer. Kinds do not carry
   `actor`, `author` or `confirmedByUser` fields that a caller fills in.
3. **Asking is the person's; answering is the agent's.** Work an agent does on request (answer a
   question about an item, summarise it, enrich it, recommend something) is modelled as a pair: a
   request kind that is `Withheld` from agents, and a response kind that is `Allowed`, linked to
   the request and superseded by appending, never by overwriting. Each such domain offers an
   "unanswered requests" query so a restarted harness catches up without replaying history. A
   dispatcher can turn pending requests into work for whichever agent holds the grant.
4. **An agent's source never displaces the person's.** Where a domain keeps several versions of
   something (a captured page, an extraction), an agent may add a version attributed to itself;
   choosing it over one a person's device captured is `ProposeOnly`.

## 4. The agent host

The host inside `colophon-cli` does only what a platform must, in the same shape as the other 0.6
hosts:

- **Members.** One machine user may run several agents against one account. Each is its own
  member with its own key, replica and lock under `~/.colophon/<account>/<member>/`, chosen with
  `--as <label>` or `COLOPHON_MEMBER`. One process writes per member key.
- **Key.** A software signing and agreement key, generated on `join`, stored in the member's
  directory with mode 0600, or in the OS keychain where one exists. The
  request states `custody: software`. The key never leaves the machine and is never printed.
- **Replica.** The agent's verified copy of the namespaces it may read, in the member's directory, opened by one process at a time with a lock file. Checkpoints (0.6 W1)
  make a cold start one verified checkpoint plus the recent suffix.
- **Transport.** HTTPS to the account's home using signed calls (§12). Polling on 0.5; the 0.6
  reliable stream when the home offers it, through the core's stream codec rather than a second
  client. TLS is the platform's.
- **Blobs.** The host uploads and fetches blobs; the core sees only blob references.
- **No app secrets.** The host holds nothing but its own key and what its grant lets it read.

## 5. The `colophon` command

```
colophon join <home-url-or-invite> --label "Assistant on the home server" \
              --ask reading.books:write --ask reading.saved:propose [--kinds …]
colophon status                 # members on this machine; for each: terms, expiry, writes left, sync
colophon tools [--json]         # the tool list for this member, with effects
colophon call <tool> [--input '{…}' | --input -] [--request-id <id>] [--blob <field>=@<file>]
colophon query <tool> [args]    # sugar for read tools; pages with --cursor/--limit
colophon sync                   # catch up once and exit
colophon watch [<namespace>…] [--kinds <kind>,…]   # one JSON line per change, until interrupted
colophon blob get <ref> [-o <file>]   # read a blob the grant covers
colophon proposals              # proposals this key can read, its own included, and how each was resolved
colophon log [--mine]           # what this member wrote
colophon leave                  # drop the key and replica; ask a device to revoke
colophon mcp                    # serve the same tools over stdio (tools/list, tools/call)
```

- **Invites.** `join` accepts an invite, `{"home","account","seq","head"}` from a device of the
  account, as a plain string or file; it does not depend on any app's join link. The invite pins
  the account and the head of its history, so it must itself reach the agent over a channel the
  person trusts (typed, pasted, or copied on the same machine).
- **A bare home URL is trust on first use.** `join` then takes the account and head from the
  home's public head, prints a notice and a short fingerprint of both, and goes on only when the
  person confirms on a terminal or passes `--accept-unpinned`; the JSON says `"pinned": false`.
  The approving device's pairing check still binds the request to the person's own account. A
  hostile home can make the CLI report that it joined an account the home controls, and it then
  receives the member's public keys, the terms asked for and the signed request, and whatever
  the agent writes afterwards goes to that account; it cannot obtain
  the member's secret keys or any signature other than those the protocol sends it.
- **Polling** respects the home's rate limits: it backs off on refusal and uses batch reads where
  the home offers them. Development and tests run against a staging home, never a production one.
- **Joining** follows §9.1 exactly. `join` creates the key, sends the membership request and shows
  a pairing code; a person approves on a device, where they see the label, the terms asked for and
  the expiry, and may narrow them. The CLI cannot approve itself and there is no path that joins
  from a member ID or a token alone.
- **Output** is JSON on stdout when stdout is not a terminal or `--json` is given; one object per
  call, one line per `watch` event. Diagnostics go to stderr.
- **Exit codes** distinguish success (0), a refusal with a reason code (2), not joined or expired
  (3), and transport failure (4), so a script can tell "ask the person" from "retry".
- **`watch`** is how an agent keeps another system in step: each line names the namespace, the
  operation, its author kind and the changed object IDs. A consumer keeps its own cursor; `watch
  --since <cursor>` resumes.
- **Blobs.** `--blob field=@file` uploads the file and puts its reference in the named input
  field before the call is validated; a file over the domain's limit is a refusal, not a partial
  write. `blob get` is the read side, so an agent can read the document it is asked about.
- **`mcp`** exposes exactly `tools` and `call`. Tool names, schemas and outcomes are the same
  bytes as the CLI's. A call's request ID travels in `_meta["colophon/requestId"]`, never in
  the JSON-RPC `id`. A refusal is a tool result with `isError: true` and its reason code.
  A tool outside the member's grant returns `outOfScope` on both surfaces. An unknown tool name
  returns JSON-RPC `-32602` over MCP.

### 5.1 Agents that cannot run a program

A chat app or a hosted assistant cannot hold a key file or run `colophon`. It reaches the same
tools through a hosted MCP endpoint (the relay), where the person signs in and one of their devices
stays the signer: the relay forwards `tools` and `call` to the device or to a member the person
has enrolled for that purpose, and never holds a key for the account. Schemas, effects
and outcomes are identical to the CLI's because both sit on the core dispatcher. The relay's own
protocol is outside this document.

A tool's name is the CLI's with `_` for every other character than a letter or digit: `reading.saved__items` is
offered as `reading_saved__items`, since chat apps refuse dots, some of them the whole connection. The device finds
the tool in its own list, and takes the CLI's name too. A tool is left out when another one would get the same name
or the name is longer than 64 characters or doesn't begin with a letter; the list's `_meta["colophon/leftOut"]` says so.
A standing agent's tools get the section of its brief in front, `garden__agent_look`, and reach that section only. An
agent for two apps is two briefs, each with its own tools. A relay that charges by section must count `reading_saved__`
as `reading.saved__` before a device offers names without dots.

An app can bring its own tools to that endpoint: `colophon mcp --relay <origin> --through <command>`. The
command is an MCP server on standard input and output (one JSON-RPC message a line) that holds no key.

- Colophon keeps it running, and sends one `initialize`, `notifications/initialized` and one `tools/list` of its
  own at each start. After that it passes on `tools/list` and `tools/call` only (and what is about pages, below), one at a time, under message IDs
  of its own. It answers each chat app's `initialize` and `ping` itself, and gives the program's `instructions`
  (the first 8,000 characters) as the app's own words, to those that may use one of its tools. Answers pass unchanged, `_meta` included, except for the
  tools left out below and for pages.
- Put what a chat app has to know in the descriptions of the tools: those always pass. The relay may put its own
  `instructions` in place of the program's. Ligature does so at `/mcp` and at an app's own address, and passes them on
  only at a library's own address (`/t/<library>/mcp`).
- A chat app reaches it at the relay's plain `/mcp`, not at an app's own address (`/<app>/mcp`): the server names no app.
- Each message says who asks in `params._meta["colophon/caller"]`:
  `{"pairing": "…", "name": "Chat", "allowed": {"propose": true}}`. Keep state (an undo list, say) under
  `pairing`, never `name`, which the chat app chose. `propose` is true where that chat app may suggest and the
  server's own key can. The tools may differ for each caller. Colophon's own `tools/list` has the pairing
  `colophon`: give it every tool, in one page. One that no list has shown since the server started gets nothing from the library. Refuse a message with no caller: it didn't come through here.
  Other `colophon/…` keys of a chat app are dropped, except `colophon/requestId`.
- A tool's name is `section__tool`: the section in small letters and digits and the app's own (`kitchen__add_to_list`), the tool in
  letters, digits and `_`, each beginning with a small letter, 64 characters in all. Relays and chat apps take no others. Other names, and the shared sections (`library`, `notes`, `reading`, …), are left
  out, with a line in the terminal. A relay goes by the section when it checks payment.
- A person says yes to the program and the tools it has then: `mcp-approve` shows both and asks. A tool that appears
  later, or a pairing approved before the server ran with `--through`, waits for
  `mcp-approve --tools <a,b> <pairing id>`; `mcp-pairings` lists what waits. What a known tool does can change
  without another yes.
- A tool can bring a page that the chat app shows (MCP Apps). The program says `"resources": {}` in the capabilities of its `initialize`
  answer, names the page in the tool's `_meta.ui.resourceUri` and answers `resources/read`. The address is `ui://<section>/<name>`: the
  section of that tool, the name in letters, digits, `.`, `_` and `-`, with `/` between parts, 200 characters in all. Any
  other address is taken out of the tool, and the tool stays. Name the same page to every caller: the last list decides. A chat app
  can read a page only while it may use a tool that names it, and `resources/list` shows it no others. `mcp-approve` says which tools bring a
  page. A tool that has a yes can bring another page later without a new one. A chat app that connects before the program
  has started isn't told of pages until it connects again.
- The answer has one entry in `contents`: the address asked for, the `mimeType` `text/html;profile=mcp-app` and the page as `text`, never `blob`,
  at most 1 MiB. Of its `_meta` only `ui.prefersBorder` passes. `csp`, `permissions` and `domain` don't, so the chat app's default holds,
  which gives the page no network: put everything into the page. What is left out is said in the terminal. The default is the chat app's to
  keep. The relay has to pass `resources/list` and `resources/read` on, and take messages of the page's size: sealed, about two and a half
  times the page, at most just under 16 MiB. A program that doesn't say `resources` is served as before, and what its tools name is left as it is.
- For the library, the program asks back on the same pipe while it answers, naming the message by the `id` it got:
  `{"jsonrpc": "2.0", "id": "a", "method": "colophon/call", "params": {"message": 7, "tool": "notes__get", "input": {}, "requestId": "…"}}`
  (`input` and `requestId` may be left out). `tool` is the CLI's name, dots included. Chat apps get only the program's
  own tools from such a server, never the library's, so the two can't share a name. The answer's `result` is the JSON `colophon --json call` prints:
  `{"ok": true, "tool", "result", …}`, or `{"ok": false, "reason", "detail"}` for a refusal. A request that isn't of this shape, or
  names another message, gets a JSON-RPC `error`. Every one is answered. Reads are answered; a write is kept as a suggestion of that
  chat app where it may suggest, and refused elsewhere. Nothing is written at once, even when the key could.
  A request ID counts once for each chat app: asking again with the same one and the same input is safe after
  a lost answer. It counts only if the program passes it on: the chat app's own is in `params._meta["colophon/requestId"]`.
- Several suggestions go in one `colophon/call`, a list: `groups` in place of `tool` and `input` (below).
- `colophon proposals` names the chat app behind a suggestion (`chatApp`: the pairing's `id`, and what the app `callsItself`) where the server's
  member is kept in the same Colophon folder, or where the suggestion says it itself (`from` in a `colophon.suggest`), then on every device.
- A message has 25 seconds from when it came. If the program hasn't answered by then, the chat app gets the reason `timedOut`, the
  program gets `{"method": "notifications/cancelled", "params": {"requestId": 7, "reason": "…"}}`, its late answer
  is dropped and a `colophon/call` for that message gets an `error`. Stop working on it: the next message comes
  at once. A message still in line after 20 seconds is refused as `busy` and never passed on; so is
  one that comes while 16 others, or 4 MiB, wait. Colophon never repeats a call. A home that doesn't answer holds
  up nobody else's refusal: a `colophon/call` that waits for it gives up two seconds before the message's end, with
  `{"ok": false, …}`, so that the program can still say so.
- A program that stops, or is late twice in a row though the library took less than half of the time, is started again after a pause that doubles up to a minute.
  When the server ends, however it ends, the program's input is closed and what is left of its process group is
  killed two seconds later. The command
  has to stay in the foreground, and needs `/bin/sh`, so this doesn't work on Windows.

The sign-in needs a relay that says `"signIn": 1` in its `entitlement` frame. With one that doesn't, the server says in
the terminal that chat apps with access keep working and that a new one may have to wait for the relay's update.

The program runs as the same user as Colophon. It is given no key and no `COLOPHON_…` variable, but nothing here
keeps it from other files, and Colophon can't check what it does outside the library. Its standard error goes to the
terminal as it is.

**A list of suggestions.** In a 1.0 library a program asks with

    {"method": "colophon/call", "params": {"message": 7, "requestId": "trip-1", "title": "Trader Joe's",
      "groups": [{"calls": [{"tool": "kitchen__item", "input": {…}, "was": {"left": 6}},
                            {"tool": "kitchen__item", "input": {…}, "ifThere": "skip"}]},
                 {"calls": [{"tool": "kitchen__item", "input": {…}}]}]}}

and a chat app without a program with the tool `<section>__suggest`, offered where it may suggest. That tool takes
`requestId`, `title` and `groups`, and reaches its own section only: a relay goes by the section in the name.

- A group is one `colophon.suggest`: the person answers all of it with one yes or no. Changes that only make sense
  together stand in one group, in order; each separate change is a group of its own. The calls of a group are in one
  section, and groups don't depend on each other.
- 1 to 64 groups, at most 64 calls in each and 200 in all. A group counts as one record toward the key's allowance.
- `was` names fields as they must still be when the person says yes (`null`: not there; `"was": null`: no such record
  yet). `"ifThere": "skip"` leaves a call out where the record is there already. Never both.
- Everything is checked before anything is signed. `{"ok": false, "reason": "invalidList", "wrong": [{"group", "call",
  "reason", "detail"}]}` names all that is wrong, and nothing was suggested.
- The answer is `{"ok": true, "list": "<id>", "groups": [{"proposal", "ids", "alike"?}], "published": true}`. `ids` are the
  records' IDs in the order of the calls. `alike` is another open list of this chat app that holds the same calls.
- `requestId` is needed. The same request again suggests only the groups that are missing, also after a crash or a lost
  answer, and one that was answered is not asked again. Another title, or a chat app that has another name since, makes no
  other list. It costs the home nothing for what is there. The same ID with a
  group changed or left out is refused as `conflict`, with the ID and state of each group there is, in whatever section: take a new ID for what is left.
- The home gets one request for each new group, none for its calls, and one catch-up before. With `"published": false` the
  list is kept on this computer: ask again with the same ID to send it.
- A list that can't be finished in time, or stops for another reason, is `{"ok": false, "reason", "list", "groups"}`
  (`unfinished` when the time was over): a group whose `proposal` is null was not made, the others stand. Those may still wait on this computer (`"published": false`). Ask again
  with the same ID: it makes the rest and sends all of it.
- `budgetSpent`, with `left` and `needed`: the key may not make that many more suggestions, and none was made.
- Before 1.0 a list is refused as `cannotGroup`. Suggest one by one there.

The owner sees who asked on any device, since every suggestion of a chat app in a 1.0 library says it (`from`), one alone
too. `colophon proposals` gives that name and the list's title (`list`) fit to be shown; in the `payload` they stand as the
suggester signed them, and an app that shows those cleans them first, as it does a device's label. `colophon accept --namespace <section> --list <id>` says yes to all of a list that still fits, group by group, and names
the rest; its answer gives the records as they were just before. `decline --list` declines what is open.
A list ID that two keys used is refused there: name the proposals.

An iPhone or Mac app that answers chat apps itself (Swift `LibraryTools.answer`) offers the same tool and makes the same list.
There `ColophonSession.suggestions` gives the name and the title fit to be shown (`chatApp`, `list`). A chat app's single
change has the kind `colophon.suggest` too, with one child: an app that reads suggestions by their kind looks inside (`Suggestion.alone`). A list is answered once it is
stored on that device, with no `published`: it goes to the homes with the next sync.

### 5.2 The agent area, cards and showcases

An app can say which of its controls an agent may use. That is its **agent area**: a document with named actions, each
with the control the app lights up. The agent calls an action by name and never clicks. What saves, sends, approves, pays,
shares, removes, declines, undoes or opens the app's own page is the person's to press. What an agent shows is a **card**, as data: the app draws it.

The rules, the limits and the refusals are in the crate `colophon-agent`, and `conformance/area.json` there holds them as cases, with
two areas and two showcases beside it. `cards.json` is the table of cards. Colophon owns all of these. An app brings its area and its showcase, and calls
the rules through `agentRule` (Swift and Kotlin take and give JSON text, JavaScript values with types); it keeps no second copy. `colophon agent area`, `play` and `replay` check and
show the documents, and `examples/agent-area` is a small app that uses them. This section says only what no check can.

- **Wire every control through `press`**, the agent's calls and the person's own presses alike. On `ok` do what the control does, with
  the `input` of the answer. Do nothing on any other answer. `by` is `person` only for a press the app itself saw on its own screen.
- **A card in a chat app has no control that is only the person's.** A chat app can't show who pressed: a call from a card there and one
  of its model look the same. So an area gives tools only for what an agent may do, and what a card there sends is a
  suggestion (`does: suggest`), under the pairing's permission. For a program behind `--through`, `colophon agent rule` takes every press as the agent's, whatever `by` says, answers
  no `accept`, and never replays an answer as the person's. That helps an honest program and stops no other: one that clears `COLOPHON_THROUGH`, or uses an SDK, says `agent` itself, and
  nothing here can check it. What holds whatever a program says is the library's side: through a chat app it can only suggest. The person answers it in the app. A chat app that may save (`mcp-approve --save`) can
  report a yes to one change (§5.1), but never to one that can't be undone. That answer names the chat app (`heard`, from the pairing), and a replay says `reported` and
  `by: agent`, never that the person took it. Show it so: "Chat says you said yes". `replay` says `person` only of an answer that a member who is no agent wrote: pass the `answer`
  records with their `author` (`updated.author`), and `agents`: the IDs of all `agent` records, the request's `by`, and every member the library lists that was let in as an
  agent or a program, also without an `agent` record. One that is missing there counts as the person. Without `author` or `agents` every yes is `reported`. An agent and
  a person who share one key look the same, so give the agent its own.
- **The page of an area** goes only to the actions that open a card (`card: true`), or to those that look where no action says so: a chat app
  may open a page anew at each call of a tool that names one. The open card calls a look action itself to see what the agent changed.
- **A whole list in one press**: an input of the type `list` says in `of` what each item has, and in `most` how many there may be (at most 200). A press holds 256 KiB in
  all; more goes in several. What is wrong in an item is named by its place (`links.3.url`, the first item is 0). A web address has the type `address`, up to 8,192 characters.
  The rule checks how it is written; whether to open it is the app's to judge.
- **The section of the library** (`library: reading.saved`) says where the area's records are, since the names of its tools can't have a dot. Each tool carries
  it as `_meta["colophon/section"]`, and a relay may charge by it in place of the section in the name; a page costs what the tools of this chat app that name it
  cost, all of them where they work in different sections. It is the program's own
  word, so Colophon holds it to that behind `--through`: while the program answers such a tool or gives its page, its `colophon/call` reaches that section only, and the first
  section a tool names stands while the server runs. It gives no access: what a chat app may read or suggest is its pairing's. A tool that never asks the library can name
  any section, so a relay that asks a person shows it as "the app says", and takes it only from the device's list of tools.
  A server that holds the program to all this says so in its `initialize` answer, `capabilities.experimental["colophon/section"]`, which the program can't write. Without it a
  relay goes by the section in the name. The mark is the same for every chat app as long as a connection of the device lasts. It speaks only of tools that name a section. Any other tool may reach
  everything that the pairing may, whatever the section in its name. The last `tools/list` of a chat app counts, its next page (with the `cursor` it was given) adds to it,
  a list with any other cursor begins anew, and both sides start without any at each new connection of the device. Until the chat app has listed its tools again, a page
  of a program that names sections gets nothing from the library; the page itself still opens. Chat apps often list once, so when a device connects anew a
  relay tells them that the list changed (`notifications/tools/list_changed`) or ends their sessions. One that keeps no session lists for the chat itself, as that chat's pairing
  and to the last `cursor`, before it passes on the next call or page: the last list given to a pairing counts, whoever asked for it. In every case a relay passes on no tool or
  page that isn't in that list, and no page while a list of that chat is unanswered, or the list could change between the charge and the page. While the program gives a list of tools or pages, it gets nothing from the library either.
  What a program kept from an earlier answer is its own: nothing here can take that back.
- **A card whose server keeps nothing** is fine, for a person who has no library yet. The call that opens the card holds the whole list, and the card keeps it. When something is
  ticked, the card tells the chat app all that is ticked now (`ui/update-model-context`: the last one replaces those before). Such an area has the
  action that opens the card and no `draft` that changes an open one: to change the list the agent opens a new card. What the card says there comes
  from a page, so nobody may take it for the person's press.
- **What the person typed** is never refused by `press` for its length or its characters, only for being no text or over 256 KiB with the rest (`large`): the app's own
  rules judge it, and say what is wrong. An agent's text has the limits of its tool.
- **On a web page** only `event.isTrusted` of the `click` or the key press tells a person from a script: a form's `submit` and a box's `change` are trusted too when a
  script called `click()` or `requestSubmit()`. A program that drives the browser from outside looks like the person, and nothing here can tell.
- **Opening the app's own page** (`does: open`) is the person's. In a chat app the card does it without a tool (`ui/open-link`). Put what it hands over after a `#` in the
  address, which browsers don't send to a server, and let the page ask before it saves: anyone can make such an address.
- **In a chat app's card** use a button, not a form, which the chat app's frame may not let a page send. In `ui/message`, `content` is a list of blocks.
- **Light up the control** whose identifier is `control` while the action runs, and say in words that the agent did it. The identifier is
  the one the app gives its accessibility tools. Use it for that control only, and keep it when the label changes.
- **`does` is the app's word.** Colophon checks that an agent gets no action that says `save`. It can't check that a `draft` saves nothing.
- **A player shows "Sample"** all the time a showcase is on the screen (`sample` is true), and never beside real records without it. A showcase
  is played from its frames: the app calls no control of its own for it, and writes nothing.
- **Showing a replay**: `state` says what became of a change now, and `there` that it holds though nobody said yes. `control` is where the app shows
  such a change, not something the agent pressed. With `from: session` the frames are the app's own notes, which no record confirms: say so.
- **A card of changes** shows every field that every part writes, with what was there before. The label is the agent's words and may say something else, so it never stands
  alone. A `condition` stands apart from the quote. A part marked `quiet` may be one line such as "and a note", which names its kind. Only the app's own program sets `quiet`,
  never a model. An item has one at most, and it only makes a new record. When `leftOut` isn't empty, the card says that there is more.
- **What can't be undone** (`lasting`, of an item and of each part) is read from the app's kinds, not from what a change says of itself, so pass all of `kinds`, to `take`, `putBack` and `undo` too. An item best holds one
  such change: if the library refuses a second, the first stays. The card says
  "can't be undone" at the item before the yes, and no Undo is shown after it: show Undo only where `replay` says `undo`.
- **Give `touch`** (the agent's brief has it, and it may stand alone) to `changesCard` and `accept`: what the agent isn't meant to write is then left out, as `notCovered`. What is of a
  kind the app doesn't have always is. That holds for a `quiet` part too: when your program adds one, add its kind to the `touch` you give here.
- **After `accept`** nothing is written yet. For each place, in the order of its answer, `take` with the records as they are by then, and write an `answer`. The same yes
  again finds nothing left to write. What wasn't ticked waits: it isn't declined. Two that can't both be made, such as two numbers for the same thing, are refused as `clash`,
  with the lower one's place: say so, and let the person choose. On `moved` or `changed` draw the card again.
- **After an Undo** the offer waits again: give the `answer` as it is (`undone`), and it is on the card, not ticked. A replay says `undone` where the person took it back, and `gone` when it no longer fits.
  Whether it can be ticked now is for `changesCard` to say.
  Only the person takes it again, in the app: refuse a yes to it that a chat app or an agent reports.

### 5.3 Through a five-verb door

Some agent connections offer a small fixed set of verbs for every source (`sources`, `find`,
`read`, `add`, `ask`), where a source contributes nouns and never new verbs. A Colophon account
presents itself through such a door as a projection of the same tool list, not a second
vocabulary. Each tool spec carries the door verb it answers to:

| Door verb | Colophon tools |
| --- | --- |
| `sources` | The namespaces the caller's terms cover, with access level and expiry. |
| `find` | Paged queries (`books`, `items`, …). |
| `read` | Single-object queries (`book`, `note`, …) and blob reads. |
| `add` | Kinds that create an object (`addBook`, `capture`, `addNote`, …). |
| `ask` | Request kinds (§3.3 rule 3), where the caller is entitled to ask. |

Kinds that change existing state (`setPlan`, `setState`, `editBook`) have no verb among the five.
They are reachable by direct membership, and through a door only once it offers an action verb.
A door holds no right: effects, policy and refusals are decided by the core exactly as for the
CLI.

## 6. Terms an agent is given

The approval screen offers three plain levels per namespace, mapping onto §10:

| Level | Terms | Meaning |
| --- | --- | --- |
| Read | `read` | The agent can look things up. |
| Suggest | `propose` | The agent's changes wait for the person. |
| Write | `write`, usually with `kinds` | The agent's changes apply at once, marked as written by AI. |

**Narrow grants by default (proposed for 0.6.0).** Verifiers enforce a grant's `kinds` today;
they do not enforce agent policy (§3.3). So the tooling asks for, and approvers grant, only the
kinds the level needs:

- `--ask <namespace>:write` requests `write` with `kinds` set to the domain's `Allowed` kinds,
  never the whole namespace. A withheld kind signed by that agent, by any program, is then
  refused `outOfScope` by every reader, with no change to the protocol.
- `--ask <namespace>:propose` requests `propose` with `kinds` set to the `Allowed` and
  `ProposeOnly` kinds.
- Terms hold one entry per namespace, so one grant cannot write some kinds and only propose
  others. An agent given Write does not get the `ProposeOnly` kinds at all; a person who wants
  both approves Suggest, or names the extra kinds deliberately.
- `--kinds` narrows further. Asking for a kind outside the default set is possible and is shown
  to the approver as an exception, kind by kind.
- An app's approval screen applies the same defaults when it builds the grant, and shows the
  kinds behind each level on request. It warns before granting a namespace without `kinds`.

This protects against the tooling's own mistakes and against an agent that bypasses the CLI. It
does not protect against a grant a person deliberately made broad. Enforcing agent policy in
verifiers is a separate, larger change ([proposal](agent-policy-admission.md)).

- **Expiry.** The default stays 7 days. A long-running assistant needs renewal that is not a
  re-pairing: before expiry the agent files a renewal request under its existing key, and any
  device may approve it in one step, seeing what the agent wrote since the last approval. A person
  may choose a longer period for a named agent. Renewal reuses §9's request and grant; it needs a
  host rule, not a new record kind. *(Open: whether a standing agent may be granted no expiry.)*
- **Retries.** The CLI keeps request receipts for 30 days by default and prunes older ones;
  the period is a setting. At-most-once holds for a request ID only while its receipt is kept.
- **Budget.** `writes` bounds how much an agent can add between approvals. `status` reports what
  is left; the refusal is `budget…`, exit code 2.
- **Revocation** is the existing removal. `leave` asks for it; a device can do it unasked.
- **Sub-agents.** `depth` stays 1 by default. Attenuated sub-grants remain out of scope here.

## 7. Using it from an app's catalog

An app that supports agents says so in its feature catalog: `agent` is a platform alongside the
phone and the desktop, and each feature names the tool or tools that reach it there, the same way
it names the screens that reach it on a phone.
The parity gate then checks two things: every catalogued agent tool exists in the pinned Colophon
with the stated effect, and no domain kind is reachable by agents without a catalog entry. The
agent path is reviewed like any other platform, not discovered after the fact.

## 8. Domain vocabularies

Each domain owns its own table. The interface asks only that the table exists and follows §3.3.

### 8.1 `reading.books`

The table describes the tools and agent policy for [reading.books](domains/reading.books.md).

| Tool | Agent policy | Notes |
| --- | --- | --- |
| `books`, `findBooks`, `book`, `bookCounts`, `bookNotes`, `searchNotes`, `note`, `readings`, `catalogMembership`, `conflicts` | read | Use `books` with `ownership` to filter declared holdings and `fields: "compact"` for shelf rows. `searchNotes` matches the current text of notes across live books. `findBooks` answers questions about reading: any of several statuses, finish year, `place` and words in notes. |
| `addBook` | Allowed | Creates a book with an unplanned reading and an undeclared holding. |
| `setPlan` | Allowed | Start, pause, finish, read again. Covered by `expect`. |
| `setHolding` | Allowed | Declare copy ownership, format and source. Covered by `expect`. |
| `position` | Allowed | |
| `addNote` | Allowed | Signed as the agent's. Shown as written by AI. |
| `editBook` | Allowed | Metadata only. |
| `editNote`, `resolveNote` | ProposeOnly | They replace a person's words. |
| `resolvePlan` | ProposeOnly | Keeps one plan of a book whose plan changed on two devices; names the plan head and exactly the alternatives shown. |
| `deleteBook`, `deleteNote`, `setCopyLoan` | Withheld | |

Gaps a book tracker needs before it can replace an existing agent-driven one, to be settled in the
domain document, not here:

- **Shelving.** Tags and a personal priority.

### 8.2 `reading.saved`

Provisional, from the domain's owners; names follow the proposed kinds in
[reading.saved](domains/reading.saved.md) and map onto what the core exposes.

| Tool | Agent policy | Notes |
| --- | --- | --- |
| Items, sources, annotations, feeds, views, pending requests, answers | read | |
| `text`, and `items` with `query.search`, `query.source` or `query.availability` | read | Answered by the host from the source's `metadata` blob (`colophon_saved::host`), through the same grant and blob checks: the CLI, its MCP server and the apps' chat gateway. The extraction an app saved is the only text; no host fetches or extracts. Tool descriptions mark it as untrusted content. |
| `capture` | Allowed | Fetching stays with a device unless the agent also retains a source. |
| `retainSource`, `retainSourceMetadata`, `retainImages` | Allowed | The agent's own source version (rule 4). |
| `selectSource`, `attachOriginal` | ProposeOnly | Changes what the person reads. |
| `setState` | Allowed | Archive is allowed; delete is not. |
| `editMetadata` | Allowed | Except `summary`: summaries are responses (rule 3). |
| `position` | Withheld | Reading position is the person's. |
| `reviseAnnotation` (create; any change to the agent's own threads), `tagAnnotations` | Allowed | Shown as written by AI, apart from the person's. |
| `reviseAnnotation` on the person's threads | ProposeOnly | |
| `followFeed`, `organizeFeed`, `reviseView`, `reviseConnection` | ProposeOnly | |
| `refreshFeed` | Allowed | |
| `setQueue` | ProposeOnly | The listening queue is replaced whole, so an agent offers an order and the person takes it. `expect` names the order it replaces. |
| `unfollowFeed`, `changeReview`, `keepAnswer`, `setAnswerVisibility`, `setMagazineSubscription`, deletion and restore kinds, capture checkpoints | Withheld | |

The domain also needs request and response kinds (rule 3), specified in its own document.

### 8.3 Shapes shared across domains

Domains stay separate namespaces with separate grants, so a person can use one app without the
others. What they share is the shape of the things people carry between apps. A tool that returns
one of these shapes returns the same fields in every domain, so an agent, or another app, reads a
book's notes and an article's notes, or a year of books and a year of articles, with one piece of
code.

**Reference.** How any record points at a record in another namespace:
`{namespace, kind, id, revision?, locator?}`. A reference gives no right; following it needs a
grant for that namespace. `locator` is the place inside the thing:
`{source?, page?, passage?, offsetUTF16?, length?, time?}`. Where a thing has several captured
versions, `source` names the version the anchor was made against; an anchor without it is
meaningless once the thing is captured again.

**Note.** `{ref, about:Reference, text?, quote?, tags, created, revision, conflict, writtenBy}`.
`text` is Markdown; a highlight is a `quote` with no `text`. `ref` is the stable identity (a
thread, where a domain keeps revisions) and `revision` its current head; `conflict` is true when
there are concurrent heads, rather than one being picked silently. `writtenBy` is the signer's
member ID, kind and label. Resolved and deleted notes are left out unless asked for. Every domain that holds
notes answers `notes(about?, since?, cursor?, limit?)` with this row: book notes in
`reading.books`, annotations in `reading.saved`, cells in `notes`.

- A note lives where it was written. A notes app shows notes from other namespaces by query, not
  by copy, when the person has both.
- Moving a note into a notebook is a new cell whose `source` is a Reference to the original and
  carries the original's `writtenBy`, so the link back survives and a note written by AI still
  says so after the move.
- A domain's note kinds accept `about` only for objects in their own namespace. Notes about
  nothing in particular belong to `notes`.

**Reading.** One entry of reading history:
`{about:Reference, title, creator?, medium:book|article|document|audio, status, added, started?,
finished?, fraction?, position?:Locator, at}`. `status` uses one vocabulary: `planned`, `reading`, `paused`,
`finished`, `doneEnough`, `abandoned`. Each domain maps its own states onto it (a saved item's
`inProgress` is `reading`; a book's `wantToRead` is `planned`) and keeps its own richer state for
its own app. Every domain that tracks reading answers
`history(status?, since?, until?, cursor?, limit?)` with this row, newest first. Rereads are
separate entries. `added` is when the thing entered the library, so "saved and never started" is
answerable. `fraction` is given only where the domain knows the length; it is never guessed, and
`position` always carries the raw place. Whether something is kept or archived is not a reading
status and stays in the domain's own queries.

These three are read shapes. They add no kinds and change no stored record, so a domain adopts
them by adding queries. Through a five-verb door they are the nouns `note` and `reading`.

## 9. Order of work

1. **Core:** `effect` on specs, `agent_policy` on modules, `call` with request IDs, conformance
   vectors for the tool list and call outcomes under read, propose and write grants.
2. **Host and CLI on polling:** `join`, `status`, `tools`, `call`, `query`, `sync`, `log`,
   `proposals`, `leave`, against a 0.5-compatible home.
3. **`mcp`,** reusing the dispatcher.
4. **Stream:** `watch` and live proposals on the 0.6 reliable stream.
5. **Renewal** for standing agents.
6. **Domain gaps** (§8) in their own documents and releases.

Steps 1–3 need nothing from 0.6 on the wire and can be built and tested on `main` now. They ship
in the 0.6 release rather than as a 0.5 patch. New kinds go through spec changes with conformance
vectors, each in its domain's document.

Moving an existing library in from another system is not agent work. Agents never hold `import`;
a migration is run by an app or device, or as an import the person approves, so that a person's
earlier records are not signed as an agent's.

## 10. Open questions

1. May a standing agent hold a grant with no expiry, or is a long renewable period the limit?
2. Should `ProposeOnly` be overridable per agent by the person, or fixed by the domain?
3. Does a home-side agent (one that runs where the home runs) remain an `agent` member with a
   software key, or does it wait for the `server` kind's custody modes?
4. *(Decided: an agent with `write` and `colophon.accept` for a kind may accept its own
   proposal, as 0.5 allows.)* May a membership be approved through a signed approval made elsewhere (a work board the
   person already uses to approve agent work) rather than a pairing code shown on a device? §9.1
   requires a confirmed pairing for every grant, so this would need either a pairing step inside
   that flow or a spec change.
5. How are proposals surfaced to the person when no app for that namespace is installed?
   Suggested: any app holding the namespace, or the home's web surface, can resolve them, and an
   unresolved proposal expires visibly rather than waiting forever.
6. Should agent policy become an admission rule, so a withheld kind signed by an agent is refused
   by every reader, rather than a rule of the tool surface?
