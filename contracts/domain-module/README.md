# Domain module manifest

A binding binary exports its installed registry as UTF-8 JSON matching
[manifest.schema.json](manifest.schema.json). [example.json](example.json) is a
complete registry containing one app-owned module.

Dispatch uses the namespace and the local operation or query name verbatim.
Each module ID and namespace occurs once in a registry. The existing tool
name joins the namespace and local name with `__`, so app module namespaces
exclude that separator and trailing underscores. A module owns one or
more namespaces. The two positive version numbers belong to the module.
Change `rulesVersion` when replay semantics change and `cacheVersion` when
the persisted projection representation changes. A reader replays admitted
records when either version or the module identity changes. These versions are
local to the client. Protocol markers and operation payload versions have
their own compatibility rules.

The `namespace`, `operations`, `queries`, `name`, `description`, and
`inputSchema` fields follow the existing domain-kit schema export. Every
query also has a `resultSchema` describing its successful JSON value.
Schemas are JSON Schema objects. An empty schema describes any JSON value.
A missing property and an explicit JSON null can have different meanings.
Consumers should preserve open object fields and use the module's exact wire
names, including query names such as `getQueue`.

The manifest describes installed code. Use account tool discovery for the
operations and queries available to a particular member. Account admission,
authority, layout and namespace creation follow the account's protocol.

## Using the registry

The [Rust example](../../crates/colophon-core/examples/domain_manifest.rs)
implements the bookmarks module outside the core crate. Run
`cargo run -q -p colophon-core --example domain_manifest` to print the compiled
stock registry, or append `-- --bookmarks` to include the example. A custom
binding binary can use the same registration in its account and engine
constructors, as shown in [the binding guide](../../docs/bindings-05.md#app-owned-domain-modules).
Choose the app namespace when creating the account. Layout 2 fixes the set
of namespaces at genesis.

An app reducer returns its successful domain value from `AppDomain::query`.
The common binding places that value directly in the account outcome. For
example, a bookmark lookup can return
`{"ok":true,"value":{"id":"a","url":"…"}}`. Here the object with `id` and
`url` follows `resultSchema`. For stock queries that return a revision and
value inside this outcome, the result schema describes that complete inner
object. Stock domains retain their existing query aliases and result envelopes.

Implement `AppDomain::validate_command` for constraints beyond the core's
basic input-shape checks. The module receives authenticated author context
for both native writes and import children. A missing module or
unrecognized operation leaves signed history available for syncing and replay.

For a readable namespace, `domain_capability_json` reports `available`,
`missingModule`, or `partiallyUnderstood`. Partial support includes the
affected record count, unknown command names (including import children),
unsupported app command payloads, and unknown plaintext versions. These
diagnostics describe what this reader understood from the admitted data.
