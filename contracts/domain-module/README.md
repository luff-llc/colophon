# Domain module manifest

A binding binary exports its installed registry as UTF-8 JSON matching
[manifest.schema.json](manifest.schema.json). [example.json](example.json) is a
complete registry containing one app-owned module.

Dispatch uses the namespace and the local operation or query name verbatim.
Each module ID and namespace occurs once in a registry. A module owns one or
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
