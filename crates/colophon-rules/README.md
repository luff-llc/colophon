# colophon-rules

The engine for the rules an account installs, called `cedar/4` in a rule's document. A rule is a
small program in the [Cedar](https://www.cedarpolicy.com) policy language that answers one question:
may this act be done, on this account, now?

A rule's document, which a law names by the SHA-256 of its canonical text:

```json
{ "engine": "cedar/4", "format": "colophon/rule/1",
  "source": "permit(principal, action, resource) when { context.act == \"notes.write\" };" }
```

| What Cedar is asked | |
|---|---|
| `principal`, `resource` | `Account::"<the account the act is done on>"` |
| `action` | `Action::"<the act>"` |
| `context.act` | the act as text |
| `context.now` | the time of the act, a `datetime` |
| `context.settings` | the settings the law writes beside the rule |

It is never told who asks: the law around the rule says that.

For a record, the time of the act is the date the record carries, which its writer sets. A rule about
time therefore binds a key that dates its records truthfully, and no other. For a call to a home it is
the home's clock, and for a change of the law the entry's date, which is checked.

A rule may use a part of Cedar 4, small enough for another engine to have it: `permit`, `forbid`, `when`,
`unless`, comparing, counting, `if`, `in`, `has`, sets, records, and the functions in `FUNCTIONS` (times,
lengths of time and `contains`). There is no `like`, `is`, `ip`, `decimal`, tag, slot (`?principal`) or
annotation (`@id`).

The answer is **no** if no policy allows it, or if a policy fails while it runs. The answer is
**cannot tell** if the source does not read or uses more than that part, because a later version may read
it, and past a limit: 4,096 bytes of source, 512 words and signs, brackets 16 deep, 4,096 bytes of
settings, 1,024 bytes of an act's or an account's name. So it is where more than 64 rules could turn one
question of a law: the core then runs none of them. Cedar is pinned to one release. `conformance/cedar-4.json` holds the answers that must not change when that moves; it is
data any other engine can be tested on.
