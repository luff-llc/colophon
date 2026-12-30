# Outside apps

An agent often has to do something in an app that knows nothing of a library: file an issue, answer a
mail, move a meeting. `colophon outside` lets it do that without ever holding the sign-in, and only as far
as the person said.

| Who | Where it runs | What it does |
| --- | --- | --- |
| the person | a device of the library's owner | says how far each agent may go, and says yes or no to what waits |
| the keeper | where **no agent can read its files** | holds the sign-ins, judges every request, does it, writes down what was done |
| an agent | anywhere, with its own key | finds an action, asks for it, reads the answer |

The keeper is a program of yours, not a service. Your sign-ins, and what goes in and out of your apps, pass
through nobody else's computer.

## Start

On the computer with the library's key:

```sh
colophon outside setup        # adds the part "outside" and prints the request the keeper makes
```

On the keeper, another computer or another user of this one:

```sh
colophon request --account <library> --home <home> --role server --label Keeper --write outside
#   approve the line it prints on your own computer: colophon approve <line> --expires never
colophon outside connect gitea --site https://git.example --name git
colophon outside serve        # listens on 127.0.0.1:7466; put TLS in front of it for other computers
colophon outside address --at https://keeper.example   # what an agent needs to know
```

An agent asks to be let in with `--service` and `--purposes` as `outside address` prints them, you approve
that line naming the same two, and then say how far it may go:

```sh
colophon outside give Helper git --write ask --only 'issue.*' --where owner=mira,repo=garden
```

The agent:

```sh
colophon outside use https://keeper.example#<the keeper's ID>
colophon outside list
colophon outside find git "create an issue"
colophon outside show git issue.create-issue
colophon outside run git issue.create-issue --id fern-1 \
  --input '{"owner":"mira","repo":"garden","title":"Water the fern"}'      # exit 3: it waits for a yes
```

You see exactly what would be sent, and answer:

```sh
colophon outside waiting
colophon outside allow <run>          # or: decline <run>
```

`colophon outside see <run> --wait` gives the agent the answer. `colophon outside mcp` gives an agent
without a command line the same six things as MCP tools.

## How far an agent may go

`outside give` writes one record for one agent in one connection. Reading, changing and deleting are each
`yes`, `ask` or `no`; at first they are yes, ask and no. `--only` names actions, `--where` the values an input
must have, `--until` when it ends, `--off` ends it now. An action that lacks an input named in `--where` is refused. Without a
record an agent may do nothing, and isn't told what is connected.

Only an owner's device can write that record or an answer, and the library holds everyone to it. The
keeper can't widen what an agent may do, nor say yes for you.

A yes is to one digest: who asked, the action, the address and everything given. The keeper takes the same
digest of what it is about to do and does it once. A request that nobody answers is over after 24 hours, and a
yes that comes after you took the access away does nothing.

`--id` makes asking twice safe: the same ID with the same content is one run, also after the keeper was
started again. If a change was sent and no clear answer came back, the run ends as `unknown`. It isn't tried
again, because the app may have done it.

## Which apps

`gitea`, `github`, `gmail`, `google-calendar`, `google-drive` and `slack` are ready to connect. Any other
app with an OpenAPI 3, Swagger 2 or Google Discovery description in JSON works with
`--from <url or file>` and, for what the description leaves out, `--with <file>` (examples are the `with`
entries in `crates/colophon-outside/recipes.json`).

The description is fetched from its provider when you connect. Colophon ships none of them. The app's address
and where the sign-in goes come from the recipe, not from what was fetched; with `--from` they come
from the description or from `--with`, and `connect` says which address it is before it asks for a sign-in.

A sign-in is a key, a name and password, or OAuth 2 with a client of your own (`--client-id`), which
the keeper renews. Key files must be readable by their owner only (mode 0600).

## What the app sends

`connect --webhooks` prints a path and a secret to enter in the app. The keeper takes only what is signed with
that secret, once each, and keeps the last 200 of each connection in its own files. An agent reads them with
`outside events <connection>`, and only if you gave it `--events`: a webhook tells of everything
in the app, so `--only` and `--where` can't narrow it. Where an app sends the kind and the number of a
delivery in headers, as Gitea and GitHub do, its signature doesn't cover those two.

## What is written down

Every change an agent asks for is a `run` record in the part `outside`: who, which action, the content, the address,
how it ended. `colophon outside log` shows them. Reads aren't recorded unless the keeper runs with
`--record all`. The keeper prints a line for each request, without its content or the answer. Answers are kept by the keeper for a day, so
an agent can ask again.

Agents don't need to read the part `outside`, and shouldn't: it shows what other agents asked for.

## What it doesn't do

- **It can't hide a sign-in from an agent that can read the keeper's files.** An agent that runs as the same user on
  the same computer can. Use another user or another computer.
- What comes back from an app was written by others. The tools say so, but an agent can still be misled by it. That is
  why changes ask first.
- Uploading files isn't there yet; an import leaves out actions that need it.
- After a yes, the keeper takes up to about 5 seconds to notice, and up to 30 once a request has waited for 15 minutes.
- A key that is already in the library can't be given the keeper's service later: the agent makes a new request.

## For another implementation

The rules are in the crate `colophon-outside`, without network or clock, and
`crates/colophon-outside/conformance/outside.json` holds them as cases. The kinds are in
`crates/colophon-outside/kinds/outside.kinds.json`.

An agent sends `POST /v1` with `{"call": <a signed call>, "ask": "<JSON text>"}`. The call's audience is
`urn:colophon:outside:<the keeper's ID>`, its purpose `use`, and its arguments `{"sha256": "<of the text in ask>"}`.
The keeper takes each call once. The text in `ask` has `do`: `list`, `find`, `show`, `run`, `see` or `events`.
