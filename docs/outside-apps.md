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
`yes`, `ask` or `no`; at first they are yes, ask and no. An action counts as reading only when its method is GET and
its name says that it reads; where an app's description leaves doubt, it counts as a change. So does looking at what may
let others in, such as tokens, secrets and webhooks, and at the variables of build jobs. `--only` names actions,
`--where` the values an input must have, `--until` when it ends, `--off` ends it now. An action that lacks an input named in `--where` is refused. Without a
record an agent may do nothing, and isn't told what is connected.

Only an owner's device can write that record or an answer, and the library holds everyone to it. The
keeper can't widen what an agent may do, nor say yes for you.

A yes is to one digest: who asked, the action, the address and everything given. The keeper takes the same
digest of what it is about to do and does it once. A request that nobody answers is over after 24 hours, and a
yes that comes after you took the access away does nothing.

`--id` makes asking twice safe: the same ID with the same content is one run, also after the keeper was
started again. If a change was sent and no clear answer came back, the run ends as `unknown`. It isn't tried
again, because the app may have done it.

One agent can't fill a keeper. In one connection, 20 of its requests (1 MB) may wait for you at once, 4 may be on their way
to the app (8 in all connections; and 32 for all agents together, but an agent's first always goes), it may start 60 in a minute, and what they add to the library ends at 4 MB in an hour.
A change you said yes to waits for a place as well. These limits are for each key you let in, so an agent with four keys has
four shares. Past them the answer is `busy` with `retryAfter` in seconds, and nothing was done. The same goes for all agents and one
kind of action, such as `search.*`, after the app refused and asked to be left alone: for 5 minutes at most, and longer
only if it refuses again. The keeper's log has a line with `busy` and the limit when an agent reaches one, at most
every 10 minutes; nothing is sent to you.

## Which apps

`gitea`, `github`, `gmail`, `google-calendar`, `google-drive` and `slack` are ready to connect. Any other
app with an OpenAPI 3, Swagger 2 or Google Discovery description in JSON works with
`--from <url or file>` and, for what the description leaves out, `--with <file>` (examples are the `with`
entries in `crates/colophon-outside/recipes.json`).

The description is fetched from its provider when you connect. Colophon ships none of them. The app's address
and where the sign-in goes come from the recipe, not from what was fetched. With `--from` they come from the description
or from `--with`. `connect` names every address that gets something of the sign-in, and what it gets, before it asks for
anything secret; after `--from` or `--with` it also waits for your yes. In a script `--yes` skips that question, so read `goesTo` in the
answer. Read them: they should all
be the app's own.

A sign-in is a key, a name and password, or OAuth 2 with a client of your own (`--client-id`), which
the keeper renews. A key file must be yours and readable by nobody else (mode 0600), or it is refused.

Take the narrowest sign-in the app offers. For a key, that is chosen in the app: one repository, only the permissions
needed. In the browser, `--scopes` asks for less than the recipe does, which for Gmail, Calendar and Drive is a lot; for
example `--scopes https://www.googleapis.com/auth/gmail.readonly`. `connect` says what the app granted.

## What the app sends

`connect --webhooks` prints a path and a secret to enter in the app. The keeper takes only what is signed with
that secret, and keeps the last 200 of each connection in its own files. One that is sent again is
dropped as long as the first is among those 200. An agent reads them with
`outside events <connection>`, and only if you gave it `--events`: a webhook tells of everything
in the app, so `--only` and `--where` can't narrow it. Where an app sends the kind and the number of a
delivery in headers, as Gitea and GitHub do, its signature doesn't cover those two.

## What is written down

Every change an agent asks for is a `run` record in the part `outside`: who, which action, the content, the address,
how it ended. `colophon outside log` shows them. Reads aren't recorded unless the keeper runs with
`--record all`. The keeper prints a line for each request, without its content or the answer. Answers are kept by the keeper for a day, so
an agent can ask again. `outside disconnect` deletes the sign-in, those answers and the webhooks of that connection.

The records stay. A `run` holds all that was given, such as the text and the recipients of a mail, and up to 120
characters of what the app said when it refused; it is signed history of the library like any other record, and
`disconnect` doesn't take it back. Every member that may read the part `outside` sees it. So give no agent
that part: agents don't need it, and only what a member was given keeps it from reading there.

## Before you connect a real account

1. Run the keeper as another user or on another computer than every agent. Never copy its folder: two keepers from one
   folder would each do what you say yes to once. To move it, connect anew.
2. Take a narrow sign-in first: a token for one test repository, or a test account with `--scopes`.
   For an app that hosts code, one that can't administer the repository.
3. Begin with `--read ask` and `--only` with the few actions that are needed, and widen it when you have seen the log.
4. Check that no agent can read the part `outside` (`colophon members`).
5. Before the keeper can be reached from other computers, put a proxy with TLS and its own limits on requests in front
   (nginx: `client_header_timeout`, `client_body_timeout`, `limit_conn`). The keeper takes a request only if it comes in
   within 10 seconds and lets the oldest go when too many are coming in, but it can't tell strangers apart; the proxy can.
   Publish only `/in/` if just webhooks come from outside.
6. Agents that share a connection share the app's own allowance: one that asks a lot can make the app refuse the others.
   Give an agent you don't know well a connection of its own, with its own sign-in.
7. Know what reading means there. Whoever reads a mailbox reads the sign-in codes and the links for a new password that
   arrive in it, and can get into every account that writes to it: give a mailbox with `--read ask`. The events of a
   calendar hold the codes of the meetings.

## What it doesn't do

- **An access isn't gone at once when the library's home holds back the news.** The keeper learns of `--off` and `revoke`
  from the home, and acts as long as the home answers. To cut an agent off for certain, stop the keeper or
  `outside disconnect` there.

- **It can't hide a sign-in from an agent that can read the keeper's files.** An agent that runs as the same user on
  the same computer can. Use another user or another computer.
- **Hiding is a second net, not a guarantee.** The keeper takes its sign-in out of whatever an app says. It also hides the
  fields it knows to hold a secret, such as `client_secret` or `temp_clone_token`, but it can't know every one that an app
  may show, nor find one inside a text. What keeps secrets from an agent is that you are asked first. What comes of a
  request you were asked about and said yes to is shown whole, but for the sign-in: an app often shows a new secret only
  that once. With `--write yes` nobody asks you, so there such a field is hidden and may be lost.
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
The keeper takes each call once. The digest that a yes is to (`asked`) and the service document name their form
in their first line and in `format`: `outside-run.1` and `outside-service.1`. The text in `ask` has `do`: `list`, `find`, `show`, `run`, `see` or `events`.
