# Colophon reference relay, and a Colophon 0.5 home

A small Bun server. It is the 0.3 HTTP exchange ([spec §8](../spec/colophon-0.3.md#8-http-exchange),
incorporated by 0.5 §11.8): per library slot, signed and encrypted records on disk, moved between
devices. And, for a slot you mark as a **home**, the server of Colophon 0.5
([§13 homes and heads](../spec/colophon-0.5.md#13-homes-and-heads),
[§14 exchange](../spec/colophon-0.5.md#14-exchange)): it keeps a copy of one account's history, orders
and receipts authority changes, signs heads, and serves members.

A relay is untrusted by clients. A home must itself be correct, so every decision a home makes is
made by the same Rust code the verifier uses (see "How it is built"). Slots that are not homes
behave exactly as the 0.3 relay always did: a token is storage access, never membership, and the
relay holds no keys. `GET {base}` keeps the marker `colophon/relay/3` (0.5 §20 lists it, and §14
says a home *adds* `home` to that response).

One home per account is the supported configuration in 0.5. Several homes for one account work in
the tests, but exchange between them (forwarding and candidate exchange) is experimental
(spec §13.1; open issues in `docs/multi-home-open-issues.md`).

## Devices asking to join

A home keeps an inbox of devices and apps asking to join its library (`colophon_core::v05::inbox`;
a browser asks as an app), so a request no longer travels only as a QR code or copied text:

- `POST {base}/requests`, `Content-Type: application/json`, the asker's signed request envelope
  (at most 16 KiB). Open: the envelope is signed by the key it names. 201 when new, 200 for the
  same request again; 403 `otherLibrary`, or `notADevice` for an agent's
  or a server's request, 409 `ended`, `stale` or
  `fromTheFuture`, 429 `tooMany` (30 new requests an hour from one address), 507 `full`.
  It holds 32. When it is full, a request from an address with fewer takes the place of the oldest
  from the address with the most; between addresses with as many, only one held for 10 minutes goes.
  A home of an earlier version answers `notADevice` to an app too, and one without an inbox 404: a
  browser then says that it can't be told of a refusal.
- `GET {base}/requests/<member ID>`: the asking device's or app's answer, `{"state": "waiting" |
  "declined", "askedMs", "endsMs", "declinedMs"}`. Open; no label, terms or key.
- `GET {base}/requests` and `POST {base}/requests/<member ID>/decline`: for the library's own
  keys (a controller holding `approve` or `control`) and devices only, each with a
  `colophon.home.read` call by its own key bound to the request (no links).

A browser reaches the first two from a web app's origin only when that origin is in the relay's
CORS list, as for the rest of the library.

Every request ends a week after it was made, declined or not; a Don't Allow is never taken back
by the same request sent again. Allowing is an ordinary grant: the inbox forgets a request once
its device or app is let in. (An app's request that was scanned or pasted keeps no end.)

A new device that has no library address yet uses the meeting place, `/v1/meetings/<id>` with
`id` the SHA-256 hex of `colophon/meeting/1\n` and its short code: `PUT` `{"label"}` opens it
for 10 minutes, `POST …/answer` `{"account","home","from"}` answers it once (a device of the
library), `POST …/request` takes the new device's request for the answered library, `GET` reads
it and `DELETE` (or `POST …/close`, for a client with no `DELETE`) closes it. Meetings are held in memory, at most
1,024 and 20 a minute from one address, and a full meeting place makes room as the inbox does
(3 minutes). Every limit by address counts an IPv6 address by its /64;
making room counts it by its /48, and an IPv4 address by its /24, which one customer may hold whole.
**A home behind a proxy or a tunnel must set `clientAddress`** (see "The client address" below): without it every
request has the proxy's address, so everyone shares one limit and one sender can use it up. Someone who posts from dozens of
unrelated networks can still keep a full inbox or meeting place full. Joining by a scanned or copied
request needs neither.

## Who follows the library

A home notes how far each key and app has read (`colophon_core::v05::readers`), so that a device
or agent that stopped following the library is seen, and so that the owner can be asked before a
change somebody couldn't read:

- Every answer under `/v1/libraries/` carries `Colophon-Reads: <n>`: this home reads that far
  itself and keeps readers. An app answers it with its own `Colophon-Reads: <n>; <app>/<version>`,
  and sends that only to a home that said so.
- Each accepted call by a key's or device's own signature (no links) updates one row per signer and
  app: the app's name and version, what it reads, the entry it had read to, the time, and since
  when it has kept calling from there while the home held more. A refused, unsigned or repeated
  call notes nothing. An open stream keeps the row of an up to date reader fresh.
- `GET {base}/readers`: `{"since", "readers": [{"signer", "app", "version", "reads", "seq", "at",
  "behindSince"?}]}`, for the same callers as `GET {base}/requests`. `since` is when this home
  began keeping them: before it, nothing is known. At most 512 rows, the longest silent dropped.

An app that asks to be let in sends the same header with `POST {base}/requests` and with a
meeting's request. The home gives the number back beside the request as `reads` (`null` for an app
that says nothing), so the person who answers can be told that the app is too old for the library.
It is the app's own unsigned word.

Before a library is made at a home, or a home is added to one, an app reads the header from any
answer under `/v1/libraries/` (a 404 carries it too) and makes nothing at a home that reads less
than the library asks.

Each row is what an app said of itself in a header that no signature covers (only the call is signed),
and the home passes it on: an app can say it reads more or less than it does, and a home can leave a
row out or change it. So a row never proves anything, no change that takes access away waits for one,
and a time ahead of the reader's own clock counts as not known. A change that is refused until this
home is updated is refused on the same kind of word, which is why a person can still take access away
without it.

It is this home's word only: shown to the library's own keys and devices and used to ask a person,
never to decide who has access. It holds app names and versions, so treat `readers.json` as private.
New rows and changed places are written at once, the time of the last call at most every five
minutes; a list that is lost or damaged begins again with a new `since`.

Deploy homes before the apps that use this: an app can warn only about what a home has noted, and
says what it reads only to a home that asks.

## Batch record reads

Home batches implement the [proposed Colophon 0.6 W1 exchange](../docs/colophon-0.6-w1-batch.md).
`POST /v1/libraries/<slot>/records/batch` works on both plain slots and home slots.
Plain slots use the same bearer authorization as single-record GET. On a home
slot, send `Authorization: Colophon <base64url call>` with purpose
`colophon.home.read`, audience equal to the slot's configured base URL, and
these signed arguments:

```json
{"method":"POST","path":"/records/batch","body":"<lowercase hex SHA-256 of the raw request body>"}
```

Send `Content-Type: application/json`, `Content-Length`, and a body of at most
64 KiB:

```json
{"paths":["state/0123456789abcdef0123456789abcdef/notes/current.json","state/0123456789abcdef0123456789abcdef/notes/draft.json"]}
```

`paths` must contain 1–256 unique record paths valid for the slot. Invalid JSON
or paths return 400, a missing `Content-Length` returns 411, an unsupported
content type returns 415, and a body over the bound returns 413. A successful
answer preserves request order:

```json
{
  "records": [
    {"path":"state/0123456789abcdef0123456789abcdef/notes/current.json","status":200,"etag":"\"<sha256>\"","bytes":"<base64>"},
    {"path":"state/0123456789abcdef0123456789abcdef/notes/draft.json","status":404}
  ],
  "truncated": false
}
```

An unappointed home returns 404 before checking credentials or parsing the body.
An appointed home applies its per-address rate limit and checks for a Colophon
authorization header and valid batch structure before taking the slot lock.
It then verifies the bound call under its replay rules. Any current member
calling with its own key may read ciphertext records in any namespace. A batch
reaches no further than single GETs: the conditions of the member's terms and of
every link must hold for each path as a single GET of it would carry them, or the
whole batch is refused with `refused:outOfScope` before anything is reserved or read. E2EE
epoch keys control who can decrypt those records.

- Every home batch requires a `colophon.home.read` call, including batches of
  public history or heads. Single GET can serve those paths without a call.
- Batch refuses `colophon.history.read`, so recover-only controllers cannot
  batch history. They can read members-only history with single GET and that purpose.
- A stopped home returns a whole-request 503 for a well-formed batch carrying a
  call. Single GET can still serve public history while the home is stopped.

A missing call returns 401. Refused calls, including revoked, expired, replayed
or mismatched calls, return 403 for the whole request. Rate limits return 429
with `Retry-After`. If the home's own head needs to be refreshed and cannot be
signed, its entry returns 503.

Records are checked against their indexed size and SHA-256 before serving; storage
corruption, or an indexed record that is missing or unreadable, fails the whole request
with 500, no path named and no per-item results. Clients can
fall back to single-record GETs to fetch the unaffected paths. Answers carry `Cache-Control: no-store,
no-transform` and the configured CORS headers. Each response has a strict 4 MiB
encoded JSON/base64 budget, including response framing and per-record overhead.
An individual record exceeding that budget is not read or base64-encoded; its
entry is `{ "path": "…", "status": 413, "etag": "\"<sha256>\"", "size": 4194304 }`
(with its actual raw byte size). Fetch such records via single-record GET. These entries
count as returned paths so pagination always makes progress. When `truncated` is true,
request the unreturned suffix of `paths` in the next batch. A home requires a new
call bound to that next batch's body. Clients can probe the route and use single-record
GET when an older relay returns 404 or 405.

## Run it

```sh
bun relay/server.js token       # a new bearer token and its SHA-256 (as before)
bun relay/server.js home-key    # a new home key: a private P-256 JWK. Keep it secret.
```

A plain 0.3 slot:

```sh
COLOPHON_RELAY_TOKENS="home=<token>" COLOPHON_RELAY_DATA=./relay-data bun relay/server.js
```

A 0.5 home. The account names this home in a member request whose `service.endpoints` is the
slot's public URL (it must be `https://`); that URL is the slot's `base`, and the call audience:

```sh
bun relay/server.js home-key > home-key.jwk        # once; chmod 600; never commit it
cargo build --target wasm32-unknown-unknown --release -p colophon-home-wasm
COLOPHON_RELAY_HOME_SLOTS="acct=<account ID>@https://home.example.org/v1/libraries/acct" \
COLOPHON_HOME_KEY_FILE=home-key.jwk                         \
COLOPHON_HOME_WASM=target/wasm32-unknown-unknown/release/colophon_home_wasm.wasm \
COLOPHON_RELAY_DATA=./relay-data  bun relay/server.js
# {"listening":{"host":"127.0.0.1","port":8787,"tls":false}}
curl http://127.0.0.1:8787/v1/libraries/acct      # {"protocol":"colophon/relay/3", ..., "home":{"member":"<ID>"}}
```

The `member` in that answer is the home's ID (the key ID of its signing key). Give the signing point
of the key (the JWK's `x`, `y`) and any agreement point to the host that appoints the home. The
home holds no account secret: no controller or member key, no PRF output, no seed (§13.1).

| Setting | Env | Default |
| --- | --- | --- |
| Listen host / port | `COLOPHON_RELAY_HOST`, `COLOPHON_RELAY_PORT` (0 picks a free port) | `127.0.0.1`, `8787` |
| Data directory | `COLOPHON_RELAY_DATA` | `./relay-data` |
| Config file | `COLOPHON_RELAY_CONFIG` or `--config` | none |
| Plain tokens | `COLOPHON_RELAY_TOKENS="slot=token,…"` (or `tokenSha256` in a config file) | none |
| Token-free slots (tests only) | `COLOPHON_RELAY_OPEN="slot"` | none |
| Home slots | `COLOPHON_RELAY_HOME_SLOTS="slot=<account ID>@<base URL>,…"` (config: `libraries.slot = {"home":true,"account":…,"base":…}`). Two home slots for one account at one base (after normalizing case and trailing slashes) are refused at start-up: replay tables are per slot, so one captured call could be taken once in each | none |
| Home key | `COLOPHON_HOME_KEY_FILE` (preferred) or `home.keyFile` in the config; `COLOPHON_HOME_KEY` (the JWK itself) is readable from the process environment, so prefer a file | required for a home |
| Home module | `COLOPHON_HOME_WASM`, or `home.wasm` | required for a home |
| Metrics | `COLOPHON_METRICS_TOKEN_SHA256` or `metrics.tokenSha256`: the SHA-256 of the bearer token that may read `GET /metrics` (counters, no names; see docs/self-hosting/docker.md, "Metrics") | off |
| Module memory bound | `COLOPHON_MODULE_MEMORY_MB` or `home.moduleMemoryMB`: an instance whose memory grew past it is replaced after the request (a WebAssembly memory never shrinks); at least 16 | `128` |
| Scheduler tick | `COLOPHON_RELAY_TICK_MS` or `tickMs` | `2000` |
| Other homes | config `resolve`: `{"https://other.example/v1/libraries/acct": "http://10.0.0.7:8787/v1/libraries/acct"}` (the endpoint an account names, to the URL to reach it) | the endpoint itself |
| Request rate | `limits.requestsPerMinute` (per address) | `1200` |
| Admission | config `admission` (relay/admission.js): a member's call whose signature fails is refused 403 `badSignature` before the module runs; calls are budgeted per key (`perKeyPerMinute`, `perKeyBurst`) and per signer, a member with all its links and agents (`perSignerPerMinute`, `perSignerBurst`), over which 429 `refused:window`; at most `maxInFlight` requests run at once and `maxQueue` wait at most `queueMs`, past which 503 with a jittered `Retry-After` (`retryJitterS`). History uploads, pending objects and the stream upgrade take no turn, and a request gives its turn back while its body arrives or its long poll waits. `{"enabled": false}` turns it off | `3000`, `600`, `6000`, `1200`, `32`, `2048`, `5000`, `9` |
| Records without effect | `limits.refusedBytesPerDay` and `limits.refusedRecordsPerDay`: the most a home takes in a day, from one writer of a 1.0 library, of records that the law refuses or whose writer may not write there now. One member hands in at most 4 times as much of them, whoever wrote them, and the whole library takes 16 times. Over a limit the home answers 429 `{"result":"refused:overQuota"}` with `Retry-After`. Keys that the law's `sensitive` or `amend` names hand in without limit. Not kept: a restart starts the day again | `16777216` (16 MiB) and `2000`; `0`: none |
| Slot quota | `limits.slotBytes` (`COLOPHON_SLOT_BYTES` in the container): the most bytes of data one slot may hold. At a home slot only data counts (records under `ops/` and `history/`, live values under `state/`, blob chunks), and a data write over it answers 507 `{"result":"refused:overQuota"}`; the account's history, and everything the module stores, is never refused, and reads never are. A hosted home should set it | `0`: none |
| History quota | `limits.historyBytes` (`COLOPHON_SLOT_HISTORY_BYTES`): the most bytes of a home slot's history and the module's other files (authority entries, transitions, vetoes, receipts, heads). A history upload, pending objects, a forwarded head that would pass it answers 507 `{"result":"refused:historyQuota"}`, checked before anything commits; what the home appends itself, and every read, is never refused. Real account histories are far smaller: the default is a ceiling against abuse, not a plan limit | `67108864` (64 MiB); `0`: none |
| Disk reserve | `limits.diskReserveBytes` (`COLOPHON_DISK_RESERVE_BYTES` in the container): free space on the data directory's file system kept back for the account's history and the home's own upkeep, the smaller of this and a tenth of the file system. Below it every data write (records, live values, blob chunks, notice routes, join requests) answers 507 `{"result":"refused:diskFull"}` with `Retry-After: 60`, before its body is read or anything is stored; history uploads, pending objects and forwarded heads are still taken until less than a sixteenth of the reserve is free, and then refused the same way, with a message saying that nothing was stored. See "A full disk" | `536870912` (512 MiB); `0`: no check |
| Forwarding bounds | `limits.peerAnswerBytes` (the most decoded bytes read of one peer's answer; a longer answer is cancelled and the object offered again later), `limits.forwardPeersPerSlot` and `limits.forwardPasses` (forwarding passes running at once for one slot, and for the whole home; a peer left out gets its pass at a later tick, peers take turns within a slot and each pass of the scheduler starts from the next slot, so early ones cannot take every pass) | `1048576`, `8`, `64` |
| TLS | `COLOPHON_RELAY_TLS_CERT`, `COLOPHON_RELAY_TLS_KEY`, or `"tls":{…}` | off |
| CORS origins | `COLOPHON_RELAY_CORS_ORIGINS="https://app.example,…"` or `cors.origins`: each exactly `scheme://host[:port]`, lower case, compared whole; `*`, `null`, a path or a default port refuse start-up | none: no CORS header |
| Provisioning | config `provision` (below) | off |
| Push notices | config `push: {"apns": {"keyFile", "keyId", "teamId", "topics"}}`: the path of an Apple push key (`.p8`), its two IDs, and the bundle IDs of the apps to push to. For browsers, beside it or alone, `"web": {"keyFile", "contact"}`: the path of a key you make, and a `mailto:` or `https:` address for the browsers' push services to reach you at. See “Notices” | off |
| Private listener | `COLOPHON_PRIVATE_LISTEN=unix:/path/to.sock` (preferred) or `host:port`, or config `privateListen: {"path"}` / `{"host","port"}`: serves `/v1/provision` and `/v1/operator/*` only, and the public listener answers 404 for them (below) | none: the public listener serves both |
| Client address | config `clientAddress`: `{"header": "CF-Connecting-IP", "trustedPeers": ["127.0.0.1", "::1", "172.16.0.0/12"]}` (addresses or CIDR ranges; a `/0` or a range with host bits set refuses start-up) | the socket address |

**A full disk.** The relay reads the free space (and free inodes) of its data directory's file
system at most every five seconds (relay/disk.js), on its own timer and before a write. While less
than the disk reserve is free, `GET /healthz` still answers 200 (a restart frees no space) with
`"warnings":["disk low"]` (`"disk full"` once even the history is refused), `GET /metrics` has
`disk` (`level`: `ok`, `low`, `full` or `unknown`; `freeBytes`, `totalBytes`, `freeInodes`,
`reserveBytes`, and the counts `refusedData`, `refusedHistory`, `noSpace`), and the log says it
once each time the level changes. An `ENOSPC` or `EDQUOT` anywhere in a write answers the same 507
`refused:diskFull` with `Retry-After`, marks the disk full until the next reading, and loses
nothing: a staged file is removed, a change-log line that could not be written is written before
the slot's next change (the files and the index never part past it), a state committed whose files
could not all be stored is stored whole before the next commit and before a head is served, and a
reservation in the replay table that did not end stays pending and is decided from what is on
disk. Such an answer was not acknowledged: the write may or may not have taken effect, so read
before writing again. The home takes writes again by itself once space is freed. A revocation is
never lost: it is refused only when even the history has no room, and then the client is told to
send it again, here later or to another home of the account.

**Provisioning.** A home slot serves one account, by its account ID, from before anything is
uploaded. Its first upload is accepted only if it starts with the genesis whose digest is that ID;
anything else is refused and nothing is held. The relay refuses to start a home slot with no
account, or one whose stored state belongs to another account or another home key. A slot is
made in one of two ways:

- The operator configures it (`COLOPHON_RELAY_HOME_SLOTS` or `libraries`), and restarts.
- An app (or an agent the operator has granted, see "Provisioning by a grant" below) creates it,
  with no restart, at the door `POST /v1/provision` when `provision.enabled` is true. The body is `{"slot","base","account"}` with `Content-Type: application/json` and a
  `Content-Length`, as the test apps send it. The answer is 200 with the home's signed member
  request (§9.1), JSON bytes: the account appoints the home with it. The home module builds and
  verifies the request and the home key signs it. The same `{slot, account}` again answers the
  same bytes. The row (`slot` to `{account, base, at, request, by}`) is written to
  `<dataDir>/provisioned.json` (staged, fsynced, renamed) before the answer, and read at
  start-up with the configured slots; a slot both configured and provisioned with different
  accounts refuses start-up. Provisioned slots are scheduled like configured ones.

**The table.** `provisioned.json` is read only when provisioning is on or a regular file of that
name is in the data directory. With provisioning off and no such file the relay reads, scans and
removes nothing of that name (a 0.3 slot called `provisioned.json` works as before; turning
provisioning on with it there refuses start-up until that slot is renamed). When provisioning was
on and is turned off (`enabled: false`) the table file stays: its slots stay served and the door
answers 404; keep `provision.prefix` set, since every row is checked against it. While
provisioning is or has been on, `provisioned.json` (and its staging files, `.provisioned.json.*`,
which the slot grammar already excludes) cannot be slot names; with gate `"grant"`,
`provision-replay` (the provisioning replay table's directory) cannot either. Each row's `by` says
who made it: `{"gate":"open"}`, `{"gate":"token"}`, or `{"gate":"grant","member","key","call"}`, any of them with `"kinds":[…]` when the operator named the kinds of data the library paid for
(the grant's member ID, the acting key's ID, and the call's digest); a row written before `by`
existed has none and reads as unknown. The table is never repaired: at start-up it is read up to
a bound (32 KiB of request per row, `max(maxSlots, 200)` rows), it must be exactly as the relay
writes it (no duplicate key, no other field, `by` one of the three shapes), and every row must
have a slot that matches `slotPattern`, `base === prefix + slot`, and a member request that the
module finds well formed, signed by this home's key, and naming the row's account and endpoint.
A bad table refuses start-up with a message naming the row.

**Signed library expiry.** The relay sweeps provisioned libraries with a verified expiry at
startup, on accepted provisioning requests and every 60 seconds while background ticks are
enabled. Only the library's signed deadline qualifies it for expiry. A suspended library is
left in place. The original library key can also sign a release for its slot's generation.

**Release, and a lapsed entitlement.** Only a slot that was never appointed, holds no genesis and
is not suspended is ever released (`unclaimedHours`); a slot counts as suspended when its marker is
on disk or its suspension's state is uncertain, whatever the state in memory says. A provision
that passes the door's first checks (for gate `"token"`, the address's share and the token itself;
for gate `"grant"`, the module's judgement of the call, membership included, over the operator
slot's state as it stands) sweeps such slots before
it is decided; a request those checks refuse starts nothing. A full home (`maxSlots`) with releases
under way waits for them, outside the lock, before it answers 507. The release takes the slot out of service
first, under the door's lock (new requests answer `refused:notProvisioned`, a waiting change feed is
woken and ended, a provision of the name and an operator call on it wait for the release to end),
then drains every request and scheduler pass still running on it outside that lock, so a slow
request on one slot never holds up the door or the operator API for others. Back under the lock it
checks that the row and the slot are still the ones it started from, and again under the slot's own
lock that nothing is held; only then is its directory renamed aside (`<dataDir>/.released-<slot>.*`,
removed after the lock is released, or at the next start-up after a crash) and its row removed, and
only then can the name be provisioned again. If an upload landed meanwhile, the release is abandoned and the slot
stays. An
appointed home keeps witnessing and receipting the account's authority history until its
revocation is final, whatever the grant's expiry or the state of a subscription: when an
entitlement lapses, the gate may stop new slots and the home may stop serving records, but it keeps
signing heads and receipting authority changes until the account revokes it, or it would block that
account's key changes. (Purchases are checked by the operator's provisioner in front of the token
door, which narrows a slot's `kinds` or suspends it on a lapse.)
A suspension through the operator API (below) keeps to this: it stops data writes only, and the
home goes on taking and receipting the account's authority changes, so a lapsed account can always
appoint another home and revoke this one.
The same holds for a grant: revoking a member that provisioned slots, or its expiry, stops its new
slots and leaves its slots alone. An appointed one keeps being witnessed; one never appointed is
released after `unclaimedHours`, as any other.

| `provision` field | Default | Meaning |
| --- | --- | --- |
| `enabled` | `false` | The door answers 404 when off, and every other answer is as without the setting |
| `prefix` | none, required when on (and while a table file exists) | The public `https://` URL prefix, ending in `/`: `base` must equal `prefix + slot`. Plain `http://` only to a loopback host, for tests; anything else refuses start-up |
| `maxSlots` | `200` | Provisioned slots this home holds |
| `perAddressPerHour` | `10` | New slots (open and token paths), refused tokens and requests no listed path takes, one client address may spend in an hour; separately, the grant requests from one address that may be refused in an hour (see below). The same slot provisioned again for the same account spends none and is never refused by it. Behind a private listener every request shares one address (a Unix socket's is empty): set it to the new slots the provisioner may make in an hour |
| `unclaimedHours` | `24` | A provisioned slot holding no genesis this long after it was made is released (its directory, then its row, removed) at the next provision or start-up, on the relay's clock |
| `slotPattern` | `^[a-z0-9][a-z0-9._-]{7,63}$` | Names an app may pick, besides the slot grammar |
| `gate` | `"open"` | Who may provision: `"open"` (anyone within the bounds), `"token"` (`Authorization: Bearer <token>` whose SHA-256 is `tokenSha256`; `bun relay/server.js token` prints one), `"grant"` (a call by a member of the operator account, below), or a list of them, such as `["grant", "open"]`. No value twice, and not `"open"` with `"token"` (open admits everything it would). Anything else refuses start-up |
| `tokenSha256` | none | 64 hex; required with gate `"token"`, compared in constant time |
| `operatorPerMinute` | `600` | Gate `"token"` only: authenticated operator API requests (below) the whole home takes in a minute; one share, held in no per-address table |
| `operatorRefusedPerMinute` | `10` | Gate `"token"` only: operator API requests with a missing or wrong token one client address may make in a minute |
| `operator` | none, required with `"grant"` | `{"account": "<64-hex ID>", "slot": "<slot>"}`: the operator account, and this home's own slot for it (configured or provisioned) |
| `audience` | none, required with `"grant"` | The door's canonical audience (§10.1), its own: for example `https://home.example/v1/provision`. Not a slot's base, nor `prefix + slot`; one per deployment, so staging's grants do not reach production |
| `grantMaxSlots` | `20` | Slots one grant may hold (made by it, claimed or not; a released slot frees its place) |
| `grantPerHour` | `30` | Verified calls one grant may make in a rolling hour (a new slot, the same one again, or one then refused with 409 or 507), counted from the durable replay table before any history work, so it survives a restart |
| `grants` | `{}` | Per-member overrides: `{"<member ID>": {"maxSlots": N, "perHour": N}}` |
| `grantAttemptsPerAddressPerHour` | `120` | Grant requests one address may make in an hour, charged before any verification (CI hosts share addresses, so it is separate from and higher than `perAddressPerHour`) |
| `replayRows` | `4096` | The provisioning replay table's hard cap, besides each grant's share of it |

| The door answers | When |
| --- | --- |
| 200 the member request | Admitted, or the same `{slot, account}` again |
| 400 `{"result":"malformed"}` | The body is not exactly `{"slot","base","account"}`, the slot breaks the grammar or `slotPattern`, `base` is not `prefix + slot`, or `account` is not 64 lower-case hex |
| 403 `{"result":"refused:noEntitlement"}` | Gate `"token"` and the token is missing or wrong, or no listed path takes the request (counted against the address's hourly share) |
| 403 `{"result":"<code>"}` | A grant's call is refused, with the core's code: `malformed`, `badSignature`, `refused:audience`, `refused:outOfScope`, `refused:revoked`, `refused:expired`, `refused:ended`, `refused:notNarrower`, `refused:window`, `refused:replay`, `refused:conflict`, `refused:fork`. Final: it never falls back to another path |
| 403 | The request carries an `Origin` not on the CORS list (checked before the body is read) |
| 405 | Not `POST` |
| 409 | The slot is held by another account, configured by the operator, or a directory of that name is in the data directory; or another home slot already serves the account at that base (checked before the call is reserved or anything is written) |
| 411, 413 | No `Content-Length`, or a body over 4 KiB |
| 415 | The media type is not `application/json` (checked before the body is read; a browser must preflight such a request, and only a listed origin's preflight succeeds) |
| 429 `{"result":"refused:overQuota"}` | A new slot, or a refused token, while the address is over `perAddressPerHour`, with `Retry-After` (a repeat provision of an existing slot is never refused so); for a grant request, the address is over its attempts or its refusals, the replay table is full, or the grant is over `grantPerHour`, each with `Retry-After` |
| 429 `{"result":"refused:window"}` | A grant over its share of the replay table, with `Retry-After` |
| 503 `{"result":"unavailable"}` | A grant request while the operator slot is not set up (not held, no genesis, not appointed, stopped), or its account's heads cannot be judged here |
| 507 `{"result":"refused:overQuota"}` | `maxSlots` are held, or the grant holds `grantMaxSlots` |

The gate is one function, `admitProvision` in `relay/provision.js`: every check goes through it,
and an entitlement presented in `Authorization` is added there, as one more path. `refused:closed` is reserved and
not produced. With provisioning on, a request to a slot this home does not hold answers 404
`{"result":"refused:notProvisioned"}` instead of the 0.3 answer, 401 `WWW-Authenticate: Bearer`.
So the answers tell the kinds of slot apart: an unknown name is 404, a configured token slot asked
without its token is 401, and a home slot answers `GET {base}` with 200. That is intended: slot
names are not secrets, and access is by call (or, at a 0.3 slot, by token), never by knowing a name.

**The private listener.** `COLOPHON_PRIVATE_LISTEN` (or `privateListen` in the config file)
starts a second, plain HTTP listener that serves the door (`/v1/provision`) and the operator API
(`/v1/operator/*`), and `/healthz`, and nothing else. The public listener then answers 404 for both,
as for any unknown path, before any check or body read. A hosted home runs gate `"token"` with
the private listener (and, in the container, `COLOPHON_HOSTED=1`): the door and the operator API
are then reached only from the operator's own side. The
token crosses it in plain text, so:

- Prefer a Unix domain socket: `unix:/run/colophon/private.sock` (`{"path": …}`). It is made mode
  0600 for the relay's user; a socket left by an earlier run is replaced, and anything else at that
  path refuses start-up. Nothing on any network carries the token.
- Otherwise `host:port` on a loopback or private address (127.0.0.0/8, ::1, 10/8, 172.16/12,
  192.168/16, fc00::/7, link-local): loopback, or a container-internal network the provisioner
  alone shares. A wildcard (`0.0.0.0`, `::`) or a public address refuses start-up unless
  `COLOPHON_PRIVATE_LISTEN_ALLOW_PUBLIC=1` (`privateListenAllowPublic: true`) allows it.

**The operator API, and read-only slots.** With gate `"token"`, the same token also lets the
operator's own tools (a billing service beside the home, say) make a home slot's data read-only and
writable again. Without gate `"token"` these paths do not exist: every one answers 404 as an unknown
path does.

| Request (`Authorization: Bearer <token>`) | Answer |
| --- | --- |
| `GET /v1/operator/slots?after=<slot>&limit=<n>` | 200 `{"slots":[{"slot","provisioned","suspended","generation"}…],"next"}`: every home slot, configured or provisioned, in name order, `limit` (1-1000, default 100) at a time after the cursor `after`; `next` is the cursor for the next page, or null at the end. A slot whose release is under way is left out. For a billing cutover: list, then suspend or resume each by its generation |
| `GET /v1/operator/slots/<slot>` | 200 `{"slot","provisioned","suspended","generation","standing"}`: `provisioned` is whether the door made the slot (false for a configured home slot), `suspended` whether its data is read-only, `generation` an opaque string that changes whenever the name is released and provisioned again (it is the same across restarts), `standing` this home as the account's verified history names it: `unappointed` (no history uploaded yet), `home`, `revocationPending` (revoked by an activation not final yet), `revoked`, `notHome`, or `unknown` when the history cannot be read now. Only the account's controllers can revoke a home, so an operator may act on that revocation |
| `POST /v1/operator/slots/<slot>/suspend?generation=<g>` | 204: the slot's data is read-only, durably, before the answer. Again: 204 |
| `POST /v1/operator/slots/<slot>/resume?generation=<g>` | 204: the slot takes data writes again, durably. Again: 204 |
| `PUT /v1/operator/slots/<slot>/kinds?generation=<g>` | Body `{"kinds":[…]}`: 1 to 16 kinds of data the slot's library has paid for (`podcasts`, `books`, `saved`, `notes`, or `"*"` for a rented home's whole library), as the operator's provisioner learns of a purchase, a change or a lapse. 204, durably, before the answer; the generation does not change. 409 `refused:staleGeneration`, 400 `malformed`. Only a slot the door provisioned. The token door may also name them at once: `{"slot","base","account","kinds"}`. A slot with kinds refuses a data write (`PUT records/ops|state|history/<author>/<namespace>/…`) whose namespace is of another kind with 403 `refused:noEntitlement`, after the call is judged (the call is spent). `listening.*` is podcasts; `reading.books` and `reading.projects` books; `reading.saved` saved; `notes`, `marks` and `connections` notes; `library` and `library.*` are always written; any other namespace only under `"*"`. Authority, pending objects, heads, blobs and deletes are never refused, so a lapsed library can still move or tidy up. A slot without kinds takes every kind; `GET .../<slot>` shows `kinds` when set |
| `GET /v1/operator/slots/<slot>/library/head\|authority\|pending` | The slot library's authority as `GET /v1/libraries/<slot>/head\|authority\|pending` serve it to a member (`authority` and `pending` take `after` and `limit`), for the operator's checker to verify a member's call (a `colophon.membership` proof) when the library's history is not public: point `HomeAuthority` at `<origin>/v1/operator/slots/<slot>/library` with a transport that adds the token. Only GET; 404 `refused:notProvisioned` for a slot this home does not hold; 503 before the first upload |
| `DELETE /v1/operator/slots/<slot>?generation=<g>` | 204: the slot's data and its row are removed, by the release path (an appointed slot too), and the name may be provisioned again with a new generation. Only a slot the door provisioned (a configured one: 409 `refused:configured`), at that generation (409 `refused:staleGeneration`), already suspended (409 `refused:notSuspended`). A name the home does not hold: 404 `refused:notProvisioned` (a delete already done). 503 `unavailable` with `Retry-After` when the slot could not be removed now |

The door's 200 carries the slot's generation in a `Colophon-Slot-Generation` header, read in the
same decision as the member request (the body is unchanged): a provisioner keeps it from there,
with no separate read that could see a name released and provisioned again meanwhile. A suspend or resume names
it, and it is compared under the door's lock: a command for a library whose name has since been
released and provisioned again (another library) answers 409 `{"result":"refused:staleGeneration"}`
and changes nothing.

No body is read. Refusals, in this order: 405 for another method (`Allow` names the one); 403 for
an `Origin` not on the CORS list; then the token, compared in constant time against `tokenSha256`
as at the door (it is 256 random bits, so it is checked before any limit): a missing or wrong one
answers 403 `{"result":"refused:noEntitlement"}`, or 429 `{"result":"refused:overQuota"}` with
`Retry-After` once its address is over `operatorRefusedPerMinute`; a right one answers 429 only
once the home's `operatorPerMinute` is spent. Refused traffic from any address, the operator's own
included, never spends the operator's share, and a full table of refused addresses never refuses
the operator. Then 400 for a query that is not exactly one `generation` on a change (or any query
on a read); 404 `{"result":"refused:notProvisioned"}` for a name that is not a home slot of this
home (unknown, a 0.3 slot, or released); 409 `refused:staleGeneration`. The token is checked
before the slot is looked up.

A suspended slot keeps everything it holds and serves every read: `GET {base}`, the head, the
history and pending objects, records and blob chunks, the change feed and its long poll. Every
data write answers 403 `{"result":"refused:subscriptionLapsed"}` and stores nothing: a record, live
value or blob chunk `PUT` (after its call is judged, so a request with
no call is still challenged with 401), and a forwarded head `PUT {base}/records/heads/<id>.json`.
The account's authority history is never held back: a history upload `POST {base}/authority`
(member, keyring and home changes) and `POST {base}/pending` (transitions, vetoes and receipts) are
taken and receipted as always, so a lapsed account can still appoint another home, move its data
there and revoke this one. The check is made under the slot's lock, where every write commits, and
a suspension is taken under the same lock: a data write admitted before it ends before the 204, and
none commits after. The home's own upkeep goes on (it records due entries, signs heads,
renews its lease and forwards to the account's other homes), so its head stays fresh for readers.
Forwarding is not stopped for a suspended slot: what it carries is the account's authority history
and its receipts, which another home needs to take over; it is bounded like every slot's (above).

The suspension is the file `<dataDir>/<slot>/suspended.json` (`{"suspended":true,"at":<ms>}`,
staged, fsynced and renamed into place, then the directory fsynced; a resume removes it and fsyncs
the directory); its presence is the state. If any step fails, the request answers 500 and the state
is uncertain: data writes stay refused until it is reconciled under the slot's lock (the marker's
presence read from disk, and the directory fsynced, so memory and a restart agree), which the next
data write or `GET` does first; a data write whose reconciliation fails answers 503
`{"result":"unavailable"}`. A retried suspend or resume redoes every step, so its 204 always means
the intended state is durable. The suspension survives a restart, and a restart with gate `"token"`
turned off (the slot stays read-only; turn the gate back on to resume it). It is never deleted
except with the slot's directory, and a suspended slot is never released as unclaimed. Nothing is
ever deleted by a suspension.

**Provisioning by a grant.** Gate `"grant"` lets a key the operator's own Colophon account has
delegated provision, within bounds, revocable alone: a test rig or agent is granted once and then
runs unattended, with no shared secret. It is operator behaviour of this home, not protocol: it uses
only a member grant whose terms carry `services` (§10.1), a call (§12.2) verified by §12.3 with a
§12.4 replay table, and a revocation (§9.5).

- *The operator account* is one of this home's own slots (`provision.operator.slot`), whose
  account is `provision.operator.account`; this home is its home. So the home holds its verified
  history and signs its heads, and judges a call over that slot's state with no fetching and no
  new trust path. Keep this home the account's one home (the 0.5 default): with more homes and
  `headQuorum` above 1, this home lacks their fresh heads and every grant request is 503. Start-up
  refuses gate `"grant"` without `operator` or `audience`, an operator slot configured or
  provisioned for another account (or a 0.3 slot), and an audience that is not a §10.1 audience or
  is a slot's base. An operator slot named but not set up yet is not a start-up failure: grant
  requests answer 503 until it is.
- *A grant* is an ordinary member of the operator account, one per agent or rig (so each is revoked
  alone), admitted by §9.2 with terms such as
  `{"services":[{"audience":"https://home.example/v1/provision","purposes":["home.provision"]}],
  "expires":"2026-12-19T00:00:00Z","depth":1,
  "conditions":[{"any":[{"prefix":["args.slot","ci-"]},{"not":{"prefix":["args.slot",""]}}]}]}`
  and a label naming it ("later CI on omarchy"). A grant's conditions bind every call its member
  signs, including its reads of the operator account at this home (§12.3 step 7), which name no
  slot; so the condition says "the slot starts with `ci-`, or the call names no slot". A bare
  `{"prefix":["args.slot","ci-"]}` is false for those reads and leaves the rig unable to sync. The terms bound it: this home only (the audience), this
  door only (the purpose), until `expires` (and each link's), slot names (`conditions` on
  `args.slot`, `args.account`), and further delegation (`depth`; a link's key counts against its
  member). How many slots and how often are this home's settings (`grantMaxSlots`,
  `grantPerHour`, `grants`), per member ID, so a grant's links share its limits. The home-wide
  `maxSlots` still caps them all.
- *The request* is the door's usual body with `Authorization: Colophon <base64url call>`. The call
  names the operator account, a member signer (its own key, or one to four links under it),
  `audience` = `provision.audience`, `purpose` = `home.provision` exactly, and `args` = exactly the
  body `{"account","base","slot"}`. The module (op `provision_access`) checks, in order:
  parse; possession (the signature under the call's key, `badSignature`); then, before any history
  work, the account, the audience, the purpose, `args` equal to the body, that the signer is a
  member, its grant's `grantPerHour` (429 `refused:overQuota` with `Retry-After`, from the durable
  replay rows), and that the signer is not this home itself; then the core's `verify_call` with no
  home endpoints and no controller purposes (a controller's call is `refused:outOfScope`: a
  controller's key is for authority, delegation is a member grant). The checks before history work
  run first without the operator slot's lock, so a call they refuse never waits for, or holds up,
  an upload to that slot.
- *Order and durability.* The door holds the operator slot's lock from the verification until the
  row is durable, and an upload to that slot waits for it (and it for an upload): a revocation the
  home has accepted is seen by every later verification, and none verified before it commits after
  it. Then: reserve the call in the provisioning replay table (`<dataDir>/provision-replay`, its
  own, in the same durable format as a slot's, so syncing the operator account and provisioning
  never share rows or shares), write the slot's row naming the call's digest, complete. A
  reservation left pending by a crash is resolved from `provisioned.json` at start-up: completed if
  a row names its digest, else abandoned; never by running it again. The same call again is
  `refused:replay`; a fresh call for an already provisioned `{slot, account}` answers the same bytes
  and counts against its grant's rate (not its slots). A verified call refused with no effect (409:
  the slot is held or in use; 507: the home or the grant has no room) is recorded too, completed,
  so it spends its grant's rate like an admitted one (and is then a replay).
- *Per-address limits.* Every grant request is charged first against
  `grantAttemptsPerAddressPerHour`. A grant request refused before or by the verification (a
  malformed body, a bad call) counts against that address's own grant share of
  `perAddressPerHour`; once that is spent, its grant requests are refused before the module runs.
  An admitted one counts against nothing per address (CI agents share addresses; an admitted
  request is bounded by its grant). A 503 counts against nothing.
- *Gate lists.* With `["grant", "open"]` or `["grant", "token"]`, a request with
  `Authorization: Colophon …` takes the grant path, and its refusal is final (no fallback); a
  `Bearer` takes the token path when `"token"` is listed; anything else takes the open path when
  `"open"` is listed, else 403 `refused:noEntitlement`. Each path keeps its own bounds: grant
  requests their grant and the limits above, open requests `perAddressPerHour`, all `maxSlots`.

*Issuing a grant.* Whoever may admit members to the operator account (a controller with
`approve`, under the account's member rule) approves the agent's own member request with services
terms like those above; nothing new in the account. The agent keeps its member key (Keychain, or a
0600 file on a CI host), syncs the operator account from this home like any member, and signs a
fresh call per slot. A suggested setup: the operator account's `control` and `recover` keys are the
person's; one `approve`-only controller (added by an ordinary keyring entry, which cannot change
controllers) is held by the agent that issues and revokes test grants.

*Revoking a grant* is revoking that member in the operator account, from any of the operator's
devices, and uploading the entry to this home: it takes effect here at once (§12.3 step 5), so a
grant outlives its revocation here by no more than the time between signing the revocation and
uploading it. `endSessions` of the member ends its links (`refused:ended`). The grant's slots are
left alone (the lapsed-entitlement rule above). Accepted and documented: a stolen grant can hold up
to its `grantMaxSlots` permanently by claiming them at once, since appointed slots are kept; keep
the defaults small.

*Seeing what was provisioned.* `bun relay/server.js provisioned <config>` reads the table and the
slots without changing them (the relay may be running) and prints, per slot: the account, when it
was made, `by` (for a grant, the member ID, the label the operator account gives it, and whether it
is revoked now), and whether it is claimed (appointed or holding a first upload). It needs the home
module (`COLOPHON_HOME_WASM` or `home.wasm`).

*Self-hosting.* A person with no operator account uses `"open"` (bounded by `maxSlots`,
`perAddressPerHour` and the release of slots nobody claimed) or the single `"token"`, which is for
an operator's own tools and one-person homes only. There is no list of tokens: labelled tokens
would be a second credential scheme beside the keyring. No app ships a provisioning secret: a
token built into an app is everyone's. A person's own app has two honest paths: a home whose gate
is `"open"`, or a paid home whose operator puts a provisioner in front of the token door, which checks
the library's purchase and names the slot's `kinds`. The grant gate is for agents and rigs the operator chooses, not
for the public. On an `"open"` home only the bounds stop one script from taking every slot: slots
nobody claimed free themselves, appointed ones are real accounts and stay. That is acceptable for a
wipeable staging home, not for a production one.

**The client address.** The per-address request limit and `perAddressPerHour` count against one
address, from one function. By default it is the socket address. Behind a proxy (behind a tunnel,
every request comes from 127.0.0.1) set `clientAddress`: the
header is read only when the socket peer is in `trustedPeers`; from a trusted peer a missing or
malformed header (a list, two headers, not an IP address) counts against one shared bucket, never
an unlimited one; from any other peer the header is ignored. The address is used for limits only,
never for access.

**CORS and caching.** Every answer, whoever writes it, carries `Cache-Control: no-store,
no-transform` and no `Content-Encoding`; with a CORS list, `Vary: Origin`, and for a listed
origin `Access-Control-Allow-Origin` and `Access-Control-Expose-Headers: ETag, Retry-After,
WWW-Authenticate` (never `Allow-Credentials`). `OPTIONS` is answered before any slot, call or
rate work: 204, with the allowed methods (`GET, POST, PUT, OPTIONS`, or `DELETE, OPTIONS` for one notice route) and headers
(`Authorization, Content-Type, If-Match, If-None-Match`) and `Access-Control-Max-Age: 600` for a
listed origin's preflight.

**Clients must send `Content-Length`.** A body without one is refused with 411. A proxy that passes
chunked bodies through (some tunnels do) reaches the relay as 411.

**Credentials.** A home slot verifies signed calls sent in `Authorization: Colophon <call>`.
The 0.3 storage relay uses `Authorization: Bearer <token>` on slots configured with a token.
Those storage slots lack the `/head`, `/authority` and `/pending` endpoints used by a home session.
The home key
comes from a file (or the environment) and is imported as a non-extractable WebCrypto key, after
checking that its `x`, `y` are the public half of its `d`: it is never logged, served or written
to the data directory. `COLOPHON_RELAY_CLOCK_FILE` replaces the clock with the milliseconds in a
file. It is a test hook: it works only when the relay is started with `--test-clock`, and the
relay refuses to start with it otherwise. With `--test-clock` a line `tick` on the relay's stdin runs one
scheduler pass over every home slot and answers `{"ticked":true}` on stdout when it is done; with
`COLOPHON_RELAY_TICK_MS=0` (no timer) a test publishes heads only when it asks, and never waits on
real time. Without `--test-clock` stdin is not read.

Production use is over TLS (directly, or behind Caddy/nginx or Tailscale, as for the 0.3 relay:
pass `Authorization`, `If-None-Match`, `If-Match` and `Content-Length`, do not buffer bodies).

A container image configured by environment variables, with its key, token and data on one
volume, is described in [`docs/self-hosting/docker.md`](../docs/self-hosting/docker.md).

## What a home serves

At `{base}` (`/v1/libraries/<slot>`), a home adds the endpoints from 0.5 §14 and the
proposed 0.6 batch read to the 0.3 endpoints (`changes`, `records/...`).

| Request | Answer |
| --- | --- |
| `GET {base}` | 200 as 0.3 plus `"home":{"member":"<ID>"}` |
| `GET {base}/head` | 200 the latest head this home signed, after producing the due one (§13.3); 503 with `Retry-After: 1` when a head is due and cannot be signed yet (the clock has not passed the latest head's `issued`, or the history stops at a fork): the older head is never served in its place; 404 if none. Public. The same at `records/heads/<this home>.json`. |
| `GET {base}/readers` | Who follows the library. See [Who follows the library](#who-follows-the-library). |
| `POST {base}/records/batch` | Ordered per-path results under a single `colophon.home.read` call. See [Batch record reads](#batch-record-reads). |
| `GET {base}/authority?after=&limit=` | 200 `{"entries","receipts","more"}`, 1–64 from `after + 1`, under 13.4; `receipts` holds the receipts of a successor genesis. At a fork: the prefix, then every candidate held from the fork's seq, in seq then digest order |
| `POST {base}/authority` | `{"from","entries","receipts"}`: 200 `{"head","receipts"}`; 409 with the current head; 421 `{"endpoints"}` from a non-primary home; 422 `{"result"}`. No credential needed. |
| `GET {base}/pending?after=&limit=` | 200 `{"objects":[{"seq","digest","kind","envelope"}],"more"}` under 13.4 |
| `GET {base}/pending/{digest}` | 200 `{"envelope","receipts"}`; 404 |
| `POST {base}/pending` | `{"objects":[…]}`, 1–16: 200 `{"receipts"}`; 422 a JSON array with the result string of each refused object, in request order. Receipts in a batch are taken first, so an object later in it finds them. No credential needed. |

**Before it is appointed** a home serves nothing it holds. It exposes its identity at `GET {base}`
and accepts admission requests such as `POST {base}/authority` and `POST {base}/pending`.
**Once appointed**, access decisions follow the Rust module's rules (§13.4, §14):
the head (`/head`, `records/heads/*`) is public; the history (`authority`, `pending`, and
`records/authority/`, `transitions/`, `vetoes/`, `receipts/`) follows `policy.history`: `public`,
or a call; records, blob chunks and the change feed always need a call. A call is
`Authorization: Colophon <base64url call envelope>`, verified under §12.3 with `{base}` as the
audience, and bound to its request: its `args` are exactly
`{"method": <HTTP method>, "path": <path and query relative to {base}, as sent>, "body": <hex SHA-256 of the body>}`,
its purpose `colophon.home.read` for GET, HEAD and `POST /records/batch` (`colophon.history.read`
is also accepted for GET and HEAD on history paths only) and `colophon.home.write` for writes.
A current member may write records, live
values and blob chunks under its own author ID in namespaces its terms grant; a revoked member is
refused as soon as the revocation is in the history the home holds. Refused: 401 with
`WWW-Authenticate: Colophon` when there is no call, 403 `{"result":"<§1 code>"}` for a call that
is refused (another request's call is `refused:outOfScope`, another audience's
`refused:audience`), 429 `{"result":"refused:window"}` with `Retry-After` when that caller (a
member or controller, with all its link keys) is over its share of the replay table; other
callers are not affected.

**First upload.** `POST /authority` with the history from seq 1, the provisioned account's genesis
first, keeps each entry that verifies; entries up to the one that appoints this home are judged by
§8 alone (an account created long ago can appoint a new home), and the clock and receipt-window
rules apply from the appointment on. `receipts` in the request holds receipt envelopes only.

**What the home does by itself**, on its own clock, every tick: it appends the determined `activate`,
`vetoed` and `final` entries when they are due (the exact bytes come from the Rust code that a
host's own account uses); signs a head when one is due (at least every
`headMaxAge / 2`, and for every new entry); keeps a serving lease (`alive.json`: it may serve until the lease's end and renews it
before then, writing it durably at start-up before it listens; at start-up the module closes the
serving interval at the last lease's end, never earlier, §13.1); and forwards what it stores to the account's other
current homes: each listed transition, veto and receipt to `{peer}/pending`, a transition or veto
together with the receipts it holds of it (so a peer judging a late veto holds the in-window
receipt), their receipts of what it sent come back and are admitted; its heads to
`PUT {peer}/records/heads/<its ID>.json` (never one it is due to replace), and the entries of
its history after that peer's latest head to `POST {peer}/authority`, so a peer holds every
recording entry this home appended and can sign a head over it (otherwise, at `headQuorum` 2, a
home whose only head covers its own `final` would leave the other home waiting for ever). Before
any head is produced the home appends what is due at its clock. An object a
peer did not take (a transient refusal such as `unavailable`, or any status or result the module
does not read as delivered or permanently refused) is offered again every pass while this home
still lists it. When a peer refuses a head with 422, the relay waits two seconds before
retrying that exact head. The refusal does not count as delivery. A different head, a
successful entries upload, a 421 request for a covering head or a clock that moved back
allows an immediate retry.

**Idle passes are skipped.** A pass that records nothing, asks for no receipt and signs no head
is also told by the module when the same state could next give something else (`wakeAt` from
`record_due` and from `head_request`): the earliest due time of a held transition, the time a
held candidate is judged again, a head ahead of the clock that becomes usable for a `final`, and
half of `headMaxAge` after the latest head (or this home's own expiry). Until the earlier of the
two, while the state is unchanged and the clock has not gone back, a pass makes no module call
for the slot (the status it read is reused for forwarding), and a peer whose last pass found
nothing due (no new or backlogged object, no entry, its head already taken or waiting for
the 422 retry) gets no pass until the retry or the end of the quiet, whichever comes first. The
first pass at or after that time runs as before, so time-driven work is done no later than it was
every tick. Where the module gives no bound (a held veto, a transition due but not recorded, a
fork, a stop, a refused recording) every pass asks again, as before. The serving
lease is still renewed on its own schedule.

**Forks** (§8.6). A non-primary home stores a valid entry at a seq it holds when a primary head
covers it, and keeps a current home's head over another digest at a held seq as fork evidence (at
most four per home); holding two candidates it stops at the fork: it serves both, signs no head,
answers `refused:fork` (422) to entries and transitions that depend on either branch, and takes a
`resolve` (judged on the branch it is anchored on), its vetoes and receipts, and the `activate`
that settles the fork. The primary stores the first valid entry per seq (409 for another). An
entry file whose seq another candidate comes to stand at is replaced.

**A home that was offline.** At a non-primary home, an immediate entry a primary head covers is
stored however far its `issued` is behind the home's clock (the primary applied the clock rule);
the head may name a later entry of the same upload. A home's serving interval closes at the end
of the last lease it recorded (uptime is never under-recorded; whatever is uncertain counts as
serving), so an `activate` of a transition whose window fell wholly while it was down is stored.

**Notice routes and the stream** are available on home slots. See “Notices” and “Stream” below. Nothing of a session frame or a stream ticket is ever stored.

## Storage layout

Run one relay per local data directory. The relay writes `.relay.lock` with its PID and,
where available on Linux and macOS, the boot ID and process start time. After a crash it
can reclaim the lock and its `.reclaim` marker when the PID is gone, the machine rebooted,
or the PID now names a different process. A live PID with missing or inconclusive identity
information keeps the lock regardless of age. Confirm the old relay is stopped before
manually removing a lock. Containers also use a [volume lease](../docs/self-hosting/docker.md#one-container-per-volume).

```
<dataDir>/<slot>/meta.json        {"instance": "<random>"}: cursors are bound to it
<dataDir>/<slot>/log.jsonl        append-only change log: {"path","size","sha256"} per line
<dataDir>/<slot>/records/...      the files, at their spec paths (below)
<dataDir>/<slot>/tmp/             staging for atomic writes
<dataDir>/<slot>/home-state.json  home slots: the Rust module's opaque, versioned state
<dataDir>/<slot>/replay.log       home slots: the call replay store, append-only (a reservation line,
                                  fsynced before any effect; a completion line after it)
<dataDir>/<slot>/forward.json     home slots: what each other home has been sent
<dataDir>/<slot>/alive.json       home slots: the serving lease's end (serving intervals, §13.1)
<dataDir>/<slot>/routes.json      home slots: registered notice routes (includes private addresses)
<dataDir>/<slot>/readers.json    home slots: who follows the library (app names and versions)
<dataDir>/<slot>/notices.jsonl   home slots: durable queue of public notice metadata
<dataDir>/<slot>/notice-commit.json  home slots: temporary journal for crash recovery of a queue append
<dataDir>/<slot>/push.json       home slots with a push key: the last notice taken from the queue, and the pushes still to send
<dataDir>/<slot>/suspended.json   home slots, only while read-only (the operator API)
```

Home slots add `authority/<8 digits>.json`, `transitions/<digest>.json`, `vetoes/<digest>.json`,
`receipts/<object digest>/<home ID>.receipt.json` and `heads/<home ID>.json` to the 0.3 paths.
`home-state.json` is the commit point: every operation computes the next state in the module, the
relay writes it atomically (staged file, `fsync`, rename), and only then stores the files and signs
what remains to be signed, all under one lock. The files are derived from the state; on start,
before anything is served, they are reconciled with it (a missing file is written, a head file
older than the committed head is replaced). History reads come from the state, under the same
lock, so no reader sees an entry before its file. A reservation left pending by a crash is
resolved at start-up from its effect: completed if the record it wrote is there, abandoned
otherwise; the row stays, so the call is a replay either way. A request that fails admission stores no file
(its state change, such as a first-seen time or a permanent late decision, is kept, as §13.1
asks). A receipt is signed once per object: the module hands the relay one signing request per
object and refuses a second.

The 0.3 guarantees hold as before: immutable files are staged, `fsync`ed and `link(2)`ed into place
(an existing one is never replaced; identical re-PUTs answer 200, different bytes 412), `state/`
replacement needs `If-Match`, blob chunks must hash to their name, paths follow the grammar (a
home slot's grammar is the 0.5 one; `requests/` is not a 0.5 path), symlinks are refused, bodies
above their limit are 413 before anything is read, and a torn log or a changed file gives a new
instance ID so old cursors answer 410. A home compares the raw path before the query with the
routed path and answers 400 for percent escapes, backslashes, empty segments, dot segments or a
different spelling.

By default an authority POST takes up to 64 entries within 4 MiB (`limits.authorityBodyBytes`).
A pending POST takes up to 16 objects within 10 MiB (`limits.pendingBodyBytes`). Batch reads
accept up to 64 KiB and notice-route registration accepts up to 4 KiB. Stream ticket requests
and WebSocket upgrades take no HTTP body.

The relay counts an upload's bytes as they arrive, until its handler finishes; a declared length
takes no room. The process defaults to 10 MiB of uploads at once for data, and as much again for
the history (`authority`, `pending`), so neither keeps the other out (`limits.inFlightBodyBytes`),
and to four at once of each kind per client address (`limits.bodyRequestsPerAddress`). A request
larger than the whole budget receives 413. When there is no room, the address that holds the most
gives way with what is still arriving, and that upload receives 503 with `Retry-After`; an upload
that would itself hold the most is refused the same way. One that sends nothing for ten seconds
receives 408 (`limits.bodyIdleMs`). Protected record PUTs require a call declaring a body
digest before the relay buffers the upload. The module checks the digest against the received
bytes under the slot lock. Each home slot defaults to 1,200 requests per minute per address and
65,536 replay rows.

Peer forwarding requires an HTTPS hostname on the default port. The relay checks every DNS
answer, connects directly to a checked address and verifies TLS for the appointed name.
Redirects and URLs containing credentials are refused. Authority uploads that receive 413
are split into smaller, contiguous batches. Set `COLOPHON_PEER_ALLOW_PRIVATE=1` only where
account owners are trusted to select internal destinations. This permits private addresses,
IP literals, HTTP and non-default ports, including the loopback two-home harness.

## How it is built

`relay/home.js` is I/O: sockets, files, the clock, the home's key, timers, calls to other homes. It
writes no verifier rule. It calls `crates/colophon-home-wasm`, a small Rust crate over
`colophon-core` (admission, vetoes, receipts and caps in `history::home`, the history verifier,
`calls`, `heads`, the engine's path grammar, and `Account::record_due` for the recording entries)
built to WebAssembly with a **plain C ABI**: `colophon_alloc`, `colophon_free` and `colophon_home`
over pointers and lengths, one JSON request in and one JSON response out. No wasm-bindgen and no
generated glue: `relay/home.js` instantiates the module with `WebAssembly.instantiate`, so
nothing but a Rust toolchain with the `wasm32-unknown-unknown` target is needed to build it.

```sh
cargo build --target wasm32-unknown-unknown --release -p colophon-home-wasm --locked
# target/wasm32-unknown-unknown/release/colophon_home_wasm.wasm
```

The module is pure: the host passes the time and the state, signs only what a response lists
under `sign` (receipt bodies, head bodies) and gives each signature back. It never sees a private
key. A module that traps is dropped and a new instance serves the next request.

The relay and the module ship together, and some answers rely on that: an answer that changes
nothing (`record_due`, `head_request`) carries no `state` (the host keeps its own); an allowed
record `access` names the record's `kind`; and `access` takes a principal's replay rows as two
counts (`signerLive`, `signerOldest`, answering `drop: []`) only from a host whose module says
`replayCounts: true` in `limits`. A host with an older module sends every row as before.

## Tests

```sh
cd relay && bun test      # the 0.3 relay's tests, and the home slot's: bounds, paths, no credential, rate limit
cargo test -p colophon-home-wasm --locked   # the module, and the relay as a process with the real engine
```

`cargo test -p colophon-home-wasm` starts this relay with `bun` and drives it over localhost HTTP
with the engine's sans-IO exchange (the two journeys of `v05_engine_journeys.rs`, the listening
and the reading one, against the real relay instead of the simulated home), and the cases only a
home has: a transition receipted, due, activated and final across two homes at `headQuorum` 2,
primary-home ordering (421), a veto in time, a late and a forged object, an unauthorized read, a
replayed call and a call for another audience, a head the §13.3 guard refuses, and a restart in
the middle. It also runs the kill loop (`v05_relay_kill.rs`: at least 200 SIGKILLs at random points of a
journey, some inside `record_due`, with state, storage, heads and receipts checked after each
restart) and the attacks of the 2026-11-15 check.

`scripts/test-home.sh` builds the home module and runs every home test: the Rust tests that start
this relay as a process (`crates/colophon-home-wasm/tests`, including the kill loop) and `bun test`
here. **CI runs that script.** With `CI` or `COLOPHON_REQUIRE_RELAY=1` set, a missing Bun or module
fails those tests; otherwise they are skipped with a printed `SKIPPED:` line naming what is missing.

## Notices

A host registers delivery routes with each home (§17.5). Use `Authorization: Colophon <call>`
with the slot's base URL as the audience. Bind the call to the method, the path relative to
that base, and the lowercase SHA-256 digest of the request body (empty bytes for GET and DELETE).
The `kind` is one of `push`, `email`, `sms`, `webhook` or `other`. The `address` is the delivery
destination and `reaches` describes the device or service reached.

| Request | Purpose | Result |
| --- | --- | --- |
| `POST {base}/routes` with JSON `{"kind","address","reaches"}` | `colophon.home.write` | 201 `{"id"}` on creation, 200 `{"id"}` when it replaces the caller's route for that kind and address |
| `DELETE {base}/routes/<route ID>` | `colophon.home.write` | 204 on removal or 404 when absent |
| `GET {base}/routes` | `colophon.home.read` | 200 with `{"routes":[{"id","kind","reaches","by"}]}` |

**Route IDs reveal no address.** An ID is the HMAC-SHA256, under the slot's secret route key,
of the principal, `kind` and `address`. The key is 32 random bytes kept in `routes.json` and
never served. A reader of the list cannot test guessed numbers or emails against the IDs, and
the same address registered by two principals gives two unrelated IDs. A `routes.json` in the
unshipped W2 layout is re-keyed on load.

Route upkeep (listing, and changing one's own routes) is open to every current controller,
including recover-only and suspended ones. A current member can use its own key, and member
links need explicit service grants. `by` identifies the registering principal as
`controller:<ID>` or `member:<ID>`. **A principal deletes only its own routes**: another
principal's route answers 403 `{"result":"refused:notGranted"}`. Each principal holds at most 8
routes, and the slot at most 64; a new route past either cap answers 507
`{"result":"refused:overQuota"}`. The home module derives the ID and decides ownership, caps and
the route's form. It checks the address per kind; a `webhook` must be `https://` to a public DNS
name, with no IP literal, port, user information or local-only name. It also requires that
`reaches` does not contain the address. The route list omits delivery addresses. POST takes an
`application/json` body up to 4 KiB. The home stages, fsyncs and renames the route file before
acknowledging a change. Routes of a principal that is no longer one are dropped on the next
authority commit.

**Push to an Apple device.** With `push.apns` set, the home tells the registered devices of a change
that waits: it runs out a delay, and someone may stop it until then. `GET {base}` names the apps it
can push to, and each notice goes to the `push` routes registered when it was queued whose address
is `apns:<production|development>:<bundle ID>:<device token in hex>`. A push is tried again until the
change's deadline, across restarts. An address Apple calls dead loses its route. The key is read
from its file at the start and is never logged.

Apple gets the device token, the bundle ID, the kind of event, a readable alert (“A change to your
library is waiting”), the expiry and the collapse identifier, which is the change's digest. The
payload holds no library ID, person, key ID or record content. The home knows the account, who
registered the route, its address and label, and the change's digest and time.

**Push to a browser.** It needs no account anywhere, only a key of your own:

```sh
openssl ecparam -name prime256v1 -genkey -noout -out push-web.pem && chmod 600 push-web.pem
```

```json
{ "push": { "web": { "keyFile": "/etc/colophon/push-web.pem", "contact": "mailto:operator@example.org" } } }
```

The push services see the contact, so give a role's address, not a person's. One key and one contact serve every
library of the relay.

`GET {base}` then gives the public key and the push services this home sends to, as
`"push":{"web":"<key>","services":["fcm.googleapis.com",…]}`, and a browser that subscribed with it
registers `web:<endpoint URL>`. That answer isn't signed: TLS alone vouches for the key. Keep the key: with another one, every browser has to subscribe again, which
it does when its app is next opened. The home sends only to the push services of the browsers
(`fcm.googleapis.com` under `/fcm/send/` and `/wp/`, `*.push.services.mozilla.com`, `web.push.apple.com`,
`*.notify.windows.com`), over https on port 443, and follows no redirect: a route's address comes from a member, who must not choose where the home
sends requests. `"services": ["push.example.org"]` in `push.web` adds the push service you run or trust, with
`*.` in front for every name under it. Name none that leads into your own network. An address at any other
host is registered (201) and never sent to; an app compares its endpoint's host with `services` first.

Android apps that get their address from UnifiedPush need this setting, because the person chooses the push server. Add the host of
the server they use: `"services": ["ntfy.sh"]` for ntfy's public one, or the name of your own. It must answer at `https` on port 443. Anyone who can reach `GET {base}` reads these names, so list no host whose name is private.

A push to a browser has no content at all. Its push service gets the address it gave out, your contact, the
expiry in whole hours, and a topic: 32 characters made from the change and this address under a secret of your key. A later push of one
change replaces the earlier one, and nobody can match the topics of two addresses.

**Who is told, and how often** (both kinds of push):

- Whoever may call `POST {base}/routes` (above) can register an address: the library's current controllers and members, at most
  8 routes each and 64 for a library, 4 KiB a request, within the relay's `requestsPerMinute` for each client address. Before each
  push the home checks that whoever registered it still has access. A removed or expired member loses the route instead.
- Each change is announced once. Sending the same pending object again announces nothing.
- A library has at most 16 pushes under way and 1,024 waiting. Later notices stay in the queue file until there is room.
- A browser gets at most one push a minute. What waits for it together is one push.
- A push service that fails is asked again after 5 seconds, 30 seconds, 2 minutes, 10 minutes and then every 30 minutes, or later
  if it says so, until the change's deadline.
- A push service that refuses your key (401 or 403) is asked again after 20 minutes, 1, 3 and 9 hours, and then the notice is given up. A
  browser's route refused with 403 five times in a row is dropped if the same service took a push for another route meanwhile: that
  browser subscribed with another key.

**A webhook sender** (none is built in) MUST resolve the host at delivery time
and refuse loopback, private, link-local, unique-local, CGNAT, multicast and other non-global
addresses. It MUST pin the checked address for the request, verify TLS for the host name,
and follow no redirect. See
[docs/colophon-0.6-stream.md §6](../docs/colophon-0.6-stream.md#6-notices-and-routes).

When the home admits a suspend, agrees to receipt a new transition that waits or a new veto, or holds
a new change of law that waits (`proposal`), it fsyncs
`notices.jsonl` before responding. It writes **one line per notice**:
`{"seq","account","object","kind","issued","deadline","routes":[…]}`. `seq` is the notice's
number (increasing, never reused, possibly skipping after a failed commit). `routes` holds the
IDs of the routes registered when the notice was queued; a delivery sender keeps a cursor over the
file. Retrying an already-held object does not duplicate notices. The queue survives restarts.
Webhook and email providers and signed notice payloads are outside this implementation.

## Stream

The stream is a draft for Colophon 0.6, and
[docs/colophon-0.6-stream.md](../docs/colophon-0.6-stream.md) is its full description. It is a
two-way WebSocket at `GET {base}/stream`. It pushes what the home commits and carries sealed
session frames between the account's connected members. The home never reads those frames.

1. **Mint a ticket:** `POST {base}/stream/ticket`, no body, with a call of purpose
   `colophon.home.stream` bound to `{"method":"POST","path":"/stream/ticket","body":"<SHA-256 of
   empty bytes>"}`. Whoever may read records at the home may mint one, including a member
   through links whose terms grant `colophon.home.stream` at `{base}` (a device whose member key
   is locked). The answer is 200 `{"ticket","expires","path"}`. A ticket is opaque, single use
   and lives 30 s. The home keeps only its hash and never logs it.
2. **Connect:** `GET {base}/stream?ticket=<ticket>[&after=<cursor>]`. Browsers can do this.
   A missing ticket answers 401 and a used or expired one 403 `{"result":"refused:ticket"}`.
   A principal that lost access answers 403 `refused:revoked`. Past 4 connections per principal
   or 64 per account, the answer is 429.
3. The first frame is `hello` (`instance`, `cursor`, `head`, `notice`, `namespaces`, `limits`).
   Every frame carries `n`, its number on the connection, with no gap. With `after`, the missed
   change-log entries follow as `change` frames, or a `resync` when they cannot be replayed.

| Home → client | |
| --- | --- |
| `change` `{cursor, entry}` | The `/changes` entry and cursor, so either can resume the other |
| `head` `{home, seq, digest}` | The home stored a new head |
| `notice` `{notice, object, kind, deadline}` | A notice was queued (`notice` is its number) |
| `route` `{id, change, kind?, reaches?, by?}` | A route changed |
| `session` `{frame, retained?}` | A sealed frame from another member |
| `subscribed`, `unsubscribed`, `pong`, `error {code, ref?}`, `resync {reason, after}`, `bye {reason, resume}` | |

| Client → home | |
| --- | --- |
| `subscribe` / `unsubscribe` `{namespace, cell, id?}` | Members entitled to the namespace only |
| `session` `{frame, id?}` | Forwarded to every other subscribed, entitled member, whether or not it carries `to`. Never echoed |
| `ping` `{t?, id?}` | |

A session frame is the session codec's frame (sessions §S3), carried as the JSON value of
`frame`: one canonical JSON object with exactly the codec's fields (`protocol`, `account`,
`namespace`, `cell`, `from`, `key`, `to`?, `n`, `epoch`, `retain`?, `ciphertext`, `signature`,
`delegation`?). The home module checks it with the codec's own parser, without verifying or
decrypting anything: at most 16,384 bytes, strict and canonical JSON with exactly those fields,
every field in its grammar (key IDs, canonical base64 of the right lengths, a well-formed
delegation envelope naming the sender's key), `from` the connection's member, and that member
holding a `records` entry for the namespace. Anything else, including a `{"body","signature"}`
envelope, answers `error badFrame`. Receivers get the checked frame, which for a conforming
sender is its exact bytes (`docs/colophon-0.6-stream.md` §5.2). A client message nested more than
65 deep, unknown or malformed client frames answer `error` without closing.
The latest `retain: true` frame per (namespace, cell, sender) is kept **in memory only** for at
most 60 s and given to members when they subscribe. Session frames are never written to disk.
A frame's `to` is checked as a member ID but is advice to receivers, not a route: the home
forwards an addressed frame to every other subscribed, entitled member (a member reachable only
through a bridge must still get it), and the sender's answer does not depend on whether the
named member is connected. The home learns the account, namespace, cell, sender, `to`, the
`retain` flag, sizes and timing, never the payload. Each frame reaches at most
`streamsPerAccount − 1` connections (63 by default). An account's connections share a budget
for session frames, 100 frames/s and 512 KiB/s by default, so one account can cause at most
about 6,300 frames/s or 31.5 MiB/s of outbound traffic (see `docs/colophon-0.6-stream.md` §5.2).

Limits: WebSocket messages up to 20,480 bytes (larger closes 1009). The inbound rate is capped
per connection at 50 frames/s and 256 KiB/s, and session frames per account at 100 frames/s and
512 KiB/s; excess frames are dropped and counted, with an `error rateLimited`. A connection with more than 1 MiB unsent is closed with 4013. The home pings
every 20 s, and a connection silent for 60 s is closed with 4008. Every authority commit, and a
sweep that runs while any connection is open (every `sweepMs`, at most 5 s, and never off),
re-judges each connection; one whose access ended is closed with 1008. Shutdown
sends `bye` and closes with 1012 (resume). A released slot closes with 1001. All of these are
settings under `stream` in the config file (`ticketMs`, `streamsPerPrincipal`,
`streamsPerAccount`, `framesPerSecond`, `sessionFramesPerSecond`, `sessionBytesPerSecond`, `bufferedBytes`, `retainMs`, `pingMs`, `idleMs`,
`sweepMs` and the rest; see `relay/stream.js`).

**Bun only for homes.** The stream uses Bun's built-in WebSocket server. A relay with home slots
refuses to start on another runtime instead of silently serving no stream. A relay with only
0.3 token slots runs anywhere.

Clients of 0.5 are unaffected. `GET {base}/changes`, `GET {base}/pending` and every other request
behave as before.

## A stopped home

An account that finalizes a raise above layout 2 stops a 0.5 home. An authenticated
authority entry at N+1 on the home's head whose verifier verdict is `newerFormat` also
stops it: the entry passes the header, signature and control-rule checks before its
unknown content is judged. The home answers 422 `{"result":"newerFormat"}` (with `why` where
the entry turns on an installed rule this version cannot run; a record or a call that does is
refused in the same words), stores none
of that entry, and durably saves the stop before answering. Its verified history ends at N.
Both causes use the same stopped behavior. The home keeps its stored data.
Public history and the base endpoint remain readable. The base answer lists
the supported layouts in `"layouts":[2]`. Head reads return
503 with `Retry-After`; requests needing a call return 503 `{"result":"unavailable"}`,
even without a call. New authority and other pending objects return 422 `newerFormat`.
The home can still receipt timely vetoes and removal-only transitions anchored at or
before its last verified entry, but records no further entries and signs no heads.
Restarting with an intact state file does not clear the stop. If `home-state.json` is missing
from a slot that retains storage, or the file is damaged, the slot refuses to open; restore
the state file from a backup. A configured home slot prevents relay startup. A provisioned
slot opened at run time logs the failure and answers 503 `{"result":"unavailable"}`; it is
retried on the next request. Only a genuinely empty slot can start without a state file.
Update the home to support the account's new format.
