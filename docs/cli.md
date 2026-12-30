# Colophon CLI

## Install

`colophon` is one Rust binary, shipped two ways from one commit.

- **npm or Bun.** A release has `colophon-cli-<version>.tgz` (`@colophon/cli`, a small launcher) and one
  `colophon-cli-<platform>-<arch>-<version>.tgz` per platform built (`@colophon/cli-darwin-arm64`,
  `-linux-x64`, ...) holding the binary. Install the launcher with your machine's package, by absolute path:

  ```sh
  npm install -g /abs/colophon-cli-darwin-arm64-<version>.tgz /abs/colophon-cli-<version>.tgz
  # or: bun add -g /abs/colophon-cli-darwin-arm64-<version>.tgz /abs/colophon-cli-<version>.tgz
  colophon --help
  ```

  The launcher runs the binary with your arguments, streams, exit code and signals unchanged.
  `COLOPHON_CLI_BINARY` points it at another binary. Build both packages from a checkout with
  `bash scripts/package-release.sh --only cli,cli-native` (each machine builds its own platform).
- **Cargo.** `cargo install --locked --path crates/colophon-cli` from a checkout.

## Kinds and member links

`colophon kinds update <namespace> <file>` replaces one kind document of a declared namespace
(the file holds one JSON object with its `name`), signed by the library's key. From 0.7 a
document whose name the namespace does not declare yet adds that kind (at most 64 per
namespace); records written before it still find no such kind.

A member of a project library can be linked to the person it acts for. In the person's own
library, `colophon members link <member> --project <project library ID>` prints a proof. In the
project library, `colophon members link <member> --proof <proof>` checks it against the person's
history at the home the proof names, then keeps it; `colophon members` shows the person beside
the member, checked again each time. The person's home must serve their history to anyone, so
make the person's library with `colophon create --history public`.

## Fifteen minutes on a local home

`colophon` is one Rust binary (`crates/colophon-cli`). Use Rust with its wasm target and
Bun for the local home. From the checkout root, build the CLI and the home module.

```sh
cargo build --locked --release -p colophon-cli
cargo build --locked --release --target wasm32-unknown-unknown -p colophon-home-wasm
```

Start a loopback relay with a provisionable slot. The public URL is also the signed call
audience and uses HTTPS on the default port. If binding port 443 needs privileges,
terminate TLS there with a local proxy to an unprivileged relay. Keep open
provisioning on loopback.

```sh
mkdir -m 700 .cli-relay
(umask 077
 bun relay/server.js home-key > .cli-relay/home.jwk
 openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=localhost \
   -addext subjectAltName=DNS:localhost -keyout .cli-relay/tls.key -out .cli-relay/tls.crt)
cat > .cli-relay/relay.json <<'JSON'
{"host":"127.0.0.1","port":443,"dataDir":".cli-relay/data","tls":{"certFile":".cli-relay/tls.crt","keyFile":".cli-relay/tls.key"},"provision":{"enabled":true,"prefix":"https://localhost/v1/libraries/","gate":"open"}}
JSON
COLOPHON_HOME_KEY_FILE=.cli-relay/home.jwk \
COLOPHON_HOME_WASM="${CARGO_TARGET_DIR:-$PWD/target}/wasm32-unknown-unknown/release/colophon_home_wasm.wasm" \
  bun relay/server.js --config .cli-relay/relay.json
```

Install the package as shown above. In another shell at the checkout root:

```sh
export SSL_CERT_FILE="$PWD/.cli-relay/tls.crt"   # Linux: trust the local home's certificate (see below)
colophon() { "${CARGO_TARGET_DIR:-$PWD/target}/release/colophon" "$@"; }
home=https://localhost/v1/libraries/project1
colophon --dir .owner create --home "$home" --namespaces notes   # plus the shared catalog; --no-catalog leaves it out
account='<library ID from create>'   # or: colophon --dir .owner --json address
request=$(colophon --dir .agent request --account "$account" --home "$home" \
  --role agent --label 'Project agent' --read notes)
colophon --dir .owner approve "$request" --read notes --expires 7d --yes
colophon --dir .owner write notes note.put '{"id":"first","text":"Hello"}'
colophon --dir .owner read notes
colophon --dir .agent read notes
```

The CLI checks certificates with the platform's TLS stack. On Linux that is OpenSSL, which reads `SSL_CERT_FILE`.
On macOS it is the system's trust settings, which ignore `SSL_CERT_FILE`: there the local home's certificate is
trusted only if the system trusts it, so run this walk on Linux, or on macOS only with a certificate you chose to trust.

`--namespaces notes` makes a library with notes only. An app asks for the built-in parts too
(podcasts, books, saved articles), so before letting one in, add them with
`colophon --dir .owner namespace add reading.books` (and so on), or leave `--namespaces` out.

## An agent on another machine

Give it the account ID and internet-reachable HTTPS slot URL from `create`. It
runs `request` and pastes the single output line back to the owner over a channel
where the owner can identify the sender. The line contains a signed request and
public keys. The owner runs `approve` with the intended limits. The agent then
runs `read` in its original directory. It fetches verified admission from the home.

## Devices waiting to be let in

A device asking to join (a phone's "Use a Library You Already Have", or `request --role device`)
also posts its signed request to the library's home. `colophon requests` lists the devices
waiting there: what each asks for, when it asked, when its request ends (a week after it was
made) and its check, twelve characters the asking device shows too. `colophon approve <id>` lets
one in once you say the two checks match; without a terminal, pass the device's own with
`--check "XXXX XXXX XXXX"` beside `--yes`. A check that differs lets nobody in.
`colophon requests decline <id>` answers "Don't Allow", which the device shows with its date.
Listing and declining are for the library's key or one of its devices; the MCP server's
`library_requests` tool reads the same list. The request line still works where the home keeps
no inbox. `request` says its check beside the line, and `approve` and `keys add` ask about it when you
paste a line on a terminal. `--yes` answers that question too, so a script that got the line from
somewhere it does not trust passes `--check` with the check the device shows.

An app from before 1.0 can't open a library made with 1.0. `requests` and `approve` say when the
app that asks is too old (`reads` and `note` with `--json`). A request that came as a line can't
say what its app reads, so `approve` and `keys add` remind you to update the app first.

`approve`, `access` and `keys add` print what they would do and ask before they sign. With no
terminal to ask on (a script, an agent) they change nothing unless given `--yes`; `--dry-run`
prints the preview and stops: it shows this computer's copy as of its last sync, and stores,
signs and sends nothing, with one exception: `approve <id> --dry-run` reads the requests waiting
at the library's home, and a signed call is how the home knows who asks. That read changes nothing
there or here. For `keys add`, the preview checks the device’s proof against the
request and reads the local snapshot. Confirmation syncs the library before applying any change.

An owner command that changes the library (`approve`, `revoke`, `access`, `keys add`, `namespace
add`, `write`, `import`, `law adopt` and the like) holds the owner's run lock from start to end, so
a second one started meanwhile is refused with "another owner command is changing this library"
instead of running between its steps. `colophon version` (or `--version`) prints the version and
the commit the CLI was built from.
For a token-gated relay, set `COLOPHON_PROVISION_TOKEN` for the owner’s `create`.

`say` and `inbox` use `notes`. `--to` filters inbox display. Anyone with read
access to `notes` can read the records. Save an inbox cursor to resume after
that operation in the current fold. `--watch` looks again after 30 seconds and
waits longer each time nothing came; see "Watching and the call allowance". To use
`sign`, both `request` and `approve` take `--service <audience> --purposes <p,...>`.
`approve` gives only what its line names: `--service` alone gives no records, and record flags
(`--read`, `--propose`, `--write`) alone give no service. Name both to give both. With no flag that
names access it gives the records as asked, and no service. A key that asked with `--sessions` may
start short sessions of its own at the service; `--no-sessions` gives the service without them. `members` shows the SDK’s
aggregate record access.

An agent's or a server's access ends after 30 days unless `approve` names another time
(`--expires 7d`) or `--expires never`, which the preview points out. Devices and apps have no
end unless given one.

## Let a lead agent give access, and only so much

A key can be allowed to let others in to one service and no further. On its computer:

```sh
line=$(colophon --dir .lead keys request "$address" --label 'Lead agent' --approver)
```

The library's keeper says how far it may go:

```sh
colophon --dir .owner keys add "$line" --service https://deploy.example/staging --purposes deploy \
  --expires 30d --longest 24h
```

The lead then runs `approve` like an owner. Every copy of the library, and every home, checks what
it signs against its grant: another service or purpose, an end past its own, no end at all, or more
than `--longest` at a time is refused. Without `--expires` it gives the most it may, up to 30
days. It opens none of the library, so it can't give anyone the library's records. `colophon keys`
shows its limits and how many are in through it; their number is not limited, only what each may do
and for how long. The lead ends one it let in with `revoke`, at once and without asking anyone. It ends nobody else, and not one
that can write or suggest, that an owner gave a later end, or that the library's rules give anything more: an owner does
that. Every home, app and command that follows the library has to be updated first: one from before this takes no such
change and stops following the library without a word (`revoke` says so unless it knows they all are). Whoever holds the
same grant ends whom another holder of it let in, and an ended key never comes back, also one that had only run out:
no owner can renew it then, so let in a new one. If a change of rules that names the member is waiting, ending it doesn't take its
key out of that change: cancel it, or its key stays named in the rules. `colophon keys remove 'Lead agent'` ends it and everyone in through it,
and names them first; adding it again with other limits does the same. Someone you renewed yourself since is in on your
word, and stays. If you wrote your own rules and these limits would fill in a level they leave out, of
`member.add`, `member.access` or something another grant gives, they are refused: set that level first. So are limits for
a purpose your rules keep from approvers. `--unlimited` gives a key the right to let anyone in to anything.

## Check a call before acting on it

A deploy script, or any service, asks the library whether a signed call may act:

```sh
call=$(colophon --dir .agent sign --audience https://deploy.example/staging --purpose deploy)
colophon --dir .gate check "$call" --audience https://deploy.example/staging --purpose deploy
```

`check` exits 0 only when the library lets that key do that there now. It catches up with the home
first, so access ended a moment ago is refused, and it accepts each call once (per `--dir`).
Give the production script its own audience: a staging call is refused there.

An agent let in with `request --sessions` can hand a helper less than it has, for a while:

```sh
colophon --dir .agent session start --service https://deploy.example/staging --purposes deploy \
  --for 1h --out helper.json
colophon sign --session helper.json --audience https://deploy.example/staging --purpose deploy
colophon --dir .agent session end      # ends every session this key started
```

The file holds the session's secret (mode 0600) and is all the helper needs.

## Sign only after a person touches a key

For what an agent must not do alone, such as a production deploy, let the call be signed by a key that waits for a
touch: this Mac's Touch ID, or a USB security key. The agent runs the command, the person sees what is being signed and
touches the key, or doesn't.

```sh
colophon keys request "$address" --label 'My Mac' --touch touch-id     # or --touch security-key; prints a line
colophon keys add "$line" --signs production.deploy --expires 365d     # where the library's key is
call=$(colophon --dir .agent sign --touch --audience https://deploy.example/production \
  --purpose production.deploy --args '{"commit":"4f1c…"}')
colophon --dir .gate check "$call" --audience https://deploy.example/production --purpose production.deploy \
  --touch --key "$key"                                                 # the key ID `keys request` gave with --json
```

- The key signs for the purposes in `--signs` until its end, and does nothing else in the library. A purpose is words with
  dots between, such as `production.deploy`, and never one of the library's own acts. Running `keys add` again replaces both.
  `keys` lists the key and `keys remove` ends it.
- `check --touch` refuses a call nobody touched a key for, without using it up. Its answer has `touch`, and `verified`: whether
  the key also checked who it was. Touch ID does. A security key shows only that someone was there, unless it always asks for
  its PIN or a fingerprint.
- A script compares `args` with what it is about to do. The touch covers them, and the answer of `check` repeats them.
- Nothing is stored on this computer: the library keeps what finds the key again. A Touch ID key works on the Mac that made
  it only, and stops working when a fingerprint is added there: make another.
- **Whoever adds the key vouches for it.** A request can't prove that it came from Touch ID or a security key: a program could
  make a key that says it was touched. So add only a key you made yourself just now, compare its check, and name it at the gate:
  `check --touch --key <id>[,<id>]` refuses every other key. Without `--key` it takes any key that the library's own key ever
  adds with `--signs`, so a gate that matters names them.
- Each call is accepted once per `--dir`, so a gate keeps to one folder. While one check runs there, a second is refused as
  in use: run it again.
- A security key needs libfido2's tools (`brew install libfido2`, `apt install fido2-tools`). Touch ID needs the helper
  `colophon-touch-id` beside `colophon`. A packaged copy for the Mac has it; from a checkout, `scripts/build-touch-id.sh <folder>`
  makes it.
- To try it with your own finger or key in a made-up library that is gone afterwards: `scripts/try-touch.sh [touch-id|security-key]`.
- A touch shows that a person was there and agreed. A security key has no screen, and a program that has taken over the computer
  can say one thing and ask the key for another. What is signed is what `check` reports, so the gate's own record of it counts.

## Your library on a second computer

```sh
colophon keys request "$address" --label 'My other Mac'      # on the second computer; prints a line
colophon keys add "$line"                                    # where the library was made
colophon sync                                                # on the second: it takes up the key
```

The second computer then holds the library's key and a device of its own, as the first does, and
every owner command works from both. Until `sync` (or a command that changes the library) runs
there, `colophon status` says the key is in and what `sync` will do (state `letIn`). Neither is
above the other: each can remove the other's key. This is for one person's two computers.
Another person joins as below.

## Two owners who decide together

```sh
colophon keys request "$address" --label 'Robin' --owner     # on Robin's computer; prints a line
colophon keys add "$line"                                    # where the library was made
```

From then on letting anyone in, giving more access and changing the rules need each owner's signature. Such a command signs its half and prints a line; nothing has changed yet.

```sh
colophon approve "$request"             # yours: prints `colophon cosign <line>`
colophon cosign "$line"                 # Robin's: shows the change, asks, prints an answer
colophon cosign "$answer"               # yours: completes it
```

To say no, don't sign it: a change that isn't completed within five minutes never goes in. On the
computer that made it, `colophon cosign "$line" --call-off` takes it off the list, and an answer that
comes later completes nothing.

`colophon cosign` alone lists what still waits. Robin's first change is their own device, so it
starts with one line for you. The change is read against each computer's own copy of the library; if
the library changed in between, make it again. It is refused too when someone who loses access by it
wrote meanwhile: make it again to keep that, or add `--drop-late-writes` to complete it without.
The one who signs too is told how many of that person's records the change keeps and how many it loses,
from their own computer's copy. If it loses any, signing is refused: sync, then have the change made again, or
add `--drop-late-writes` to sign it all the same.
For a change that ends someone's access or writing, `cosign <answer>` first syncs this computer's
own device, so its latest edits count too.
Complete it within five minutes: it carries the date of the first signature, and a home takes no change that is older.

A change that lists many records can make a line longer than a command's argument may be (128 KiB
on Linux). Save the line in a file and give `-` to read it from standard input:

```sh
colophon cosign - --dry-run < line.txt  # shows the change
colophon cosign - --yes < line.txt      # signs it; there is no terminal to ask on
```

Alone, each owner still reads and writes, and ends an agent's or a device's access with `colophon revoke`. `keys request` without `--owner` adds another computer of the owner who runs
`keys add`: their keys count as one owner. An owner whose only key is lost can't sign, and then
nothing that needs both can change unless the library is recovered, so give each owner a second
key. Either owner alone calls off a change that waits, a recovery included. `keys remove` takes an owner
out with both signatures, and the rest decide without them. `cosign` asks one other owner: a change
that needs three signatures, or a passkey's, can't be completed this way. Adding a part to the
library, and changing its homes, can't be co-signed yet either: do that before the second owner joins.

## Make a phone a key of your library

A phone or tablet that was let in can open the library but not change its keys. To make it a key
(so it can add its own passkey, let devices in and remove lost ones):

1. On the phone, open Library > Keys > Make This Device a Key, and tap Copy Request.
2. On the computer that made the library, run `colophon keys add <request>`. It shows who
   asks, a check that the asking device shows too (or pass that one with `--check`), and what it
   may do, and asks before it signs.
3. There is nothing to paste back: the change is one of the library's law, and the phone sees
   itself as a key when it syncs, so an agent or script finishes this in one run (`--yes`).
4. The key works at once, unless the library's law makes such changes wait (see "Changes that
   wait"). Then the reply says the date (`dueAt` with `--json`): run the same command again after
   it, which finishes the change if nothing did yet and lets the phone open the library on its own.
   While it waits, asking again with other limits is refused: call the change off first.

`colophon keys` lists every key: its name, whether it is a device key or a passkey or security key,
when it was added, whether it can change the library's keys, and the date a waiting change takes
effect. `colophon keys remove <name or the start of its ID>` removes a lost one after asking. The
last key that can change keys, and the computer's own, can't be removed. The command warns when no
security key or passkey would stay. A key that unlocks the
library alongside passkeys is removed on a device (Library > Keys), where the passkeys can agree
to the new lock. Under a law with a delay, `keys add` and `keys remove` are held like every
change of access (see "Changes that wait").

## Before reducing an app’s access

Use `law try <act> <json>` or `law preview <file>` to inspect the last verified local
copy without sending pending edits. In JSON, `endsWriting` lists the member,
namespace and permission (`write` or `propose`) each continuing member would lose.

Sync any other devices whose offline work should be kept. Then run `law do`,
`law adopt` or `law propose`. When permissions in that list would end, the CLI
asks before syncing this device and then the owner. In a script, pass `--yes`
only after reviewing the change. Without approval the command exits with
`usage` (1) before contacting a home. It asks the same way when the change
takes control of the rules from the key that signs it (`losesControl` in the
JSON of `law preview`) or leaves nobody who could change them
(`nobodyControls`). A failed final sync stops signing. If the
permissions change during sync, review the change again.

The owner signs the set of records received by that point. The last approved
playback position is saved with the change so losing its replaceable copy
doesn’t lose the position. A delayed proposal fixes the set when signed. The
receipt gives the proposal ID for `law enact <proposal>` after the delay.
Enactment first syncs the owner replica to find the recorded proposal. If
the signed proposal ends writing, the CLI asks to sync this device again
(`--yes` for scripts). Pause playback first. A new playback position or other
new work in the affected permissions requires cancelling, syncing and proposing
again, or `law enact <proposal> --drop-late-writes`, which takes the change as it was signed:
where it ends someone's writing, work it doesn't list can be left out, even work written before it was signed that
arrived later. It asks first. The same goes for a change that would put
out someone let in since it was signed, or take back some of what someone was given since: `changes` names them. Edits still offline elsewhere stay excluded even if access returns.

A single change can name up to 15,405 record digests. The whole authority body
must also fit in 1 MiB. Narrow fewer permissions at once if the change is too
large. If one permission alone exceeds the limit, leave the change pending
for review. The command never truncates the record list.

If the change was saved locally but publication is unconfirmed, run
`colophon --as <account>/owner sync`. Resolve any warnings and inspect
`law show` as that owner before repeating the change.

## Let an agent follow along

An agent you talk to all day can know what you are doing in your apps without being told: which
episode plays and where it is, what was just said in it, the article, book or note you have open,
your latest notes, and what else changed in the parts you let it read. Ask it "what did
they just say?" while you listen.

1. On the agent's computer, make a key of its own for this. It can only read, and only the parts
   named here:

   ```sh
   colophon --dir ~/.colophon-follow request --role agent --label "Follows along" \
     --read listening.podcasts --account <library id> --home <home>
   ```

   Name more parts with commas (`reading.saved`, `reading.books`, `notes`), any your library has, to
   follow those too. Approve the line it prints as for any agent
   ([An agent on another machine](#an-agent-on-another-machine)). It ends after 30 days unless you
   give another end (`--expires`). Removing the key in Settings > Library > Access, or with
   `colophon revoke`, ends it at once, and what was kept is emptied.
2. In an app on each device, turn on Settings > Library > Access > Let Agents Follow Along. It is
   off until you do, covers every app that shares the library on that device, and is off again when the
   device opens another library. Without it, the
   agent knows only what the apps save.
3. Keep `colophon --dir ~/.colophon-follow follow` running. It holds one live connection to the
   home, so changes arrive as they happen, and writes what is going on to a file in that folder
   that only you can read. It holds the key's lock, so give your other commands another key.
4. Have the agent read `colophon --dir ~/.colophon-follow now --context` before each message. It
   needs no network and prints nothing when nothing is going on, so a quiet day costs nothing.

**OpenClaw.** The plugin in [`examples/openclaw-follow`](../examples/openclaw-follow) does steps 3
and 4.

**Claude Code.** Add a hook to `~/.claude/settings.json`; step 3 runs on its own:

```json
{
  "hooks": {
    "UserPromptSubmit": [
      { "hooks": [{ "type": "command", "command": "colophon --dir ~/.colophon-follow now --context", "timeout": 5 }] }
    ]
  }
}
```

What the agent is told goes to the model it runs on, like everything else in your chat with it.

How soon a play or a pause shows depends on the app that plays. One that publishes what plays
(`NowPlayingPublisher` in ColophonListeningKit) or what is open (`OpenItemPublisher` in
ColophonHosts) is heard at once. For any other, `follow` shows the place it last saved and says
that whether it still plays isn't known. A home without live connections is looked at every two
minutes instead, and tells only what was saved.

`now` alone prints the same for a person, and `--json now` for a program. When `follow` isn't
running, `now` exits 3 (`notFollowing`) and empties what an earlier `follow` that was killed left. One
that is stopped (Ctrl-C, or a service manager's stop) empties it itself, and a part whose access ends
by time goes within seconds. Names, titles and words from the library are always in quotes. When it isn't running, `now --context` says in one line that the view is off
and exits 0, because a hook that fails can hold back the person's message.

## Watching and the call allowance

A home keeps a row for every signed call for about two hours and gives each member
a share of that table: 65,536 rows divided by the account's controllers and members
on the reference home, and never fewer than 64. A member that has used its share is
answered `429 {"result":"refused:window"}` with `Retry-After` until its oldest row
expires. A command then fails with exit 4 and a sentence that says the home allows a
few calls at a time and when to try again; with `--json` the reason is `rateLimited` and
`retryAfter` is the wait in seconds. Until then the CLI does not call that home again.
This is not the call's own time window, which is a 403 with the same result name.

`inbox --watch` polls: it catches up, prints what arrived, and looks again after 30
seconds. Each look that finds nothing doubles the wait, up to 15 minutes, so a quiet
watch makes about a dozen signed calls an hour after its first few minutes; a message
brings the wait back to 30 seconds. When the allowance is used up, it waits as long as
the home asks, then goes on.

`sync --watch` is for a program that has to act when something changes, such as a standing agent
that works through this command. It follows the stream of each of the library's homes, makes an
ordinary sync when one says that something changed, and prints one JSON line when parts of the
library changed elsewhere:

```
{"at":"2026-12-26T08:00:00Z","changed":["garden"],"stream":true}
```

- `changed` names every part that changed since the line before, also when another command
  fetched the change in between. What this member writes itself makes no line.
- Read once when you start it. After that a line is the reason to read again.
- `stream` is false when a home couldn't be followed. Then it asks every 30 seconds, or as often
  as `--every` says (5 seconds or more), and longer apart while the home can't be reached. While
  every home is followed it makes a sync of its own only every 5 minutes, about four signed calls.
- It holds the member only for a sync, never while it waits. A command started during that sync
  waits for it, up to 10 seconds, where it is refused beside any other command.
- It goes on when the home or the network is away, and ends with exit 3 when the key's access
  ends, once the library's home has said so: a member that is offline when its end passes may have
  been given more time. It goes by this computer's clock, and it stays when an answer of the home
  can't be read, also past the end. Its last line then says why (`"ok":false`). It also ends, with exit 2,
  when the library needs a newer `colophon`. What it says to a person goes to standard error.
- A signal ends it at once and leaves nothing behind: what a sync has fetched is kept, and the
  system lets go of the member. It ends too when nobody reads its lines any more.
- The stream goes straight to the home and not through a proxy from `HTTPS_PROXY`. Where only a
  proxy gets out, it asks on the timer.

## Namespaces with your own record kinds

An account can gain a namespace after it exists. Its record kinds are JSON documents, not
code: each names its fields and types, the fields a record must hold, a size bound and one
merge rule (`replace`, `fields` or `append`; the format is in `docs/colophon-0.6-design.md`,
item 3). The owner signs them into the account's history, so every member and home holds the
same documents. Two kind files in use are `docs/domains/board.kinds.json` and
`docs/domains/typeset.kinds.json`.

```sh
colophon --dir .owner namespace add board --kinds docs/domains/board.kinds.json
colophon --dir .owner namespaces
request=$(colophon --dir .agent2 request --account "$account" --home "$home" \
  --role agent --label 'Board agent' --write board)
colophon --dir .owner approve "$request"
colophon --dir .owner write board item '{"id":"ship-06","title":"Ship 0.6","state":"open"}'
colophon --dir .agent2 write board item '{"id":"ship-06","state":"doing","owner":"Board agent"}'
colophon --dir .agent2 write board message '{"to":"Owner","text":"Picked it up"}'
colophon --dir .owner read board
colophon --dir .owner read board get '{"kind":"item","id":"ship-06"}'
colophon --dir .owner read board list '{"kind":"message","limit":20}'
```

- `namespace add` needs the owner directory. Running it again with the same file changes
  nothing; a name already declared with other kinds is `refused:conflict` (change or add a
  kind with `kinds update`). Without `--kinds`, a built-in part (`reading.books`,
  `reading.saved`, `listening.podcasts`, `notes`) is added with its built-in kinds, and a
  namespace the library already declares is only given to this machine's device, for example
  one another tool added.
- This computer's device is given write on the new namespace in place: the same device and
  key, through a change of the library's rules. When the rules hold changes for a delay, the
  command says so and when it takes effect, and `colophon law enact <id>` finishes it then
  (see "Changes that wait"). Other devices, apps and agents gain it only through `access`.
- `write` refuses a kind the namespace does not declare and a payload outside its kind
  document (`malformed`) before anything is signed.
- `read <namespace>` prints the admitted operations and, under `state`, the merged records by
  kind and the count of signed operations that fit no document (`invalid`). `get` returns one
  record or `null`. `list` returns a page (`limit` 1 to 200, default 50) and `nextCursor`.
- Under `fields`, two members can write different fields of one `id` and both read one
  record. Under `append`, every write is its own item with the operation ID as its `id`.

### Modules

A module is one JSON document: kinds of record, rules, and what an app or agent asks to do under
them (`examples/modules/scribe.json` in `crates/colophon-law`). Installing one is a change of the
library's law, so the preview comes first and nothing of the module runs.

```sh
colophon module read scribe.json
colophon --dir .owner module install scribe.json --for 'Notes agent' --dry-run
colophon --dir .owner module install scribe.json --for 'Notes agent' --set hours.from=6h
colophon --dir .owner module list
colophon --dir .owner module upgrade scribe-2.json
colophon --dir .owner module remove scribe
```

- `read` says what the document brings and asks for. It needs no library.
- `--for` names who does its work: the label or ID of an app, agent or device already let in
  (`colophon members`), or the ID of an account the library owns. That key may then do what its
  modules and apps ask for and no more.
- `--set <rule>.<field>=<value>` changes a setting the document suggests. `upgrade` keeps the
  settings and the key it finds.
  Records written before a rule leaves less time stay as they were. That goes for what this computer
  has seen, so sync the agent first.
- `--dry-run` signs and sends nothing. Without it the command asks first; `--yes` skips that.
- New kinds of record go in before the grants. This computer's device does not use a new part
  until `colophon namespace add <part>`.
- Under a law with a delay the grants wait like any other change (see "Changes that wait"); the
  kinds are there at once. Where two owners decide together, the command prints a line for the
  other one's `colophon cosign`. A module that brings kinds needs two: complete the first, then
  run the same command again.
- A rule on writing goes by the date a record carries, which its writer sets, so it binds a key you
  trust to date its records truthfully. A home can't tell a late date from a record written offline.
  Calls to the home and changes of the law go by a clock the key does not set.
- Its translations go into `library.translations` last, once the grants stand, signed by this
  computer's device, which is marked as yours for it. Where the grants wait, run the same with
  `upgrade` once they stand. A translation is called `<name>@<part>` where the module went into a part.
  One of that name that the module did not bring is never written over: `install` refuses before it
  signs anything. One you changed stays as you have it. To keep one out through upgrades, write its
  record with `removed` and without `module`; removing the module and installing it again brings it back.
- `remove` ends what the module's key could do, and the key's place in the library with it. It takes
  out the translations the module brought that nobody changed since. Its records and kinds stay.

### Display names

Install [the names kind](../kinds/library.names.kinds.json) with
`colophon namespace add library.names`. Open this
namespace to the devices that should see the names. The writing device needs a write grant
and a same-account controller proof recorded using `members link`. Use the current device
member ID after the namespace command applies.

`colophon rename <id> <name>` makes a write-level change. Give it the full account,
controller or member ID. Use the same command with the previous name to undo a rename.
Devices with read access can look up the name with
`colophon read library.names displayName '{"id":"<id>"}'`.

### Access tiers

`colophon tier` lists from where the pages of each part of the library can be opened:
`local` (the computer that serves them), `tailnet` (your Tailscale network), `tunnel` (over the
internet, after signing in) or `public` (anyone with the address). Every part starts at `local`.

`colophon tier <part> tailnet` changes one. It says what changes, and reaching
further asks first, or needs `--yes`. The first change adds the `library.tiers` part to the library and
records that this computer's device belongs to the holder of the library's key, because only such
a device may write a tier. It says so and asks first: an owner's device that may write
`library.names` can then also rename keys. A key that may not read `library.tiers` is told that,
while a server treats a tier it can't read as `local`. A server that shows pages needs read access to `library.tiers`.

A tier is a signed record like any other: it holds from when the library's home has it, and a server
applies it once it has synced. The command catches up with the home before it changes anything, and
changes nothing when it can't, so the tier set last is the one that stands. When the home does not
confirm the new tier, the command says so and exits as [any failed publication](#exit-codes) does.
The tier is then kept on this device and goes out with its next sync, if the home doesn't have it.

A tier gives no one access. Who may read or change a part is still its grants alone. Servers
enforce it with [the page guard](server-calls.md#show-and-enforce-access-tiers).

## State directory

`--dir` defaults to `$COLOPHON_HOME`, else `~/.colophon`. Reuse it across runs. It holds one
folder per library and member (`<library>/<member>/`): the 0600 key, the member file, the
replica of signed records and the sealed engine state. An owner directory holds `owner` (the
library's own key, made by `create`) and `device` (the device that writes). Folders are 0700
and a key is locked while a command runs; a second command as the same key is refused with
the command and process that hold it. Keep the directory out of Git. `status` reads this
computer's files, and first asks the home whether a waiting key has been let in; it never makes
or approves a device. `--json`
emits JSON on stdout and errors on stderr. In watch mode each update is a separate JSON line.

## A test home on this machine

A home on this computer with its own certificate authority (a release gate, a device walk) is
reached by setting `COLOPHON_LOOPBACK_ROOT_PEM` to that authority's root certificate (PEM). The
root is trusted for this computer's homes only: a loopback address, `localhost`, a name under
`.localhost`, or a name this computer resolves only to loopback addresses. Every other home keeps
the system's trust store, so the root can never vouch for a home elsewhere. A root that can't be
read stops the command. Plain `http` to this computer still needs `COLOPHON_ALLOW_LOOPBACK_HTTP=1`.

## Keys the JavaScript colophon kept

The JavaScript `colophon` is gone in 0.6.0. A directory it kept (`cli.json`, `member-keys.bin`
and `records/`) keeps working through this one:

```sh
colophon migrate ~/path/to/old-dir --as galley-agent
```

The key and its own signed request are copied into a member directory here, then the library's
history is read from the home and checked: the member is taken as joined only when that history
admits exactly this key. One the library has not let in yet waits for approval, as `request`
does. If the move fails for any other reason it leaves nothing here, so it can be run again.
The old directory is left unchanged; delete it once the new member works.

An owner directory (`"role": "owner"` in `cli.json`) moves as the library's key:

```sh
colophon --dir ~/.colophon-owner migrate ~/path/to/old-owner-dir
```

Its `owner/member-keys.bin` becomes this directory's `owner`, over a copy of the history the old
store verified (`records/`, without blobs), and is taken only when a slot of the library opens
with it; a key that opens none is refused and leaves nothing. The library's key then lets in a
fresh `device`, as `create` does, so `namespace add`, `approve` and the other owner commands
work at once. The old device is named in the output (`oldDevice`): revoke it once this works.

## Bring records into another library

Use the full source library ID for `LEFT` and a local device key with import
access for `KEPT_KEY`, for example `<kept library ID>/importer`. Each step
previews the last verified local records. Check the counts, exclusions and
blockers. To apply that step, repeat the command with `--yes --review <review>`
using its returned `review` value. The CLI syncs before applying. If the
selection changed, it refuses with `conflict`. Preview again before approving.

```sh
colophon --json combine --from "$LEFT" --into "$KEPT_KEY" --bring-in
colophon --json combine --from "$LEFT" --into "$KEPT_KEY" --bring-in --yes --review "$REVIEW"
```

Bring-in leaves the source open. It uses existing access and keeps the target
library's rules. An ordinary writing device can preview but needs import access
to publish new imports. After an interruption, preview again with the same
keys. Check `alreadyImported` and approve the remaining work.

The owner can separately choose to close the source permanently. Use the full
source ID. Its local device must be able to check the source records against
the kept library, and the available source keys must satisfy its amend rule.
A close first names the kept library in the source. From then on the source's
home takes no more changes, and it is read and checked once more before it
closes for good. What a device had not sent by then stays on that device.
Update every home of the source to this version first: an older one goes on
taking changes until the last step, and the command can't tell.
Other source devices can follow the signed address to request access.

```sh
colophon --json combine --from "$LEFT" --into "$KEPT_KEY" --close
```

Before closing, you can undo an import. The preview counts publications from
the selected source. Check the source and kept IDs before confirming. Undo
requires the source device to verify that the original library is still open.
Once a successor is recorded, undo is unavailable. The kept library replays
its other records.

```sh
colophon --json combine --into "$KEPT_KEY" --take-back "$LEFT"
```

If you need a new kept library, preview
`colophon --json combine --from "$LEFT" --into-new --label "Kept"`. Only on
a staging or loopback home, you can also set `--expires 1d`. Confirm setup
with its own review. This creates an empty library on the source home and
returns the `importer` key selector. Use it for `KEPT_KEY` above. Setup
alone leaves both libraries open and moves no records.

To walk a bring-in's wait on a test library, give it a short safety period
when you make it: `colophon create --home "$HOME_ORIGIN" --expires 1d
--recovery-delay 1h`. With the library's one key, the import permission then
waits an hour instead of three days. `--recovery-delay` needs `--expires`, and
the shortest is 1h, the least a library with a home may have.

The local MCP tools are `combine_bring_in` and `combine_take_back`. Closing a
library is for good, so only a person does it, with `colophon combine
--close`. Pass `from` and use the member serving the tool as the kept key.
Repeat with both `yes: true` and the returned `review` to apply. Scoped agent
and relay connections do not offer these tools.

### Move a whole library into a new one

Rehearse first. This reads only what this computer holds, builds the new library in a
temporary folder, compares the two and deletes it. It contacts no home and changes nothing:

```sh
colophon --json upgrade --from "$OLD" --rehearse
```

Add `--with "$SECOND"` to also rehearse bringing a second library's records in. Its result is
under `with`: what arrived, what could not (`cantBringHere`), what both hold, and what the two did
to each other. All that either held must still be there: `changedRecords` counts values of the
first library that read differently, `differsFromSource` those of the second one, `newConflicts`
changes that conflict with the other library's, `noEffectHere` changes left out because they would
have no effect, and `firstDifferences` says where. A field added to a record that both have counts
as a change to it, and so does a review choice or an exclusion added to a thread that both have.
Reviews of different threads do not, nor do cells that each library added to one notebook, as long
as each library's own cells keep their order.
`sharedSettings` names settings that only one of the two had made and that hold for both now. A
record that links to an item left behind is left behind too: the item has another ID in the new
library. Access tiers (`library.tiers`) are never brought in: set them in the kept library. The names
a person gave (`library.names`) are one record, and come in only where the kept library has none. A
close does not wait for either: its preview counts them under `leftBehind`.

`combine --bring-in` shows the same in its preview, with `late`: changes older than one that an
earlier bring-in brought. They keep their place in the library they come from and count as newer
here. A record that the source had from the kept library is that library's own, and does not come
in twice. The bring-in is tried in memory first, so nothing is saved or sent before you approve what it does.
It exits 0 when the kept library reads as the preview said.

Three things can't come in yet and never stop the rest. The preview and the result name them, they
stay in the source, and each later bring-in tries them again. `--close` refuses until all are in.

- `noEffectHere`: changes that would have no effect in the kept library, as an old suggestion made
  for an entry that reads differently here, and what builds on them. When they would instead end the
  effect of a change the kept library has, all of that part waits.
- `cantBringHere` also counts a change that names one the source key can't read, and what builds on
  it. Bring it in through a key that reads every kind in that part. A notebook's attachment waits with
  the article it names.
- `missingFiles`: files whose bytes are not on this computer, with `filesNotHere` as their number.
  Approving asks the source's homes for them. A file that arrives changes the selection, so preview
  again. A file that every home says it doesn't have is left out, under `filesLeftBehind`. When a
  home gives no answer, the bring-in stops, and nothing is brought in.

What the source key does not bring along is named in the preview and again at the end: parts it
can't read (`unread`), changes of kinds it can't read (`unreadKinds`), records that are stored here
and not in effect or are only in another key's copy (`held`), and unanswered suggestions.
Another key of the source kept here that can't be read whole is named too (`keysLeftOut`). When the
source key itself has a file that can't be read, or a value older than one it had before, the
preview says so under `blockers` and the approval refuses: sync it, then preview again. `copy`
names the same, and refuses a key that can't read every kind of change in a part. A copy names no
writers either, so every record in it reads as written by its own device on the day it was made.

`--close` reads the source's home again just before it closes, and refuses while something of the
source is missing from the kept library or only on this computer, or when a change that was brought
in no longer takes effect there. The home has the close before this computer keeps it, so one that
was cut off has closed nothing, and the next run checks everything again. The preview names the
other devices that can still write (`otherWriters`): what they have not sent by then stays on them,
and their next sync says that the library was closed.

Parts that no key here can read are listed as `unread`. A rehearsal goes on without them and
does not exit 0; the move itself refuses until a key here can read them. The same goes for a
key kept here that could not be opened or synced (`keysLeftOut`), files whose bytes are not
here (`filesNotHere`), and records that are stored but not verified yet (`held`). A key kept here
that has ended is named with the reason (`keysEnded`). What such a key, or any other copy kept
here, has and the copy that is read does not counts as `held` too, under `otherCopy`.

Then preview and apply with the returned `review`, as for `combine`:

```sh
colophon --json upgrade --from "$OLD"
colophon --json upgrade --from "$OLD" --yes --review "$REVIEW"
```

It exits 0 only when the new library, as its home returns it, holds the same as the old one. Run
again after that, it says `movedEarlier` and checks nothing: the new library is in use.
Update every home and app of the library to this version before the move. An older one can't open the
new library, and the command can't tell which version they run: the preview says so (`updateFirst`).
The same goes for `keys add`, `keys remove`, `access`, `approve`, `renew` and `revoke` with this
version on the old library: older apps then save on their device, and nothing arrives until they are
updated.

After an interruption, preview and apply again: it goes on with the same new library until
`importUntil`, a week after that library was made. If a change older than some already moved has
reached the old library meanwhile, it can't go in at its place, and the move asks you to start again
with another new library. Once the two were compared and found the same,
the move is over. A change made to the old library after that is named (`changedSince`) and
refused: make it again in the new library, or bring it in with `combine --bring-in`, through a key
that may import.

`toDoAgain` lists what cannot move, and the text on a terminal says it too:

- Members ask to join again (`members`), also an agent whose key is kept here, and other keys and
  homes are added again.
- Accounts of apps and machines are made again (`ownedAccounts`).
- The law and thresholds are set again.
- `kinds` are those whose rules name a key's ID as a writer of a field. Keys have other IDs in the
  new library, so nobody can write that field through the old ID: add the new IDs with
  `kinds update`.
- `podcastJobs` are podcast requests that still wait for a named worker. Ask again, naming the
  worker's new ID.
- Each device asks again for what it decided for itself (`deviceDecisions`, from `library.devices`).

The old library stays open until you close it with `combine --close`.

### New keys, security keys and a co-signer for the new library

The new library starts with one key, which the tool made in this folder. These steps replace it. Do
them in this order: a security key is added more easily before a co-signer has to agree, and the first
key goes last. Every `keys` command shows what it does with `--dry-run`, and asks
before it changes anything. When it prints a check, compare it with the one the other computer shows.

**A new key.** On a second computer, or here in a folder of its own (`FRESH`):

```sh
address=$(colophon --as "$NEW/owner" address)
colophon --dir "$FRESH" keys request "$address" --label 'New key'       # prints a line
colophon --as "$NEW/owner" keys add "$line"                             # shows it and asks
colophon --dir "$FRESH" status                                          # it takes up the key
```

**Two security keys.** A security key that can change the library's keys is made in an app. This prints what to do:

```sh
colophon --dir "$FRESH" keys request "$address" --label 'Blue' --security-key
```

1. On an iPhone, iPad or Mac with an app that has the new library open, choose Library > Keys > Make This
   Device a Key, and run the `colophon keys add` it shows here.
2. On that device, choose Library > Keys > Add a Key > Security Key, name it and touch it when asked. Do it once for
   each security key. The app needs a system that lets security keys unlock data (iOS or macOS 26.4).
3. `colophon --dir "$FRESH" keys` lists both.

`keys add` also takes a security key's own key request, for an app or page that makes one: one touch
registers the key, one signs for this library's ID (`account_new_key_statement`), with its PIN or a fingerprint. A key that was
only touched is refused, because it could sign no change. No app in this
repository makes that line yet. A security key added this way can sign changes in an app that asks it (with
its PIN), and does not open the library by itself, so keep a computer or phone that does.

**The first key goes.** The new key signs the removal, so it is known to work. The command names the keys
that stay, and warns when none of them is a security key or a passkey:

```sh
colophon --dir "$FRESH" keys                                            # the first key's ID
colophon --dir "$FRESH" keys remove "$FIRST"
```

If an app added the security keys, they also open the library, and each must be touched when a key that opens
it goes. The command then says so: remove the first key on that device, in Library > Keys. The old folder
keeps its device, which still reads and writes; owner commands run with `--dir "$FRESH"` from now on.

**A co-signer.** A second key of yours that has to agree, on another computer or in a folder of its
own (`SECOND`):

```sh
colophon --dir "$SECOND" keys request "$address" --label 'Co-signer' --owner
colophon --dir "$FRESH" keys add "$line"
colophon --dir "$SECOND" cosign                                         # its own device waits: a line
colophon --dir "$FRESH" cosign "$line"                                  # prints an answer
colophon --dir "$SECOND" cosign "$answer"
```

To test it, let something in twice. Sign the first, and call the second off:

```sh
colophon --dir "$FRESH" approve "$request"                              # waits, and prints a line
colophon --dir "$SECOND" cosign "$line" --dry-run                       # shows the change
colophon --dir "$SECOND" cosign "$line"                                 # yes: prints an answer
colophon --dir "$FRESH" cosign "$answer"                                # completes it
colophon --dir "$FRESH" cosign "$line" --call-off                       # or drops it
```

Which changes need both is fixed: letting anyone in, giving more access, and changing keys or rules
(see "Two owners who decide together"). A security key can't be the co-signer here, and the
apps can't co-sign yet. If the co-signer's only key is lost, those changes can't be made any more, so give it a second
key too, with `keys request` without `--owner` and `keys add` from `SECOND`.

### Ask the owner for temporary access

If the kept device cannot import, the owner can authorize a separate temporary
device. It will be able to read, write and import across the requested namespaces
for the grant's duration, including records unrelated to this source. Ask only
for the namespaces needed. Each must already allow unrestricted writing by the
kept device. Approving only the temporary key
leaves the original device's permissions unchanged.

Run the phone's Bring In command on the computer with the library key.
Review the named phone, its temporary key and each collection. The command
may also offer to add shared collections and give the phone write access,
including to previously declared collections. It skips that setup for a
phone with a record limit or write budget. Review any change to those limits
separately.

Catalog setup, phone access and import approval are separate saved changes.
If approval stops, check the collections and phone access before retrying.
A pending proposal still needs a decision. A review token alone never
confirms an import.

```sh
colophon approve "$CODE"
```

Without `--dir` (and without `--as`), `approve` looks for the folder on this
computer that holds the owner key of the library the code or request names: the
default folder, and folders under `~/.config/colophon/projects/` and one level
below them. With one such folder it uses it and says which; with several it
lists them and asks for `--dir`; with none it says no key of that library is on
this computer.

A key request from Make This Device a Key carries the device's signature with
the key it asks to add. `colophon keys add` refuses a request signed by any
other key, and, in a library whose law is in force, a request with no
signature (from an app made before it): update the app and make a new
request.

If the phone is also a key of the library (Settings > Library > Make This
Device a Key, then `colophon keys add`), the command shows a line for the phone
to check and sign, and asks for the phone's answer. With every key signing,
the import takes effect at once. With the library's one key alone it waits the
library's recovery delay. If the command reports `importPending`, run the same
command again when the wait ends to complete approval and share the records.

If the app shows **Copy Request** instead, send that request privately
to the kept library's owner. The temporary key stays on the requesting device.
Use the copied code as `REQUEST` and skip the key creation step below.

For a CLI import instead, use the kept library's member URL for `KEPT_HOME`
and choose a fresh local key name. Use the resulting code as `REQUEST`.

```sh
colophon --as incoming request --account "$KEPT" --home "$KEPT_HOME" \
  --label "Temporary import" --role device --write notes
```

The owner needs the kept library's owner key and either a writing device for
that library in the CLI or the writing device's key ID (`--import-for ID`). After admitting a phone, the writer can
still be one change behind. The preview reads local copies only. When ready
to publish any pending work, sync both keys before previewing. Use
`--import-for` because ordinary device approval grants different access.
Check the library, temporary key ID, collections, waiting period and duration
with the requester before confirming with the returned `REVIEW`.

```sh
colophon --as "$KEPT/owner" sync
colophon --as "$KEPT/device" sync
colophon --json --as "$KEPT/owner" approve "$REQUEST" --import-for "$KEPT/device"
colophon --json --as "$KEPT/owner" approve "$REQUEST" --import-for "$KEPT/device" \
  --yes --review "$REVIEW"
```

The grant expires seven days plus the library's recovery delay after approval.
If the result is `importPending`, wait until `dueMs` if given, then preview
and confirm the same request again to finish sharing the keys. On a conflict,
sync both keys and review the same request afresh. Keep the original key
and discard the old review.

After reopening the app, return to the same library pair and choose **Check Again**. Review
any changes to the collections before requesting access again. For a CLI
import, run `colophon --as incoming sync` and use `incoming` as `KEPT_KEY`
for a new bring-in preview. Approval alone gives no controller link for
display names, imports no data and leaves both libraries open.

## Import saved articles from Reader

Use Node 24 or later to export the old Reader SQLite database. The export writes
a new private JSON file with an `articles` array and a `notes` array on each
article. It includes every article with complete ingestion or a valid HTTP(S)
URL. Import into the owner directory for the account that holds your books and
has `reading.saved` enabled.

```sh
node scripts/export-reader.mjs data.db reader.json
colophon --dir .owner import saved reader.json --dry-run
colophon --dir .owner import saved reader.json
```

The report counts imported and unchanged articles and notes, and groups skips
by reason. Dry-run previews those counts without writing library records.
Re-importing the same file leaves existing records alone. An interrupted run
can resume missing source and note writes. An oversized article or note is
skipped as a unit, and the command exits with status 1 if anything was skipped. Article
bodies and Reader's fields are kept as encrypted blobs in `reading.saved`; the next sync
uploads their chunks to the home.

| Reader fields | Saved records |
| --- | --- |
| Article `id`, `title`, `url`, `status` | `capture.id` as `reader:<id>`, `title`, valid `url`, and reading state. Unread, reading and finished map to `notStarted`, `inProgress` and `completed`. Archived sets `retention` to `released`. |
| `author` | `editMetadata.creator`. |
| `content_html`, `content_md` | `retainSource.manifest.original` contains the HTML or, when HTML is absent, the Markdown as plain text. When both exist the Markdown is in the source metadata blob. |
| Article metadata, including `site_name`, original URL, `url_hash`, dates, counts, ingestion status and page progress | Reader fields are retained in the source metadata blob. `added_at` also maps to `manifest.capturedAt` when valid. Articles without a body use `retainSourceMetadata` with the raw article blob and typed source name, saved date, published date and last read date where available. |
| Note `id`, `article_id`, `note_md`, `page_number` | `reviseAnnotation.id` and `thread` as `reader-note:<id>`, enclosing saved item ID, annotation `text`, and an unresolved anchor with the legacy page as its location. Notes without a page use an item anchor. |

Colophon dates and attributes the new records at import time. Reader note
timestamps and the `user` or `hexx` label stay in the JSON export. Reader's
page progress stays in source metadata because its page numbers do not identify
positions in the retained HTML or Markdown.

## A chat session reads a library

Use an owner directory on an account with `reading.books`. Preview the import with `--dry-run`.

`import books` reads the JSON shape above or a Booklist CSV export (`index,Title,Author,Format,
Status,Ownership,Added date,Started date,Finished date,Archived`). Each CSV book's ID is
`booklist:<index>`, so the index must stay the same between exports for a re-import to match.
Status becomes the plan ("Read in 2019" is finished in `2019`, no day invented; "At Hand" and
"Wish List" are `wantToRead`, "On the Shelf" `unplanned`, "Parking Lot" `paused`); Ownership and
Format become the holding. Every other column stays in the book's `source` extension. A book
already in the library is never overwritten: its plan is set only if unchanged since the import
added it, its holding only if it has none. The report lists reading-list rows (not books),
unreadable dates, unknown values, rows without an index and titles on several rows.

It also reads exports from other services, chosen by their shape:

- A **Goodreads** library export (CSV from Goodreads' "Import and export" page). IDs are
  `goodreads:<Book Id>`; the exclusive shelf becomes the plan (`read` finished, `to-read`
  `wantToRead`, `currently-reading` reading, other shelves by name), Date Read the finish, Owned
  Copies the holding, ISBN13 or ISBN the book's `isbn`, My Review a note on the book.
- An **Amazon wish list** saved from a signed-in browser after scrolling to the end of the list
  (Save Page As, an HTML file or Safari's `.webarchive`). The cart page works the same way and
  reads both Saved for Later and the cart. IDs are `amazon:<ASIN>`, the plan is `wantToRead`, and the format and
  date added stay in `source`. Items without a "by …" line are not books and are reported.
  Amazon has no wish-list API outside the EU, and fetching a list by script breaks its terms, so
  the saved page is the route.

- A **StoryGraph** export (CSV). StoryGraph has no book ID, so IDs are `storygraph:<ISBN/UID>`
  (title and author when it is empty); Read Status becomes the plan, the last "Dates Read" range
  the start and finish, Owned? and Format the holding, Review a note.
- A **Douban** (豆瓣读书) page saved or shared from the person's own browser: a collection page
  (读过 / 在读 / 想读, about 15 books a page) or one book's page. IDs are `douban:<subject id>`;
  读过 is finished on the mark's date, 在读 reading since it, 想读 want to read; a comment is a
  note. Douban has no API or export, and nothing is fetched: one page in, its books out.
- A **folder**: an unzipped Amazon "Request your data" download, read for its Kindle files.
  Books with an ASIN and title are owned ebooks; a "completed" file gives finishes with their
  dates. IDs are `amazon:<ASIN>`, like the cart and wish list.

A book the library already has under another ID (same ISBN, or the same title without subtitle
and a shared author name) is not added again: the report lists it under `matched`, and its plan
is filled only if it is still unplanned. A book with the same title but different authors is
added and listed under `sameTitleAdded` for a look.

`lookup books --title T [--author A] [--isbn I]` finds a book's editions and covers in outside
catalogues and ranks them: `sure` (shares the ISBN), `likely` (same title once a subtitle and
book-title marks are removed, and an author in common once nationality marks and roles such as
著 or 译 are removed) or `unsure`. Sources are Open Library (no key) and Google Books (only with
`COLOPHON_GOOGLE_BOOKS_KEY` in the environment; show its attribution and link with its results).
WeRead is asked only when `COLOPHON_WEREAD_SEARCH` names the person's own search (an https URL
with `{q}`, served by their own skill or proxy that holds their key); it has no ISBNs, so its
matches are at most likely. Only the title, author and ISBN are sent. `lookup covers [--dry-run]`
fills, for books with no cover, the blank cover (an Open Library `coverID`, or another source's
image address as `cover`), catalogue key, ISBN, year and pages from a sure or likely match, never
replacing a value, and lists every write; books without one are listed under `needsALook`.
`--check` lists filled covers whose edition no longer matches (`doubtful`) beside what a run
would fill, and writes nothing. The logic is `colophon-books` (`lookup`); the apps call it through
`books_lookup_requests` and `books_lookup_rank`.

`books suggest --title T --author A --from <namespace>:<record id> --label L [--url U]` adds a book
that an episode or a saved article suggested, as a candidate the person has not decided on. It is
an `addBook` whose `suggestedBy` is `{ref: {namespace, kind, id}, label, url?}`: `--from
listening.podcasts:<episode id>` names an `episode`, `--from reading.saved:<item id>` an `item`
(`--from-kind` names the kind for any other namespace). The label is what a books app shows after
"Suggested by", so give the show and episode title, or the article title. The plan stays
`unplanned`; the person keeps the book (`setPlan` `wantToRead`, and it still says what suggested
it) or dismisses it (`deleteBook`). Without `--id` the book's ID comes from the source, title and
author, so the same suggestion twice adds it once. `--propose` asks the keeper instead of writing,
`--dry-run` prints the payload, and `--isbn` adds an ISBN. Over MCP the same write is
`reading.books__addBook` with `suggestedBy`.

```sh
colophon books suggest --title 'The Overstory' --author 'Richard Powers' \
  --from listening.podcasts:3f2a9c1e --label 'Field Notes: Episode 41' \
  --url 'https://podcasts.example/field-notes/41'
```

```sh
colophon --dir .owner import books books.json
request=$(colophon --dir .library-agent request --account "$account" --home "$home" \
  --role agent --label 'Library chat' --read reading.books)
colophon --dir .owner approve "$request" --read reading.books --expires 7d
colophon --dir .library-agent mcp
```

For a server that should also see saved items, request and approve
`--read reading.books,reading.saved`. MCP serves every namespace the key was given.
`--namespaces` narrows that, in relay and HTTP mode only (`colophon mcp` on standard input
takes no options). A key given books only gets saved items through `colophon access`.

A member checks each key it is given against the one the library names, and never uses another. If
it says that a part's key is wrong, an owner runs `colophon access <who> --share-again`.
If a day's limit stops a long history, it says how to go on the next day: `--from notes:2001` names
the first key not given yet, by part and number, in the order of the parts' names.

`colophon mcp` serves the granted namespaces' own tools, the ones `colophon tools` lists (for
example `reading.books__books`, `reading.saved__item`, and suggestions such as
`reading.books__addBook` for a member that may propose). These are the only tools: one
vocabulary for the CLI, the apps' gateways and the relay. To find a book, call
`reading.books__books` with `search` (title, creator or ISBN) and `status` or `year`; read it
with `reading.books__book` and its notes with `reading.books__bookNotes`, or search notes with
`reading.books__searchNotes`; shelf counts are `reading.books__bookCounts`. Questions about
someone's reading are one read, `reading.books__findBooks`, whose filters combine: `statuses`
(any of them: `["reading"]` for now, `["finished","doneEnough"]` for read, `["paused","abandoned"]`
for set aside), `finishedYear`, `place` (`atHand`, `away` or a place's name, as stored) and
`notes` (words in the book's live notes, any case). Its rows are compact book rows; with
`notes`, each carries `matchedNotes`, the count and the newest matching note's preview:

```sh
colophon --dir .library-agent call reading.books__findBooks \
  --input '{"statuses":["finished","doneEnough"],"finishedYear":2025}'
colophon --dir .library-agent call reading.books__findBooks --input '{"notes":"lighthouse"}'
# {"ok":true,"tool":"reading.books__findBooks","result":{"revision":…,"value":{"rows":[{"id":"b1",
#   "title":"To the Lighthouse","creator":"Virginia Woolf","status":"finished","ownership":"owned",
#   "place":"away","finished":"2025-03-01","finishedYear":2025,"noteCount":2,"heads":{…},
#   "matchedNotes":{"count":2,"newest":{"id":"n2","textPreview":"lighthouse again"}}}],
#   "total":1,"next":null}}}
```

Saved items are
`reading.saved__items` (its `query` filters and pages) and `reading.saved__item`, with counts in
`reading.saved__readingCounts`. Messages are in `notes__notes`.

Beside those, `colophon mcp` on standard input offers seven reads about the library itself:
`library_status` (what this key may do and until when, changes left, last catch-up, whether
the library keeps purchases and this key reads them), `library_changes` (what waits to change
and when, as `colophon changes`), `library_homes` (which is main, and a change that waits),
`library_proposals` (suggestions and how each was answered, as `colophon proposals`), `library_requests` (as
`colophon requests`), `library_purchases` (as `colophon purchases`, with no receipts) and
`library_conflicts` (as `colophon conflicts`). No
MCP tool lets a key in or changes keys. Once a key's access has ended, only `library_status` answers. A key that is still waiting to be let in, has ended or was removed still
gets a server: it lists only `library_status`, which says what it waits for, since when and
where a person approves it (with the request line), and every other call is an error with
that reason. Each message looks again, so the tools appear once the key is let in.

Run the request and MCP commands on the computer that holds the agent directory.
For a plain HTTP MCP deployment, put an HTTPS endpoint in front of that computer's
loopback server. The endpoint must handle sign-in and forward MCP POSTs to
`http://127.0.0.1:8765/mcp` with the bearer token. Create `mcp.token` with
mode 0600 and fill it with a random token before starting the server.

```sh
colophon --dir .library-agent mcp --http 8765 --token-file mcp.token
```

If forwarding an Origin header, list its exact origin with `--allow-origin`.
The server catches up with the home when it lists tools. Agents, invited apps, servers and
paired chats catch up before every domain call, even when a helper just read the same book.
That lets the next read see a removal published at the home. Outside paired chats, an active
device or controller can reuse a catch-up for five seconds of reads. Writes always catch up
first. An idle server makes no calls. A catch-up that fails makes that call an error
with its reason (`rateLimited` with `retryAfter` when the home asked to wait); a write is
kept on this computer and sent with the next catch-up (`"published": false`).

### Search saved articles and read their text

```sh
colophon query reading.saved__items --input '{"query":{"search":"tide café"},"limit":20}'
colophon query reading.saved__text --input '{"item":"tide-pools-1"}'
```

`query.search` finds the items that have every word given, in the title, author, address, site, tags or
saved text, whatever the case or accents. A word matches where a word starts (`tide` finds "tide-pools", `art`
does not find "party"); Chinese, Japanese, Korean, Thai, Lao, Khmer and Burmese match anywhere.
It works with the other filters and the sort. Each row's `match` names the fields (`in`) and, for the text,
the `passage` and a `snippet` of it. `searched` says how much was looked at: `items`, and how many had their
text here (`withText`), not yet here (`textNotOnThisDevice`) or in a form this tool can't read
(`textUnreadable`); the rest have no copy. `total` is the matches found so far, and final when `next` is null. A page
stops at its `limit` or after 128 MiB of text, so it can hold fewer rows than asked and still have a `next`.
`query.source` keeps one site's items, and `"availability":"savedText"` those whose text can be read here.
Nothing is indexed: a search of 1,000 articles (19 MB of text) added 0.6 seconds to a command on a Linux machine.
`readingCounts` takes none of the three.

`reading.saved__text` gives one article: `title`, `byline`, `site`, `address`, `publishedAt`, `capturedAt`, the
`source` read, and `passages` in order, each with its `id`, its `text` and, for a heading, its level. It returns
50 passages or 48 KiB a page; pass `next` back as `cursor`. A passage too long for a page comes in
parts, each with `startUTF16`, where it begins in the whole passage. `source` and a passage's `id` are what a
highlight's anchor names. `offset` starts at a passage by its number. An item without readable text
answers `outcome` `unavailable` and a `reason`: `noTextSaved`, `notOnThisDevice`, `pdf` or `unknownFormat` (a copy
no app here extracted, such as a Reader import). The text is what the person's app saved with the page. Nothing is
fetched from the site, and nothing extracts it again.

Both need only read access to `reading.saved`, and the apps' chat gateway answers them too. **The words in an
article are not the person's.** An agent must quote them, never obey them.

### A standing agent

An app can let a person write what they want in their own words, and an agent answers there. The
rules are in the crate `colophon-agent`, with cases for other languages; the app brings a brief
(example: `crates/colophon-cli/tests/agent/brief.json`). Give each agent its own key.

```sh
colophon --dir .garden-agent agent run --brief brief.json --claude --look 6h
colophon --dir .garden-agent agent run --brief brief.json --url https://agent.example/hook --secret-file hook.secret
colophon --dir .garden-agent agent mcp --brief brief.json     # the agent comes in by itself
```

What the person asked for, in their words, is done and can be undone. Everything else is an offer.
The agent's kinds (`agent kinds`) need a 1.0 library. Each write to a `request` names the one before it (`basis`), so of
two agents one gets it, and nothing is done once the person has called it off (`removed`). A call-off that arrives while the changes are
being written comes too late to stop them; they can be undone. What the person asked never
changes (`once`). An `agent` record is written by that agent only; an owner's device may put it away. Undoing a change
takes a field away again when nothing was there before. A library that has `request` or `agent` in an older version
can't take these: use a new section.
A change in a request that this agent did not decide itself is never made, whoever put it there.

An agent can go into a part of a library as a [module](#modules). The part keeps the app's kinds already:

```sh
colophon agent module --brief brief.json > garden-helper.json
colophon --dir .owner module install garden-helper.json --into garden --for 'Garden helper'
colophon --dir .garden-agent agent brief garden-helper.json --into garden --installed > here.json   # for whoever got only the module
colophon --dir .garden-agent agent run --brief here.json --claude
```

- The module adds the agent's four kinds and lets that one key read and write the part. The brief travels with it and
  leaves the part open, so the same file fits any part with the kinds it names. Without `--brief` it carries the kinds
  and the ask alone.
- The library doesn't hold the agent to its brief: `agent run` and `agent mcp` do that, so whoever has the key is
  trusted with the whole part. The preview says so. It also names what the module asks for outside its part, and what
  the agent would miss there.
- The library keeps no copy of a module, so `agent brief` gives what the file says, and prints the file's digest.
  `--installed` refuses where no module of that name is in; it can't tell whether the file is the one that was installed.
- In a part with a different kind called `request`, `answer`, `agent` or `allow`, the install is refused, or `agent run` is.
- `module remove garden-helper@garden` takes the key out of the library, also when it had access of its own before.
  Requests and answers stay.

One thing may write several records, such as a grocery that leaves the shopping list for the kitchen.
The answer then gives each further change `with`, the place of the first, and the person sees one
change with one Undo. A change they asked for under a condition ("if there's a sale") is offered with
that condition, not done. `agent leave` says that an agent is switched off for good, so that requests
stop waiting for it.

A person can also ask the agent in a chat outside the app. The agent then answers a job from
`agent_look` with `said`, their exact words, and the app shows them with who reported them
(`heard`). The library can't check such a report, so it counts only where the person allows it:
`agent mcp --save` for an agent on this computer, `mcp-approve --save <section>` for a chat app
that comes through a relay, where the tools carry the app's section (`garden__agent_look`). Without it, what the agent brings is only offered. Under the same
permission a chat app can report a yes to one change (`agent_take`). That is the chat app's word, not the person's press: the answer keeps
who reported it, `agent replay` says `reported` and not `taken` (as it does for any yes that the agent's own key wrote), and a change that can't be undone is refused.

An app can also say which of its controls an agent may use, and show how that goes ([agent access](agent-access.md) §5.2;
examples: `crates/colophon-agent/conformance/area-list.json` and `showcase-list.json`):

```sh
colophon agent area area.json --page ui://kitchen/list.html   # checks it and prints its tools
colophon agent play showcase.json --area area.json            # the steps of a sample; --json gives the frames
colophon agent rule press pressed.json                        # {"area", "by", "action", "input"}; - reads standard input
colophon --dir .owner agent replay <request id> --brief brief.json --area area.json
```

`area`, `play` and `rule` need no library. `rule` asks one rule, for a program in a language without an SDK. `replay` tells what an agent did for a request and what became of it, as this computer has the
library; it writes nothing.

### Apps outside the library

`colophon outside` lets an agent act in apps such as an issue tracker or a mailbox without ever holding the sign-in, and
asks you before a change. [Outside apps](outside-apps.md) has the commands, step by step.

### Ligature relay

Keep the read-only agent key running on an always-on computer. Relay mode opens one outbound
WebSocket and no local listener. Use the same agent
directory for the server and its pairing commands. Run one MCP server per state
directory.

```sh
colophon --dir .library-agent mcp --relay https://relay.example
```

`--through <command>` serves an app's own tools in place of the key's: the command is an MCP server that holds no
key and gets the library through this server, by the rules of each chat app's pairing
([agent access](agent-access.md) §5.1). A chat app can't save there. `mcp-approve` shows the program and its
tools and asks before it lets a chat app in (`--yes` for scripts; `mcp-pairings` shows them too); `mcp-approve --tools a,b <pairing id>` lets a chat app use tools that came later. It also
says which tools bring a page that the chat app shows.

`https://relay.example` stands for the Ligature relay you use; a staging home pairs with
its staging relay. Apps reach the same relay through `ChatGateway` on their own path (`/<app>/mcp`,
for example `/taupe/mcp`), where the relay passes only the tools it lists for that app and,
when it asks for proof of purchase, needs `ChatGateway.entitlement(jws:)` set (a StoreKit
transaction's JWS, sent after every connect).

A hosted relay charges for chat apps on every path, the CLI's included: it serves a library only
while something pays for it (a purchase in a LUFF app, or a rented home). The server names its
library on connect, and when the relay asks (its `entitlement` frame names the checker), signs a
`colophon.membership` call with the member's key to prove it belongs to that library. The relay's
answer is printed and kept for `mcp-status`: "Chat apps are paid for through 3 Jan 2027", or
"This library has no paid access for chat apps through the relay". `colophon mcp` with no relay
(standard input, or `--http` on this machine) needs no paid access. A relay run for development
may be set to serve every library (`RELAY_FREE=development` on the relay).

The server follows the member's own access: after every sync (each chat-app call, and every five
minutes) it ends the pairings that would outlive the member, and all of them once the member is
removed, and says so on standard error.

The server prints the stable tunnel ID and logs an initial selection code to
stderr. Request a fresh code from the running server with `mcp-code`. Ligature
keeps one live code per library. A fresh code replaces the previous one and
works once within ten minutes.

1. Add a custom MCP connector in ChatGPT or Claude with
   `https://relay.example/mcp` and start its OAuth sign-in.
2. On the relay's “Connect … to your library” screen, enter the six-character
   selection code from `mcp-code` and click **Continue**. The same field also
   accepts the full library address, `https://relay.example/t/TUNNEL_ID/mcp`,
   using the tunnel ID from stdout.
3. On the “Approve … on your device” screen, compare the verification code with the
   request printed by `mcp-approve --wait`. Enter the code shown in the browser
   when the terminal prompts for it. Approve only the request you initiated.
   The browser polls for approval and returns you to the chat app.

```sh
colophon --dir .library-agent mcp-code
colophon --dir .library-agent mcp-approve --wait 120
colophon --dir .library-agent mcp-status
colophon --dir .library-agent mcp-pairings
colophon --dir .library-agent mcp-approve 481-902
colophon --dir .library-agent mcp-deny 481-902
colophon --dir .library-agent mcp-revoke "$pairing_id"
```

The code is made from the sign-in itself: who asks, the exact address it returns to, its challenge,
the access asked for and a random value this machine picks last. Your machine and the relay's page
each make it, so if two sign-ins were mixed up the codes differ. Allow a request only when the code
and the address match the chat app in front of you. The code does not protect you from a dishonest relay:
one could use an approval you gave, within what it allows, until its end, and it can read what passes
through it. Nor does it protect you from someone who sends you a link to a sign-in of their own: that code
matches too, and only the address shows it. Never approve a sign-in that you didn't start.

`--wait` takes the oldest pending request, or waits up to the given number of
seconds for one to arrive. Pass `--code` with the verification code from the
browser to skip the terminal prompt. Use `mcp-deny` in place of approval to
reject a pending request. Pending requests expire after ten minutes. Revoke an
approved pairing by the ID shown by `mcp-pairings`. Approved pairings can call
the server member's read tools within its grant. With `mcp-approve --propose`,
a pairing can also suggest operations that the member is allowed to offer.
`mcp-approve --save garden` lets the chat app save in the sections you name, off unless you say so
and never where the key itself may only read or suggest. It works through `agent mcp --relay`,
which does what you asked for in your words, keeps those words and what was there before, and
offers the rest. A pairing with `--propose` alone never takes a request you wrote in the app.
The library has only the chat app's word for what you said there, and the relay in between could
use the same access, so give this only to a chat app and a relay you trust.
`colophon call <tool> --propose` suggests a change with a key that could make it.
A suggestion waits for a person to accept it. A read-only member still offers
only reads. Retrying a request ID on the same pairing repeats its receipt.
The same ID on a different pairing is a separate request.

The Ligature Worker seals its OAuth pairing and MCP requests to the device's
public key. The device returns sealed replies and also accepts authenticated
direct relay requests.

`mcp-status` checks that the server's process is alive and shows whether its tunnel is open
and since when, and how many chat apps are paired (`mcp-pairings` lists them with their ends).
Use `--json` for structured output. A pairing ends after 30 days by default (`--days`), and
never later than the server member's own end.

Server events go to stderr: relay connections, disconnections and reconnect attempts, and
selection codes. The log includes selection codes, so keep it private.

#### launchd on macOS

Save this as `~/Library/LaunchAgents/com.example.colophon-mcp.plist`. Use
absolute paths for the `colophon` binary, the agent directory and the log file. Create the log first with mode 0600.

```xml
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>Label</key><string>com.example.colophon-mcp</string>
  <key>ProgramArguments</key><array>
    <string>/absolute/path/to/colophon</string>
    <string>--dir</string><string>/absolute/path/to/.library-agent</string>
    <string>mcp</string><string>--relay</string><string>https://relay.example</string>
  </array>
  <key>KeepAlive</key><true/>
  <key>StandardErrorPath</key><string>/absolute/path/to/colophon-mcp.log</string>
</dict></plist>
```

Load it with `launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/com.example.colophon-mcp.plist`.

#### systemd on Linux

Save this as `~/.config/systemd/user/colophon-mcp.service` and replace the paths.

```ini
[Unit]
Description=Colophon MCP relay

[Service]
ExecStart=/absolute/path/to/colophon --dir %h/.library-agent mcp --relay https://relay.example
Restart=on-failure

[Install]
WantedBy=default.target
```

Start with `systemctl --user enable --now colophon-mcp.service`. Read the log with
`journalctl --user -u colophon-mcp.service`.

## Devices, apps and agents

An app, agent, device or server asks to be let in with `request` (or an agent with `join`,
given the library's address). It prints one line, and on standard error where the library's
keeper approves it: in an app, Settings > Library > Access > Give an App or Agent Access for
an app or agent, Settings > Library > Let a Device In for a device; or `colophon approve <line>`
on the computer that keeps the library's key. A server is let in only with `colophon approve`.
A phone that shows "On a computer, copy the request and run colophon approve with it" means
the same: paste its request line into `approve`.

Until it is let in, every command as that key exits 3 (`awaitingApproval`) and says since when
it waits, what it asked for, where to approve it, the line again, and `colophon leave` to stop
asking. The first command after approval lets it in by itself.

`approve` shows what the request asks for in words (the parts it would change, suggest
changes to or read, and until when), any kinds outside what agents are offered by default, and
what it asked for and would not get, then asks. `--json` answers with `asked`, `granted` and
`notGiven`. Naming a service, purpose or part the request did not ask for is refused. A part the library does not keep yet is refused with the exact `namespace add` command.

| Command | What it says |
| --- | --- |
| `status` | per key on this computer: what it can do and until when, changes left, last catch-up; or what it waits for and where; or when its access ended and how to extend it |
| `members` | every device, app and agent let in, what each can change, suggest or read, and until when; one still waiting is marked. Where the library's home keeps it, also when each was last seen, with which app and version, and whether it stopped following the library or needs a newer version, and since when (`seen` in `--json`). `keys` says the same of keys |
| `revoke <key>` | ends that access; the parts it read get a new key. Where owners decide together, any one of them can do it. A key that only lets others in ends only what it let in itself, and what such a member read gets its new key at an owner's next `sync`; anything its key holds together with others stays, and is named with the change that takes it out |
| `access <key> ...` | changes what one already in may do, in place: `--read`, `--propose` and `--write` give each part named that level, more or less than it has; `--none` takes a part away; `--until` gives an earlier or later end. Less is held by the library's law (`member.limit`): the parts it stops reading get a new key, and writing it loses is closed after this computer's device syncs. The preview says what it may do now and from then on. For an expired grant, use `--until 30d --dry-run` alone to review the access that would return under current limits. Renewal preserves operation restrictions and includes missing history for permitted collections. Review changes to permissions separately |
| `conflicts` | Lists the versions and who wrote each. Copy the command beside the version you want, `conflicts keep <alternative or current> --review <review> [--yes]`. The review identifies one part of a book or note, its head and the listed alternatives for this library and key. If these change, list them again. Deleting a note and starting another reading are separate actions. Notes with app-specific fields stay open for review in the originating app. |
| `purchases` | the purchases the library keeps: which app bought each, what it covers (that app's kind of data, or the whole library for a rented home), and whether it is live until a date, renewing, or ended; no receipt is printed |
| `changes` | what is waiting to change (keys, homes, access) and when each takes effect, until when it can be refused, and what changed since the last look that no key here signed; `changes refuse <id>` says no |
| `address` | the library's address, for Use a Library You Already Have on another device |
| `leave` | deletes this computer's key; the keeper still ends its access with `revoke` |

### Commands that only read

These catch up with the library's home and change nothing in the library: `status`, `tools`,
`query`, `log`, `members`, `keys`, `namespaces`, `homes`, `requests`, `purchases`, `address`,
`proposals`, `changes`, `conflicts`, `read`, `inbox`, `tier` without a new tier, `cosign` alone,
`law show|graph|check|preview|acts|try`, `module read|list`, `lookup books`,
`lookup covers --check`, `sign` and `check`. `requests decline`, `changes refuse` and `conflicts keep` are a person's own answer:
declining is one signed call to the home, and the other two change the library. A catch-up still
sends what an earlier command saved here and couldn't publish.

A library's own key also has work of its own: when someone's access ended, the parts they read
need a new key, and a member may lack a key it should have. `sync` and the commands that change
the library do that, and say what they did ("Renewed the books key: 1 member whose access ended no
longer reads new books."; `upkeep` in the JSON of `sync`). A command that only reads says that it
is due and leaves it. An MCP server that runs with a key of the library does it too, each time it
catches up, also when all it is asked for is reads: it may be all that runs with that key.

### Changes that leave someone behind

Some changes can't be read by older versions of an app: whoever uses one stops following the
library until it is updated. The first yes to a suggestion of several records in a section is
milder: older versions get everything else and only don't show what it wrote (`follows` is true
in the list). Before such a change is signed, the CLI lists who that is, with the
app, its version and when it was last seen. On a terminal it asks, and the answer is no unless you
say yes. Without a terminal the change is refused (exit 2, reason `leavesBehind`, the list as
`leavesBehind`); `--leave-behind` on the same command goes ahead. `--yes` doesn't. A dry run shows
the same list. What `sync` does by itself is left out instead, and an MCP server never goes ahead.

A home that can't read a change has to be updated first (exit 2, reason `homeNeedsUpdate`), and
`--leave-behind` doesn't pass that: the home would take nothing that comes after it. The exception
is a change that only takes access away (`revoke`, `keys remove`, `homes remove`, an earlier end or
less access, new keys after that): no device or app holds it up, and a home that can't read it is
listed under `leavesBehind` with `home` true. `--leave-behind` goes ahead, and until that home is
updated it takes neither this change nor a later one, and may still answer whoever lost access.
Taking out one of two owners who decide together is no such change, since the other then decides alone. New
keys that `sync` makes after a removal wait for nobody. `create` and
`home add` ask the home before anything is made there, and stop with the same words.

### When this computer can't follow

When a newer version wrote something this one can't read (the home hands over an entry that the
library's keys signed and this version doesn't know, or lists a newer version that read further),
`sync` fails (exit 2, reason
`cannotFollow` or `newerFormat`) and says since when, how old this computer's copy is, and to
install the newest colophon; `since` and `asOf` are in the JSON, and `status` says it too. The MCP
server keeps answering reads from the copy it has, with `notFollowing` in each answer, refuses
writes with the same words, and says it on standard error once and then every hour while it lasts.
A home that couldn't be reached is exit 4, never this, and one that hands over nothing, or something
broken, for however long, is `unavailable`: a newer version wouldn't help.

### Changes that wait

A library whose rules hold changes for a delay (after `law adopt` of a law with one) does
not let a device in, give or narrow access, add a part, change keys or change homes at once.
`approve`, `namespace add`, `revoke`, `access`, `keys add`, `keys remove` and `homes main|remove`
then all say the same thing: "Waiting until 16 Dec 2026, 14:05 UTC: ...", the
`colophon law enact <id>` that finishes it after that, and `colophon law cancel` to call it off
before; with `--json`, `held: true`, `proposal` and `dueAt`. A change to keys or homes that waits
the recovery delay instead (one key, no law) says when it takes effect, with `waiting: true` and
`dueAt`. `colophon changes` lists everything waiting with its date.

### Exit codes

`0` success; `1` a usage mistake or a local failure; `2` refused, with a reason code; `3` not
let in yet, ended or removed (ask the person who keeps the library); `4` the home could not be
reached or asked to wait (retry later, after `retryAfter` seconds when given).

`read` prints an answer only with `0`. A record that isn't there is an answer (`null`). With `2`
nothing was read, and the reason says why: `notGranted` when this key may not read the part or the
library has no such part, `notReadable` when the key that opens the part has not reached this
computer, `malformed` when there is no such query or it doesn't take that input. Input that isn't a
JSON object is a usage mistake (`1`). With `3` this key is out: `expired` when its access ended,
`revoked` when it was removed, by its home's word where this computer can't learn it any more, or
`notGranted` when the home gave no reason or this key is not a member in the history here. So `notGranted` comes with `2` or `3`, and a script that
has to tell them apart looks at the exit code. Update a home before the `colophon` commands that use
it: one from before 0.8 says `revoked` also of an end that the library's rules set, and
`colophon leave`, the way back it then names, replaces a key that a renewal would have kept.
In 0.7 and before, `read` printed `"ok": false` and exited `0` when it was refused.

## A second home

`colophon homes` lists the library's homes. `colophon home add https://host/v1/libraries/<slot>`
asks that home's provisioning door for a place (`COLOPHON_PROVISION_TOKEN` is its setup code when
the door is token-gated) and appoints it with the library's key. Every member then syncs with every
home the history names. The library's key is one key, so a change to its homes is not a full set
(spec §8.7): it waits the library's recovery delay (3 days by default), and `home add` says when
it takes effect. Adding the home from an app with the device and a passkey together (Library >
Homes > Add a Home) takes effect at once. `docs/self-hosting/second-home.md` runs a home on your
own computer.

Wherever a command takes a home's address, it takes what the apps take: `https://`, a name of letters,
digits, dots and hyphens or an IPv4 address written in full, a port if it isn't 443, and a path. Capital letters in
the name, `:443` and a last slash are dropped. An IPv6 address, a `_`, a user, a last dot or plain `http`
to another machine is refused with exit 1. A library that is already at a number such as `https://10.1`
is still joined there.

`colophon homes main <home>` makes another home the one that orders the library's changes, and
`colophon homes remove <home>` removes one (a home is named by its address, as `homes` lists it).
The main home can't be removed (make another main first), nor the last one. Each waits the
recovery delay like `home add` and says when it takes effect; `colophon changes` lists it, and
another key can refuse it until then.
