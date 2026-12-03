# Colophon CLI

## Fifteen minutes on a local home

Use Node 24, Bun, Rust’s wasm target and the repository’s wasm-bindgen version. From
the checkout root, build the JS package and the relay module.

```sh
npm ci --prefix js
npm run --prefix js build
cargo build --locked --release --target wasm32-unknown-unknown -p colophon-home-wasm
```

On the studio Mac, run the builds in the shared Colophon pressroom lane. Start
a loopback relay with a provisionable slot. The public URL is also the signed call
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

In another shell at the checkout root:

```sh
export NODE_EXTRA_CA_CERTS="$PWD/.cli-relay/tls.crt"
colophon() { node js/dist/cli/bin.js "$@"; }
home=https://localhost/v1/libraries/project1
colophon --dir .owner create --home "$home" --namespaces notes
account='<account from create>'
request=$(colophon --dir .agent request --account "$account" --home "$home" \
  --role agent --label 'Project agent' --read notes)
colophon --dir .owner approve "$request" --read notes --expires 7d
colophon --dir .owner write notes note.put '{"id":"first","text":"Hello"}'
colophon --dir .owner read notes
colophon --dir .agent read notes
```

## An agent on another machine

Give it the account ID and internet-reachable HTTPS slot URL from `create`. It
runs `request` and pastes the single output line back to the owner over a channel
where the owner can identify the sender. The line contains a signed request and
public keys. The owner runs `approve` with the intended limits. The agent then
runs `read` in its original directory. It fetches verified admission from the home.
For a token-gated relay, set `COLOPHON_PROVISION_TOKEN` for the owner’s `create`.

`say` and `inbox` use `notes`. `--to` filters inbox display. Anyone with read
access to `notes` can read the records. Save an inbox cursor to resume after
that operation in the current fold. `--watch` polls every two seconds. To use
`sign`, both `request` and `approve` take `--service <audience> --purposes <p,...>`.
With namespace flags, approval caps access per namespace. With neither flag it
allows the requested records at up to read or write. `members` shows the SDK’s
aggregate record access.

## State directory

`--dir` defaults to `./.colophon`. Reuse it across runs. It contains the 0600
member key, the separate owner controller key for `create`, device sealing keys,
records, the session journal and `cli.json`. The directory must be 0700. Keep it
out of Git and run one command at a time per directory. `status` attempts a sync
and reports its result. `--json` emits JSON on stdout and errors on stderr. In
watch mode each update is a separate JSON line.

## A chat session reads a library

Use an owner directory on an account with `reading.books`. Preview the import with `--dry-run`.

```sh
colophon --dir .owner import books books.json
request=$(colophon --dir .library-agent request --account "$account" --home "$home" \
  --role agent --label 'Library chat' --read reading.books)
colophon --dir .owner approve "$request" --read reading.books --expires 7d
colophon --dir .library-agent mcp
```

Run the request and MCP commands on the Mac that holds the agent directory.
For a plain HTTP MCP deployment, put an HTTPS endpoint in front of the Mac's
loopback server. The endpoint must handle sign-in and forward MCP POSTs to
`http://127.0.0.1:8765/mcp` with the bearer token. Create `mcp.token` with
mode 0600 and fill it with a random token before starting the server.

```sh
colophon --dir .library-agent mcp --http 8765 --token-file mcp.token
```

If forwarding an Origin header, list its exact origin with `--allow-origin`.
In stdio and plain HTTP modes, data calls may wait for the next 30-second sync
to verify access.

### Ligature relay

Keep the read-only library member running on the Mac mini. Relay mode uses Bun
for the outbound WebSocket and opens no local listener. Use the same member
directory for the server and its pairing commands.

```sh
bun "$(command -v colophon)" --dir .library-agent mcp --relay https://ligature.toolsperson.com
```

The command prints the stable tunnel ID and logs a one-use relay selection code
to stderr. Restart it to get another selection code. Use your relay's configured
origin in both the command and the chat app.

1. Add a custom MCP connector in ChatGPT or Claude with
   `https://ligature.toolsperson.com/mcp` and start its OAuth sign-in.
2. On the relay's “Connect … to your library” screen, enter the six-character
   selection code from stderr and click **Continue**. The same field also
   accepts the full library address, `https://ligature.toolsperson.com/t/TUNNEL_ID/mcp`,
   using the tunnel ID from stdout.
3. On the “Allow … in Marginalia” screen, compare the verification code with the
   pending request on the Mac mini. Approve only the request you initiated.
   The browser polls for approval and returns you to the chat app.

```sh
colophon --dir .library-agent mcp-pairings
colophon --dir .library-agent mcp-approve 481-902
colophon --dir .library-agent mcp-deny 481-902
colophon --dir .library-agent mcp-revoke "$pairing_id"
```

Use `mcp-deny` in place of approval to reject a pending request. Pending
requests expire after ten minutes. Revoke an approved pairing by the ID shown
by `mcp-pairings`. Approval grants only book search and book detail. The relay
can read the calls and replies.

The Ligature Worker seals its OAuth pairing and MCP requests to the device's
public key. The device returns sealed replies and also accepts authenticated
direct relay requests.
