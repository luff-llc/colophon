# Checking Colophon from the command line

Run `scripts/test-cli.sh` at the repository root. Edition also runs it as part of
`scripts/release-check.sh`. It needs Bun, OpenSSL, Rust with the wasm32-unknown-unknown
target, and Concordance with interaction chains and declared refusal codes.
Concordance 0.3 lacks the runner. The reviewed source revision is
`704d030240d230a49a9c85a7dd30b94c62093b7b`. Select a local build with
`CONCORDANCE_BIN=/absolute/path/to/concordance`.

The command runs every Rust CLI test, including the real relay cases, and then
executes all files under `chains/` through the compiled program. Each chain uses
new member directories. The reference home runs on a free loopback port, accepts
a freshly generated provisioning token and holds only the temporary libraries.
The `test-hooks` binary sends requests for `https://home.test/` to that port.
The normal build has no such mapping. It must reject a loopback server’s untrusted
certificate with exit 4 before sending an HTTP request or saving a member.
The controls that approve, decide or revoke
make real changes. Run these journeys only with the disposable setup in the script.

- **Replace a player.** Preview a restricted grant, prove a denied write has no
  effect, allow progress, remove the writer and read the original 12:34 mark and
  the accepted 13:05 position immediately. This checks library behavior. App
  launch, the review screen and playback still require device checks.
- **Remove a reader.** Check the law before and after a preview, sign the change,
  rotate the notes key and read and write as a remaining member.
- **Decide suggestions.** Verify request replay, conflicting input, acceptance,
  rejection and the distinction between local departure and owner revocation.
- **Save an article.** Read its title, location and retention through the library.
- **Staging, not production.** A limited approver lets an agent deploy to staging, can give
  neither production nor more time than it has, and takes the agent with it when it is removed.
- **Two owners.** A second computer becomes an owner, writes, and the first reads it.
- **Install a module.** Read it, try it without signing anything, install it for an agent, see its
  rule refuse a write, upgrade it and take it out. The agent is out with it and its records stay.
- **See one app's record in another.** A module brings a translation. The board's key reads an issue
  as a card and writes a change back, one that would not read back exactly is refused, and the issue
  stays when the module goes. No command applies a translation yet: `scripts/translate-record.ts`
  does it here with the Rust and the JavaScript reader, which have to agree. No app is checked by this.
- **Ask a standing agent.** What the person asked for is done, the rest is offered, one offer is taken
  and the change undone, and a request called off before the agent comes changes nothing. A stand-in
  program that always gives the same answer takes the place of a model.
- **Read across transports.** The same read-only controls query one temporary
  library through the CLI and a real stdio MCP server.

Edition keeps each transport’s unsigned project check and matching self-claim under
`$XDG_STATE_HOME/colophon/checks` (by default `~/.local/state/colophon/checks`).
For standalone runs, set `CONCORDANCE_RECORD_DIR` to an absolute directory outside
the checkout to keep them. Each run gets a new directory named by its check ID.
They identify the revision, runner and steps. The raw invocation reports and
temporary member keys are removed on exit. An exit code for a usage error, a crash
or a transport failure never satisfies a grant refusal.
