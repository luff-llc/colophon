//! The command line (docs/agent-access.md §5). Parsed by hand: the grammar is small, and every
//! rule is tested here.
use crate::error::{usage, CliError, CliResult};
use colophon_core::v05::terms::valid_namespace;
use serde_json::{json, Value};

/// The help text.
pub const USAGE: &str = "\
usage: colophon [--json] [--dir <directory>] [--as <key>] <command> [options]

A library has parts (reading.books, reading.saved, listening.podcasts, notes, ...), keys that
may change its keys and homes, and the devices, apps and agents it lets in. A <key> below is a
key this computer keeps, by its name here (`colophon status` lists them).

keeping a library (in its own --dir):
  create --home <https://host> [--namespaces a,b] [--label <label>] [--expires 1d]
       [--history public|members]
                      make a library with its own key and this computer's device, and give it
                      that home (COLOPHON_PROVISION_TOKEN is the home's setup code, if any);
                      --namespaces names its parts (all built-in parts by default);
                      --history public lets anyone read its history, which a person's library
                      needs for its links to be checked elsewhere; --expires makes a test library
  address             the library's address, for another device to open it
  approve <request> [--read a,b] [--propose a,b] [--write a,b] [--expires 30m|12h|7d|2w|never]
       [--service <audience> --purposes a,b [--no-sessions]] [--check <its check>] [--yes] [--dry-run]
                      let in the app, agent or device that printed <request>: never more than
                      it asked; --read/--propose/--write/--service give only what they name,
                      --no-sessions keeps it from starting sessions there, --expires says when it
                      ends (an agent's or server's access ends after 30 days unless you say
                      another time, or never); with no terminal to ask on it needs --yes. <request> may be the ID
                      `requests` shows for a device waiting at the library's home:
                      compare its check with the one the device shows, or pass that
                      one with --check (with --yes it is needed). A dry run of an ID asks the
                      home for that request with one signed read, and signs nothing else
  requests            the devices waiting at the library's home to be let in, with what each
                      asks for, when it asked and when its request ends
  requests decline <id>
                      Don't Allow: the device is told it was not let in, with the date
  --as <kept/owner> approve <request> --import-for <kept/device> [--yes --review <review>]
                      review temporary write and import access for a separate device
  members [list]      every device, app and agent let in, with what each can do and until
                      when, and the person each is linked to
  members link <key> --project <library>
                      in a person's own library: a proof that <key> of that project library
                      is this person, for the project's keeper
  members link <key> --proof <proof>
                      in the project library: check the person's proof at their home and keep it
  revoke <key>        end a device's, app's or agent's access (its ID, the start of it, or its label)
  keys                every key of the library: its name, kind, when it was added, whether it
                      can change keys, and when a waiting change takes effect
  keys add <request> [--check <its check>] [--yes] [--dry-run]
                      make another device's key a key of the library (it can then change
                      keys, let devices in and add its own passkey). Nothing to paste back:
                      the device sees it on its next sync. Run again to let it open the
                      library on its own
  keys add <request> --service <audience> --purposes a,b --expires 30d [--longest 24h]
                      a key that asked only to let others in (keys request --approver): it may
                      give no more than this, no longer than --longest at a time, and whoever
                      is in through it goes when it does. --unlimited gives it no such limits
  keys request <address> --label <name> [--owner | --approver]
                      on another computer: ask to be a key of that library: your own second
                      computer, which decides alone as this one does; with --owner another
                      person, and from then on the owners decide together; with --approver only
                      to let others in. Prints the line for `keys add`
  keys request <address> --label <name> --security-key
                      what to do in an app to make a security key a key of the library
  keys request <address> --label <name> --touch <touch-id | security-key>
                      a key here that only signs calls, and each time by a touch: this Mac's
                      Touch ID, or a USB security key. Prints the line for `keys add`
  keys add <request> --signs production.deploy[,b] --expires 365d [--yes] [--dry-run]
                      what that key may sign for, and until when. It does nothing else
  cosign [<line> | -] [--yes | --dry-run | --call-off]
  cosign <line | answer> [--drop-late-writes]
                      where owners decide together, a change prints a line for another owner.
                      Their `cosign <line>` shows the change and prints an answer; `cosign
                      <answer>` here completes it. With - the line is read from standard
                      input, for one longer than an argument may be; with no terminal to ask on
                      it then needs --yes. --drop-late-writes signs or completes a change without
                      what someone who loses access by it wrote that it doesn't keep. --call-off drops a change made
                      here. Alone, cosign lists what waits for a signature
  keys remove <name|ID start> [--yes] [--dry-run]
                      a lost passkey, security key or device key stops opening the library;
                      says when, if the library makes the removal wait
  access <key> [--read a,b] [--propose a,b] [--write a,b] [--none a,b] [--until 30d|never]
       [--yes] [--dry-run]
                      change what a device, app or agent already in may do, in place: each
                      part named gets that level, more or less than it has; --none takes a part
                      away; --until gives an earlier or later end (--expires is the same).
                      Less is held by the library's law: reading taken away gets a new key
                      there, and writing taken away is closed after this computer's device
                      syncs, with the edits received so far
  access <key> --share-again [--from <part>:<number>]
                      give a device, app or agent the library's keys once more, when it says
                      that one is wrong. A day's limit may stop a long history; it then says
                      the --from to go on with the next day
  changes [--keep]    what is waiting to change in the library (new keys, homes, access) and
                      when each takes effect, and what changed that no key here signed
  changes refuse <id> say no to a waiting change of keys or homes, before its deadline
  changes let-stay    whoever a change that did not happen would have ended may stay in the library
  purchases           what the library's purchases cover, which app bought each, until when,
                      and whether it is live or ended (no receipt is printed)
  conflicts           what was changed on two devices at once and kept aside (a book's
                      reading plan, a note's text), with each version and who wrote it
  conflicts keep <alternative|current> --review <review> [--yes]
                      keep one version: it names exactly the versions shown, so a change
                      made since is never overwritten unseen
  proposals [--namespace <part>]
                      what agents suggested, and how each was answered
  accept|decline --namespace <part> <proposal>...
  accept|decline --namespace <part> --list <list>
                      answer everything still open of one list; what no longer fits stays
                      open and is named
  namespace add <part> [--kinds <file>]
                      add a part to the library: a built-in one by its name, or your own with
                      its record kinds (a JSON array of kind documents); this computer's
                      device can then change it
  namespaces          the library's parts and their kinds
  kinds update <part> <file>
                      replace one kind document of a part (a JSON object with its name)
  homes               the library's homes, which one is main, and a change to them that waits
  homes main <home> [--yes] [--dry-run]
                      make that home (its address, as `homes` lists it) the one that orders the
                      library's changes
  homes remove <home> [--yes] [--dry-run]
                      a home stops keeping the library (not the main one, nor the last)
  home add <https://host>
                      ask another home for a place and add it (COLOPHON_PROVISION_TOKEN is
                      its setup code)
  write <part> <kind> <json> [--propose]
                      write one record as the acting key (a suggestion with --propose)
  fill <part> --count <n> [--tag <t>] [--feed-base <url>] [--write-feeds <dir>]
                      a test library only: n items of the app that owns the part
                      (listening.podcasts: shows, episodes, progress, finished, queue;
                      reading.saved: articles), published once at the end
  tier [<part> [local|tailnet|tunnel|public]] [--yes]
                      from where a part's pages can be opened: this computer (every part starts
                      there), your Tailscale network, a tunnel after signing in, or by anyone.
                      It changes no one's access; reaching further asks first
  module read <file> [--into <part>]
                      what a module's document brings, and whether a library would take all of
                      it; needs no library. --into puts one that fits any part into that part
  rename <id> <name>  a display name change; undo it by renaming again
  say <text> [--to <key>]   a short message in notes (anyone who reads notes reads it)
  inbox [--since <cursor>] [--watch]
                      messages to this key or to everyone; --watch prints each as it comes,
                      looking less often while nothing arrives
  follow              keep a live connection to the library's home and keep what the person is
                      doing now ready for `now`; prints a JSON line when it changes, and runs
                      until stopped. It holds its key, so give it one of its own
  now [--context]     what the person is doing now, from the running `follow`, at once and with
                      no network; --context prints plain text for an agent's prompt, and nothing
                      when nothing is going on
  read <part> [<query> [<json>]]
                      the part as this key reads it, or one of its queries
  sign --audience <https URL or urn:> --purpose <p> [--args <json>]
                      a signed call for a service this key was given (request and approve take
                      --service <https URL or urn:> --purposes a,b for it)
  sign --touch --audience <a> --purpose <p> [--args <json>]
                      says what is being signed, waits for a person to touch a key that may
                      sign for it (keys add --signs), and prints the call
  session start --service <audience> --purposes a,b --out <file> [--for 1h]
                      a throwaway key for one service, for a helper this key starts; it can do
                      no more than this key and ends by itself (request --sessions asks for it)
  session end         end every session this key started
  sign --session <file> --audience <a> --purpose <p> [--args <json>]
                      a signed call with a session's key, on any computer
  check <call> --audience <a> --purpose <p> [--touch [--key <id>[,<id>]]]
                      for a service or a script before it acts: whether the library lets this
                      signed call do that, now; each call is accepted once.
                      --touch refuses one nobody touched a key for, and
                      --key one by any other key than these
  copy --from <key> [--expires 7d] [--dry-run] | --resume <copy> | --delete <library> | --gc
                      copy what <key> reads into a test library on COLOPHON_STAGING_PREFIX or a
                      local home; --resume continues a copy; --gc removes ended test libraries
                      and --delete removes one by its full ID
  combine --from <source> --into <kept-key> --bring-in
                      bring in records with existing import access and leave the source open
  combine --into <kept-key> --take-back <source-library-id>
                      retract matching import publications from the kept library
  combine --from <source-library-id> --into <kept-key> --close
                      permanently close the source after checking its records in the kept library
  combine --from <source> --into-new [--label L] [--expires 1d]
                      set up an empty library with a separate importer, without moving records
                      expiry requires the staging home or a loopback home
  Each combine step previews by default. Repeat with --yes --review <review> to apply it.
  upgrade --from <library-id> --rehearse [--with <library-id>]
                      move this library's records into a new one kept only in a temporary
                      folder, compare the two, and delete it. Nothing is sent or changed.
                      --with then brings a second library's records in and checks both
  upgrade --from <library-id> [--yes --review <review>]
                      make a new library at the same home, move every record into it with its
                      original writer and date, and compare the two. The old library stays open.
                      Run the same command again to go on after an interruption
  import books <file|folder> [--dry-run]
  import saved <reader-export.json> [--dry-run]
                      bring an export in as this directory's device; a dry run reports
                      what would change and writes nothing
  lookup books --title <t> [--author <a>] [--isbn <i>]
                      a book's editions and covers in outside catalogues (Open Library; Google
                      Books with COLOPHON_GOOGLE_BOOKS_KEY), ranked sure/likely/unsure; only the
                      title, author and ISBN are sent; needs no library
  books suggest --title <t> --author <a> --from <namespace>:<record id> --label <label>
       [--url <url>] [--from-kind <kind>] [--isbn <i>] [--id <book id>] [--propose] [--dry-run]
                      add a book suggested by an episode (listening.podcasts) or a saved item
                      (reading.saved) as a candidate, \"Suggested by <label>\"; the person keeps it
                      (setPlan wantToRead) or dismisses it (deleteBook) in their app
  lookup covers [--dry-run] [--check] [--limit N]
                      fill blank covers (and blank ISBN, year, pages) from sure or likely
                      matches, never replacing a value; --check only lists filled covers that
                      look wrong and writes nothing; the report lists every write

asking to be let in (an app, agent, device or server):
  request --account <library id> --home <url> --label <label> [--role agent|device|server]
       [--read a,b] [--propose a,b] [--write a,b] [--service <audience> --purposes a,b]
                      print one line for the library's keeper to approve (in an app: Settings >
                      Library > Access > Give an App or Agent Access; or `colophon approve`);
                      later commands pick up the approval themselves
  join <address> --label <label> --ask <part>:<read|propose|write> [--kinds a,b]...
       [--allow-extra-kinds] [--wait] [--timeout <seconds>] [--accept-unpinned]
                      ask to be let in as an agent; run again to resume. <address> is the
                      library's address (`<library id> <home>`: Copy Library Address on a
                      device, or `colophon address`), or {\"home\",\"account\",\"seq\",\"head\"}
                      or a file holding either. A home's address alone can't show which library
                      you join: it needs --accept-unpinned, or a yes on a terminal.
                      write and propose ask only for the kinds the part offers agents;
                      --kinds narrows them

commands:
  status              the keys on this computer: what each can do and until when, or what it
                      waits for and where to approve it
  tools               the tools this key may call, with their effects
  call <tool> [--input <json> | --input - | --input @<file>] [--request-id <id>] [--no-sync]
       [--propose]        --propose only suggests it, also with a key that may change it
  query <tool> [--input ...] [--no-sync]
                      call a read tool
  sync                catch up with the library's home once, take up a key that was let in, and
                      do what is due (renew a key a removed member still had). It says what it did
  sync --watch [--every <time>]
                      stay running and print one JSON line each time parts of the library
                      changed elsewhere, with when and which (`changed`). It hears from
                      the home at once; while it can't, it asks every 30 s and `stream` is false.
                      Other commands run beside it. Exit 3 when this key's access ends
  log [--mine] [--namespace <part>] [--limit <n>]
                      what this key wrote
  leave [--yes]       delete this computer's key and copy of the library (the library's
                      keeper still ends its access with `revoke`)
  migrate <directory> [--as <name>]
                      keep using a key the JavaScript colophon kept in <directory> (its
                      --dir): copied here and checked against the library's history; the old
                      directory is left unchanged. A device's key writes nothing to the
                      library. A library's own key also lets in a fresh device for this
                      computer, as `create` does; revoke the old device afterwards
  law show | law graph
                      this library's rules in force, in words, or as a graph (Mermaid)
  law check <file> | law preview <file>
                      a draft law file (\"-\" reads standard input): its warnings, or what
                      it would newly allow and refuse for every key this library knows.
                      Nothing is signed or changed
  law acts | law try <act> <json> | law do <act> <json> [--yes]
                      the named acts (device.add, app.add, agent.add, home.main ...): list
                      them, see what one would change, or do it. <json> is the act's
                      arguments as one object. Removing a reader starts a new key
  law adopt <file> [--yes] | law propose <file> [--yes]
                      adopt a change now or propose it for later. If a change removes
                      permission to write or propose, law do, adopt and propose ask
                      before a final sync (--yes for scripts). Sync other devices first
  law cancel | law enact <proposal> [--drop-late-writes] [--yes]
                      call off waiting changes, or finish a waiting change after its delay
                      (`colophon changes` lists them with their dates). If it ends writing,
                      confirm a check for later edits; --drop-late-writes finishes it as it
                      was signed, without them
  module list         the modules installed here, who does their work and what each may do
  module install <file> --for <key> [--into <part>] [--set <rule>.<field>=<value>]...
                      [--yes] [--dry-run]
                      put a module in: <key> (as `members` lists it) gets what the module asks
                      for, held to its rules, and from then on nothing else. --set gives a rule
                      other settings than the module suggests. Run it again if it stopped
  module upgrade <file> [--for <key>] [--into <part>] [--set ...] [--yes] [--dry-run]
                      a later version in place of the one there, done by the same key and set
                      the same unless you say otherwise
  module remove <name> [--yes] [--dry-run]
                      take a module out: its access ends, what it recorded stays
  mcp                 serve this key's tools over MCP on standard input and output; a key
                      still waiting to be let in gets library_status, which says why
  mcp --relay <origin> [--namespaces a,b] [--through <command>]
                      serve them to chat apps through a Ligature relay: reads, and
                      suggestions for chat apps that may propose; never a write. --through
                      serves an app's own tools instead: an MCP server on standard input and
                      output that asks this key for the library, by the same rules
  mcp --http <port> --token-file <0600 file> [--allow-origin a,b] [--namespaces a,b]
                      serve them over MCP's HTTP transport on 127.0.0.1, to holders of the token
  mcp-pairings        the chat apps connected to this key, and those waiting
  mcp-approve <code> [--propose] [--save a,b] [--days <n>]   (or --wait <seconds> [--code <code>])
                      connect the chat app showing <code>: it reads until its end (30 days by
                      default, never past this key's own end); --propose lets it suggest,
                      --save lets it save in these sections what you ask it for (through
                      agent mcp --relay, with an undo; its word for what you asked is trusted)
                      While mcp --through runs, it shows the program and its tools and asks
                      (--yes for scripts)
  mcp-approve --tools <a,b> <id>
                      let a connected chat app use tools the program behind --through got later
  mcp-deny <code>     refuse a waiting chat app
  mcp-revoke <id>     disconnect a chat app now
  mcp-code            a new code from the running relay server
  mcp-status          whether the relay server runs and is connected, and how many chat apps are connected
  agent run --brief <file> (--command <cmd> | --claude | --url <url> --secret-file <0600 file>)
      [--every 20s] [--look 6h] [--once]
                      stand ready for an app: give each request a person writes to a program,
                      Claude or a webhook, do what they asked, and offer the rest. --look also
                      asks for offers when nothing was requested. Give each agent its own key
  agent run --brief <file> (--wake <url> --secret-file <file> | --routine <url> --token-file <file>)
                      only say that a request waits; the agent then comes in over MCP
  agent mcp --brief <file> [--save] [the options of mcp]
                      the same work as MCP tools, for an agent that comes in by itself. --save
                      trusts its word for what you ask it in its own chat
  agent leave --brief <file>
                      this agent is switched off for good: requests stop waiting for it
  agent kinds         the record kinds an app adds for its agent
  agent module [--brief <file>] [--name <name>]
                      the same kinds as a module, with what the agent asks to do and is told:
                      for `module install --into <part> --for <agent>`
  agent brief <module.json> [--into <part>] [--installed]
                      the brief a module brings, for --brief. --installed refuses where the library
                      has no such module; it can't compare the file with what was installed
  agent ask --brief <file> <text> | show | take <change> | decline <change> | undo <change>
                      the person's side, as an app does it
  agent allow --brief <file> --kind <kind> --fields a,b [--make] [--until 30d] [--off]
                      let the agent change these unasked (an owner's own device only)
  agent area <area.json> [--page <ui://section/name>]
                      check an app's agent area, and print the tools it makes
  agent play <showcase.json> --area <area.json>
                      check a showcase and tell its steps; it needs no library and stores nothing
  agent rule <name> <input.json, or - for standard input>
                      ask one of the agent's rules, as agentRule does in the SDKs, for a program
                      in another language: press, changesCard, accept, ...; it needs no library
  agent replay <request id> --brief <file> [--area <area.json>]
                      what an agent did for a request, step by step; it only reads
  outside setup | connections | waiting | allow <run> | decline <run> | log [--limit <n>]
                      apps outside the library, such as an issue tracker or a mailbox, for agents
                      that never get the sign-in (docs/outside-apps.md). These are the person's side:
                      add the part, see what is connected and who may use it, answer what waits for
                      a yes, and see what was done
  outside give <agent> <connection> [--read yes|ask|no] [--write yes|ask|no] [--delete yes|ask|no]
      [--only <actions>|all] [--where <input>=<value>|<value>,...|none] [--until 30d|never]
      [--events|--no-events] [--off]
                      how far one agent may go there; at first it reads, asks before each change
                      and deletes nothing
  outside connect <app> [--name <name>] [--site <url>] [--key-file <0600 file>] [--webhooks] [--yes] ...
                      on the keeper, where no agent can read its files: sign in to an app. <app> is
                      gitea, github, gmail, google-calendar, google-drive, slack, or a service
                      document of your own; outside connect alone names every option
  outside disconnect <connection> | serve [--port 7466] [--record all] | address [--at <url>]
                      forget a sign-in, do what agents may ask for, and say where they reach it
  outside use <address> | list | find <words> | show <connection> <action>
  outside run <connection> <action> --input <json> [--id <id>] [--wait] [--timeout 10m] | see <run>
  outside events <connection> [--after <n>] [--type <type>] [--wait] | mcp
                      the agent's side: find an action, run it, and read what the app sent. mcp
                      gives the same as MCP tools

options:
  --json              JSON on stdout (the default when stdout is not a terminal)
  --dir <directory>   keep keys there instead of COLOPHON_HOME
  --as <key>          the key to act as (or COLOPHON_MEMBER); <library id>/<key> when ambiguous
  --leave-behind      go ahead with a change that some members' versions can't read; without it
                      the change is refused with a list of who they are (asked on a terminal)

exit codes:
  0  success
  1  usage or local error
  2  refused, with a reason code (by the core or the home)
  3  not let in yet, ended or removed: ask the person who keeps the library
  4  the home could not be reached or asked us to wait: retry later

environment:
  COLOPHON_HOME       the directory keys are kept in (default ~/.colophon)
";

/// One access level asked for in a namespace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ask {
    /// The namespace.
    pub namespace: String,
    /// `read`, `propose` or `write`.
    pub access: String,
    /// The kinds the grant is limited to, if any.
    pub kinds: Option<Vec<String>>,
    /// Kinds asked for outside the level's default set (shown to the approver as exceptions).
    pub extra: Vec<String>,
}

/// The kinds a level asks for by default in `namespace` (docs/agent-access.md §6): `write`, the
/// domain's `Allowed` kinds; `propose`, its `Allowed` and `ProposeOnly` kinds; `read`, none (no
/// `kinds` entry). A namespace whose domain this program does not know offers none.
pub fn default_kinds(namespace: &str, access: &str) -> Option<Vec<String>> {
    (access != "read").then(|| crate::modules().default_agent_kinds(namespace, access))
}

impl Ask {
    /// Settle the kinds: the level's default set, narrowed by `--kinds`. A kind outside the
    /// default set is refused unless `allow_extra`, and is then recorded in `extra`.
    pub fn resolve(&mut self, allow_extra: bool) -> CliResult<()> {
        let Some(defaults) = default_kinds(&self.namespace, &self.access) else {
            return Ok(());
        };
        match &self.kinds {
            None => {
                if defaults.is_empty() {
                    return Err(usage(format!(
                        "no kind of `{}` is offered to agents at {}: name them with --kinds \
                         and --allow-extra-kinds",
                        self.namespace, self.access
                    )));
                }
                self.kinds = Some(defaults);
            }
            Some(asked) => {
                self.extra = asked
                    .iter()
                    .filter(|k| !defaults.contains(k))
                    .cloned()
                    .collect();
                if !self.extra.is_empty() && !allow_extra {
                    return Err(usage(format!(
                        "{} at {} does not offer agents {}: pass --allow-extra-kinds to ask anyway",
                        self.namespace,
                        self.access,
                        self.extra.join(", ")
                    )));
                }
            }
        }
        Ok(())
    }

    /// Parse `<namespace>:<level>`.
    pub fn parse(s: &str) -> CliResult<Self> {
        let (ns, level) = s
            .rsplit_once(':')
            .ok_or_else(|| usage(format!("--ask takes <namespace>:<level>, not `{s}`")))?;
        if !valid_namespace(ns) {
            return Err(usage(format!("`{ns}` is not a namespace")));
        }
        if !matches!(level, "read" | "propose" | "write") {
            return Err(usage(format!(
                "the level is read, propose or write, not `{level}`"
            )));
        }
        Ok(Self {
            namespace: ns.into(),
            access: level.into(),
            kinds: None,
            extra: Vec::new(),
        })
    }
}

/// The terms a membership request asks for (§10): one `records` entry per namespace.
pub fn terms_for(asks: &[Ask]) -> CliResult<Value> {
    let mut seen = std::collections::BTreeSet::new();
    let mut records = Vec::new();
    for a in asks {
        if !seen.insert(a.namespace.as_str()) {
            return Err(usage(format!(
                "`{}` is asked for twice: terms hold one entry per namespace",
                a.namespace
            )));
        }
        let mut e = json!({"namespace": a.namespace, "access": a.access});
        if let Some(k) = &a.kinds {
            e["kinds"] = json!(k);
        }
        records.push(e);
    }
    Ok(json!({ "records": records }))
}

/// Where a call's input comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Input {
    /// No input: `{}`.
    Empty,
    /// The JSON text given.
    Inline(String),
    /// Standard input.
    Stdin,
    /// A file.
    File(String),
}

/// A command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// `join`.
    Join {
        /// A home's base URL, an invite's JSON, or a file holding either.
        invite: String,
        /// The label the person sees.
        label: String,
        /// The access asked for.
        asks: Vec<Ask>,
        /// Keep polling until approved.
        wait: bool,
        /// The longest wait, in seconds.
        timeout_secs: u64,
        /// Trust a bare home URL for the account and head without asking.
        accept_unpinned: bool,
    },
    /// `status`.
    Status,
    /// `tools`.
    Tools,
    /// `call`, and `query` with `read_only`.
    Call {
        /// The tool.
        tool: String,
        /// Its input.
        input: Input,
        /// The request ID that makes the call repeatable.
        request_id: Option<String>,
        /// `query`: only read tools.
        read_only: bool,
        /// Skip the sync before (and after) the call.
        no_sync: bool,
        /// Suggest it, even with a key that may change it.
        propose: bool,
    },
    /// `sync`.
    Sync,
    /// `log`.
    Log {
        /// Only what this member wrote (the only mode in this version).
        mine: bool,
        /// One namespace.
        namespace: Option<String>,
        /// At most this many entries.
        limit: usize,
    },
    /// `migrate <directory>`: move a key the JavaScript CLI kept.
    Migrate {
        /// The JavaScript CLI's state directory.
        from: String,
    },
    /// `leave`.
    Leave {
        /// Confirmed on the command line.
        yes: bool,
    },
    /// `mcp`: the same tools over MCP on standard input and output.
    Mcp,
    /// A command that reads its own options (`crate::owner`): `create`, `request`, `approve`,
    /// `members`, `revoke`, `proposals`, `accept`, `decline`.
    Ext {
        /// The command's name.
        name: String,
        /// Everything after it.
        rest: Vec<String>,
    },
    /// `help`.
    Help,
    /// `version` / `--version`: the version and the commit this CLI was built from.
    Version,
}

impl Command {
    /// Whether the command was given `--dry-run`. Every command that takes the flag reads it from its
    /// own options; one of the others that starts to take it says so here, which the compiler asks for.
    pub fn is_dry_run(&self) -> bool {
        match self {
            Command::Ext { rest, .. } => rest.iter().any(|a| a == "--dry-run"),
            Command::Join { .. }
            | Command::Status
            | Command::Tools
            | Command::Call { .. }
            | Command::Sync
            | Command::Log { .. }
            | Command::Migrate { .. }
            | Command::Leave { .. }
            | Command::Mcp
            | Command::Help
            | Command::Version => false,
        }
    }
}

/// The parsed command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Args {
    /// `--json`.
    pub json: bool,
    /// `--as`.
    pub member: Option<String>,
    /// `--dir`: the directory members are kept in, instead of `COLOPHON_HOME`.
    pub dir: Option<String>,
    /// `--leave-behind`: go ahead with a change that leaves someone behind.
    pub leave_behind: bool,
    /// The command.
    pub command: Command,
}

struct Cursor {
    items: Vec<String>,
    at: usize,
}
impl Cursor {
    fn next(&mut self) -> Option<String> {
        let v = self.items.get(self.at).cloned();
        self.at += 1;
        v
    }
    fn value(&mut self, flag: &str) -> CliResult<String> {
        self.next()
            .ok_or_else(|| usage(format!("{flag} needs a value")))
    }
}

fn parse_input(v: String) -> Input {
    if v == "-" {
        Input::Stdin
    } else if let Some(path) = v.strip_prefix('@') {
        Input::File(path.to_string())
    } else {
        Input::Inline(v)
    }
}

/// Parse the arguments after the program name.
pub fn parse(argv: &[String]) -> CliResult<Args> {
    let mut json = false;
    let mut member = None;
    let mut dir = None;
    let mut leave_behind = false;
    let mut rest = Vec::new();
    // Global options may come anywhere; `--` ends option parsing for them too.
    let mut i = 0;
    while i < argv.len() {
        let a = &argv[i];
        match a.as_str() {
            "--json" => json = true,
            "--leave-behind" => leave_behind = true,
            "--as" => {
                i += 1;
                member = Some(
                    argv.get(i)
                        .cloned()
                        .ok_or_else(|| usage("--as needs a member"))?,
                );
            }
            "--dir" => {
                i += 1;
                dir = Some(
                    argv.get(i)
                        .cloned()
                        .ok_or_else(|| usage("--dir needs a directory"))?,
                );
            }
            "-h" | "--help" => rest.push("help".to_string()),
            "-V" | "--version" => rest.push("version".to_string()),
            _ => rest.push(a.clone()),
        }
        i += 1;
    }
    let mut c = Cursor { items: rest, at: 0 };
    let Some(name) = c.next() else {
        return Ok(Args {
            json,
            member,
            dir,
            leave_behind: false,
            command: Command::Help,
        });
    };
    let command = match name.as_str() {
        "help" => Command::Help,
        "version" => {
            no_more(&mut c)?;
            Command::Version
        }
        "join" => parse_join(&mut c)?,
        "status" => {
            no_more(&mut c)?;
            Command::Status
        }
        "tools" => {
            no_more(&mut c)?;
            Command::Tools
        }
        "sync" if c.items.len() > c.at => Command::Ext {
            name: name.clone(),
            rest: c.items[c.at..].to_vec(),
        },
        "sync" => {
            no_more(&mut c)?;
            Command::Sync
        }
        "mcp" if c.items.len() > c.at => Command::Ext {
            name: name.clone(),
            rest: c.items[c.at..].to_vec(),
        },
        "mcp" => Command::Mcp,
        "call" | "query" => parse_call(&mut c, name == "query")?,
        "create" | "copy" | "combine" | "upgrade" | "request" | "approve" | "members" | "revoke" | "access" | "keys"
        | "proposals" | "changes" | "conflicts" | "purchases" | "address" | "accept" | "decline" | "import" | "namespace" | "namespaces" | "kinds" | "module"
        | "home" | "homes" | "write" | "fill" | "read" | "law" | "lookup" | "books" | "rename" | "tier" | "say" | "inbox" | "requests"
        | "sign" | "session" | "check" | "cosign" | "mcp-pairings" | "mcp-approve" | "mcp-deny" | "mcp-revoke" | "mcp-code"
        | "mcp-status" | "agent" | "outside" | "follow" | "now" => Command::Ext {
            name: name.clone(),
            rest: c.items[c.at..].to_vec(),
        },
        "log" => {
            let mut mine = false;
            let mut namespace = None;
            let mut limit = 200;
            while let Some(a) = c.next() {
                match a.as_str() {
                    "--mine" => mine = true,
                    "--namespace" => {
                        let ns = c.value("--namespace")?;
                        if !valid_namespace(&ns) {
                            return Err(usage(format!("`{ns}` is not a namespace")));
                        }
                        namespace = Some(ns);
                    }
                    "--limit" => {
                        limit = c
                            .value("--limit")?
                            .parse()
                            .ok()
                            .filter(|n| (1..=10_000).contains(n))
                            .ok_or_else(|| usage("--limit is 1 to 10000"))?;
                    }
                    other => return Err(usage(format!("log: unknown option `{other}`"))),
                }
            }
            Command::Log {
                mine,
                namespace,
                limit,
            }
        }
        "migrate" => {
            let from = c
                .next()
                .ok_or_else(|| usage("migrate: name the old colophon directory".to_string()))?;
            no_more(&mut c)?;
            Command::Migrate { from }
        }
        "leave" => {
            let mut yes = false;
            while let Some(a) = c.next() {
                match a.as_str() {
                    "--yes" | "-y" => yes = true,
                    other => return Err(usage(format!("leave: unknown option `{other}`"))),
                }
            }
            Command::Leave { yes }
        }
        other => return Err(usage(format!("unknown command `{other}`"))),
    };
    if leave_behind && !crate::commands::a_person_changes(&command) {
        return Err(usage("--leave-behind goes with a command that changes the library"));
    }
    Ok(Args {
        json,
        member,
        dir,
        leave_behind,
        command,
    })
}

fn no_more(c: &mut Cursor) -> CliResult<()> {
    match c.next() {
        None => Ok(()),
        Some(a) => Err(usage(format!("unexpected `{a}`"))),
    }
}

fn parse_join(c: &mut Cursor) -> CliResult<Command> {
    let mut invite = None;
    let mut label = None;
    let mut asks: Vec<Ask> = Vec::new();
    let mut wait = false;
    let mut timeout_secs = 600;
    let mut accept_unpinned = false;
    let mut allow_extra = false;
    while let Some(a) = c.next() {
        match a.as_str() {
            "--allow-extra-kinds" => allow_extra = true,
            "--label" => {
                let l = c.value("--label")?;
                if l.is_empty() || l.len() > 200 {
                    return Err(usage("a label is 1 to 200 bytes"));
                }
                label = Some(l);
            }
            "--ask" => asks.push(Ask::parse(&c.value("--ask")?)?),
            "--kinds" => {
                let v = c.value("--kinds")?;
                let last = asks
                    .last_mut()
                    .ok_or_else(|| usage("--kinds follows the --ask it limits"))?;
                if last.kinds.is_some() {
                    return Err(usage("one --kinds per --ask"));
                }
                let kinds: Vec<String> = v
                    .split(',')
                    .map(str::trim)
                    .filter(|k| !k.is_empty())
                    .map(str::to_string)
                    .collect();
                if kinds.is_empty() {
                    return Err(usage("--kinds names at least one kind"));
                }
                last.kinds = Some(kinds);
            }
            "--wait" => wait = true,
            "--accept-unpinned" => accept_unpinned = true,
            "--timeout" => {
                timeout_secs = c
                    .value("--timeout")?
                    .parse()
                    .ok()
                    .filter(|n| (1..=86_400).contains(n))
                    .ok_or_else(|| usage("--timeout is 1 to 86400 seconds"))?;
            }
            s if s.starts_with("--") => return Err(usage(format!("join: unknown option `{s}`"))),
            _ if invite.is_none() => invite = Some(a),
            other => return Err(usage(format!("unexpected `{other}`"))),
        }
    }
    let invite = invite.ok_or_else(|| usage("join needs a home address or an invite"))?;
    let label = label.ok_or_else(|| usage("join needs --label"))?;
    if asks.is_empty() {
        return Err(usage("join needs at least one --ask"));
    }
    for a in &mut asks {
        a.resolve(allow_extra)?;
    }
    terms_for(&asks)?;
    Ok(Command::Join {
        invite,
        label,
        asks,
        wait,
        timeout_secs,
        accept_unpinned,
    })
}

fn parse_call(c: &mut Cursor, read_only: bool) -> CliResult<Command> {
    let mut tool = None;
    let mut input = Input::Empty;
    let mut request_id = None;
    let mut no_sync = false;
    let mut propose = false;
    let mut input_given = false;
    while let Some(a) = c.next() {
        match a.as_str() {
            "--input" => {
                if input_given {
                    return Err(usage("one --input per call"));
                }
                input = parse_input(c.value("--input")?);
                input_given = true;
            }
            "--request-id" if !read_only => request_id = Some(c.value("--request-id")?),
            "--no-sync" => no_sync = true,
            "--propose" if !read_only => propose = true,
            s if s.starts_with("--") => return Err(usage(format!("unknown option `{s}`"))),
            _ if tool.is_none() => tool = Some(a),
            other => return Err(usage(format!("unexpected `{other}`"))),
        }
    }
    let tool = tool.ok_or_else(|| usage("which tool? (colophon tools lists them)"))?;
    Ok(Command::Call {
        tool,
        input,
        request_id,
        read_only,
        no_sync,
        propose,
    })
}

/// Read a call's input as a JSON object.
pub fn read_input(input: &Input) -> CliResult<Value> {
    let text = match input {
        Input::Empty => return Ok(json!({})),
        Input::Inline(s) => {
            if s.len() as u64 > MAX_INPUT {
                return Err(too_large());
            }
            s.clone()
        }
        Input::Stdin => read_limited(std::io::stdin().lock(), MAX_INPUT)?,
        Input::File(p) => {
            let f = std::fs::File::open(p)
                .map_err(|e| CliError::local(format!("cannot read {p}: {e}")))?;
            read_limited(f, MAX_INPUT)?
        }
    };
    let v = parse_json(&text).map_err(|e| CliError::Usage(format!("the input is not JSON: {e}")))?;
    if !v.is_object() {
        return Err(CliError::Usage("the input is a JSON object".into()));
    }
    Ok(v)
}

/// JSON as a person or program hands it over. A name given twice in one object is refused: most
/// parsers keep the last without a word, and what gets signed is then not what was read.
pub(crate) fn parse_json(text: &str) -> Result<Value, String> {
    colophon_core::v05::encoding::strict_parse(text.as_bytes()).map_err(|e| e.to_string())
}

/// The most input text read: the core's bound on a call's canonical input, with room for the
/// whitespace a person or program may add. Longer input is refused, never cut short.
pub const MAX_INPUT: u64 = 2 * colophon_core::v05::account::MAX_TOOL_INPUT_BYTES as u64;

fn too_large() -> CliError {
    CliError::Usage(format!("the input is larger than {MAX_INPUT} bytes"))
}

/// Read at most `limit` bytes of UTF-8 from `r`; more than that is refused before any parsing.
pub fn read_limited(r: impl std::io::Read, limit: u64) -> CliResult<String> {
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut r.take(limit + 1), &mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(too_large());
    }
    String::from_utf8(bytes).map_err(|_| CliError::Usage("the input is not UTF-8".into()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// Every command that names `--dry-run` in the help runs as a preview, whatever else it is given.
    #[test]
    fn a_dry_run_is_seen_in_every_command_that_takes_it() {
        let mut commands = 0;
        let mut name = "";
        for line in USAGE.lines() {
            let word = line.trim_start().split(' ').next().unwrap_or_default();
            if line.len() - line.trim_start().len() == 2 {
                name = word;
            }
            if line.contains("[--dry-run]") || line.contains("| --dry-run") {
                assert!(p(&[name, "x", "--dry-run"]).unwrap().command.is_dry_run(), "{name}");
                assert!(!p(&[name, "x"]).unwrap().command.is_dry_run(), "{name}");
                commands += 1;
            }
        }
        assert!(commands >= 12, "{commands} commands take it");
    }

    fn p(s: &[&str]) -> CliResult<Args> {
        parse(&s.iter().map(|x| x.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn join_takes_asks_with_kinds_for_the_ask_before() {
        let a = p(&[
            "join",
            "https://home.example/v1/libraries/x",
            "--label",
            "Assistant",
            "--ask",
            "reading.books:write",
            "--kinds",
            "addBook,setPlan",
            "--ask",
            "reading.saved:propose",
            "--as",
            "helper",
        ])
        .unwrap();
        assert_eq!(a.member.as_deref(), Some("helper"));
        let Command::Join {
            asks, label, wait, ..
        } = a.command
        else {
            panic!()
        };
        assert_eq!(label, "Assistant");
        assert!(!wait);
        assert_eq!(asks.len(), 2);
        assert_eq!(
            asks[0].kinds,
            Some(vec!["addBook".to_string(), "setPlan".to_string()])
        );
        assert_eq!(asks[1].kinds, default_kinds("reading.saved", "propose"));
        let terms = terms_for(&asks).unwrap();
        assert_eq!(
            terms["records"][0],
            json!({"namespace": "reading.books", "access": "write", "kinds": ["addBook", "setPlan"]})
        );
    }

    #[test]
    fn join_refuses_what_a_request_cannot_carry() {
        let base = ["join", "https://h.example", "--label", "A"];
        let with = |extra: &[&str]| {
            let mut v: Vec<&str> = base.to_vec();
            v.extend_from_slice(extra);
            p(&v)
        };
        assert!(with(&[]).is_err(), "no --ask");
        assert!(with(&["--ask", "notes"]).is_err());
        assert!(with(&["--ask", "notes:admin"]).is_err());
        assert!(with(&["--ask", "Not A Namespace:read"]).is_err());
        assert!(with(&["--kinds", "a", "--ask", "notes:read"]).is_err());
        assert!(with(&["--ask", "notes:read", "--kinds", "a", "--kinds", "b"]).is_err());
        assert!(with(&["--ask", "notes:read", "--ask", "notes:write"]).is_err());
        assert!(with(&["--ask", "notes:read", "--timeout", "0"]).is_err());
        assert!(with(&["--ask", "notes:read", "--bogus"]).is_err());
        assert!(p(&["join", "--ask", "notes:read", "--label", "A"]).is_err());
        assert!(
            p(&["join", "h", "--ask", "notes:read"]).is_err(),
            "no label"
        );
        assert!(with(&["--ask", "notes:read", "--wait", "--timeout", "30"]).is_ok());
    }

    fn join_asks(extra: &[&str]) -> CliResult<Vec<Ask>> {
        let mut v = vec!["join", "https://h.example", "--label", "A"];
        v.extend_from_slice(extra);
        match p(&v)?.command {
            Command::Join { asks, .. } => Ok(asks),
            _ => unreachable!(),
        }
    }

    #[test]
    fn write_and_propose_ask_only_for_what_agents_are_offered() {
        let set = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let w = join_asks(&["--ask", "reading.books:write"]).unwrap();
        let mut kinds = w[0].kinds.clone().unwrap();
        kinds.sort();
        assert_eq!(
            kinds,
            set(&[
                "addBook",
                "addNote",
                "editBook",
                "position",
                "setHolding",
                "setPlan"
            ]),
            "exactly the Allowed kinds"
        );
        for k in [
            "deleteBook",
            "deleteNote",
            "setCopyLoan",
            "editNote",
            "resolveNote",
            "resolvePlan",
        ] {
            assert!(!kinds.iter().any(|x| x == k), "{k}");
        }
        let pr = join_asks(&["--ask", "reading.books:propose"]).unwrap();
        let mut kinds = pr[0].kinds.clone().unwrap();
        kinds.sort();
        assert_eq!(
            kinds,
            set(&[
                "addBook",
                "addNote",
                "editBook",
                "editNote",
                "position",
                "resolveNote",
                "resolvePlan",
                "setHolding",
                "setPlan"
            ])
        );
        let r = join_asks(&["--ask", "reading.books:read"]).unwrap();
        assert_eq!(r[0].kinds, None);
        // --kinds narrows; a kind outside the set needs the explicit flag and is an exception.
        let n = join_asks(&["--ask", "reading.books:write", "--kinds", "addBook"]).unwrap();
        assert_eq!(n[0].kinds, Some(set(&["addBook"])));
        assert!(n[0].extra.is_empty());
        assert!(join_asks(&[
            "--ask",
            "reading.books:write",
            "--kinds",
            "addBook,deleteBook"
        ])
        .is_err());
        let x = join_asks(&[
            "--ask",
            "reading.books:write",
            "--kinds",
            "addBook,deleteBook",
            "--allow-extra-kinds",
        ])
        .unwrap();
        assert_eq!(x[0].extra, set(&["deleteBook"]));
        assert!(
            join_asks(&["--ask", "unknown.space:write"]).is_err(),
            "no kinds offered"
        );
    }

    #[test]
    fn call_and_query() {
        let a = p(&[
            "--json",
            "call",
            "reading.books__addBook",
            "--input",
            "{\"id\":\"b1\"}",
            "--request-id",
            "r-1",
        ])
        .unwrap();
        assert!(a.json);
        assert_eq!(
            a.command,
            Command::Call {
                tool: "reading.books__addBook".into(),
                input: Input::Inline("{\"id\":\"b1\"}".into()),
                request_id: Some("r-1".into()),
                read_only: false,
                no_sync: false,
                propose: false,
            }
        );
        let a = p(&["query", "reading.books__books", "--input", "-", "--no-sync"]).unwrap();
        assert!(matches!(
            a.command,
            Command::Call {
                input: Input::Stdin,
                read_only: true,
                no_sync: true,
                ..
            }
        ));
        assert!(matches!(
            p(&["call", "t", "--input", "@in.json"]).unwrap().command,
            Command::Call { input: Input::File(ref f), .. } if f == "in.json"
        ));
        assert!(
            p(&["query", "t", "--request-id", "x"]).is_err(),
            "reads keep no receipt"
        );
        assert!(p(&["call"]).is_err());
        assert!(p(&["call", "a", "b"]).is_err());
        assert!(p(&["call", "a", "--input", "{}", "--input", "{}"]).is_err());
    }

    #[test]
    fn the_rest() {
        assert_eq!(p(&[]).unwrap().command, Command::Help);
        assert_eq!(p(&["--help"]).unwrap().command, Command::Help);
        assert_eq!(p(&["--version"]).unwrap().command, Command::Version);
        assert_eq!(p(&["version"]).unwrap().command, Command::Version);
        assert_eq!(p(&["status"]).unwrap().command, Command::Status);
        assert!(p(&["status", "x"]).is_err());
        assert_eq!(p(&["tools", "--json"]).unwrap().command, Command::Tools);
        assert_eq!(p(&["sync"]).unwrap().command, Command::Sync);
        assert_eq!(p(&["--as", "a", "mcp"]).unwrap().command, Command::Mcp);
        // Options go to the relay server, which refuses what it doesn't know.
        assert!(matches!(
            p(&["mcp", "--relay", "https://r.test"]).unwrap().command,
            Command::Ext { .. }
        ));
        assert_eq!(
            p(&["log", "--mine", "--limit", "5"]).unwrap().command,
            Command::Log {
                mine: true,
                namespace: None,
                limit: 5
            }
        );
        assert!(p(&["log", "--limit", "0"]).is_err());
        assert_eq!(
            p(&["leave", "--yes"]).unwrap().command,
            Command::Leave { yes: true }
        );
        assert!(p(&["--as"]).is_err());
        assert!(p(&["frobnicate"]).is_err());
    }

    #[test]
    fn input_past_its_limit_is_refused_not_cut_short() {
        let limit = 8;
        assert_eq!(read_limited(&b"{\"a\":1}"[..], limit).unwrap(), "{\"a\":1}");
        let e = read_limited(&b"{\"a\":123}"[..], limit).unwrap_err();
        assert!(e.detail().contains("larger"), "{e}");
        // A file past the real limit is refused before it is parsed.
        let f = std::env::temp_dir().join(format!("colophon-cli-big-{}", std::process::id()));
        std::fs::write(&f, vec![b' '; MAX_INPUT as usize + 1]).unwrap();
        let e = read_input(&Input::File(f.to_string_lossy().into())).unwrap_err();
        assert!(e.detail().contains("larger"), "{e}");
        std::fs::remove_file(f).unwrap();
        let big = " ".repeat(MAX_INPUT as usize + 1);
        assert!(read_input(&Input::Inline(big)).is_err());
    }

    #[test]
    fn input_is_an_object() {
        assert_eq!(read_input(&Input::Empty).unwrap(), json!({}));
        assert!(read_input(&Input::Inline("[1]".into())).is_err());
        assert!(read_input(&Input::Inline("{".into())).is_err());
        let twice = read_input(&Input::Inline(r#"{"a":{"per":60,"per":2}}"#.into()));
        assert!(matches!(twice, Err(CliError::Usage(_))), "{twice:?}");
        assert_eq!(
            read_input(&Input::Inline("{\"a\":1}".into())).unwrap(),
            json!({"a": 1})
        );
    }
}
