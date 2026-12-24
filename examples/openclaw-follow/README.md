# Your OpenClaw agent follows along

With this plugin your OpenClaw agent knows, before each reply, what you are doing in your library:
the episode that plays and where it is, what was just said in it, the article, book or note you have
open, and your latest notes.

1. On the computer that runs OpenClaw, make the key that follows along and approve it: step 1 of
   [Let an agent follow along](../../docs/cli.md#let-an-agent-follow-along). Then turn on Settings >
   Library > Access > Let Agents Follow Along in an app on each device.
2. Install the plugin. OpenClaw asks you to accept that it can read conversations, which it needs
   to add to them:

   ```sh
   openclaw plugins install --link ./examples/openclaw-follow --force --accept-capabilities
   ```

3. In `openclaw.json`, name the key's folder:

   ```json
   {
     "plugins": {
       "entries": {
         "colophon-follow": {
           "enabled": true,
           "config": { "command": "/usr/local/bin/colophon", "dir": "/home/me/.colophon-follow" }
         }
       }
     }
   }
   ```

4. Start the gateway again. The plugin runs `colophon follow` beside it, and starts it again if it
   stops.

**Who is told.** Only the agent's main session and its dashboard chats. A group is never told
unless you name its session in `sessions`. By default OpenClaw puts everyone who can send your
agent a direct message in that same main session: if that is more than you, set
`session.dmScope` to `per-channel-peer`, then add your own chat's session key to `sessions`. The
gateway's log names each session that is passed over.

**What it costs.** Nothing while nothing is going on, and no model turn when something changes: at
most a few lines are added to a message you send anyway. They stay in that session's history, and go
to the model your agent uses.

**To stop**, remove the key in Settings > Library > Access.

Tested with OpenClaw 2026.12.10 and 2026.12.19.
