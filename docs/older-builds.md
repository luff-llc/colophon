# Adding something older builds can't read

A build that meets an entry of the history it doesn't know stops there. Its app keeps working on what it holds and hears of
nothing newer. So a new entry kind, law operation or field goes in together with the number that says who reads it. All of it
is in [`crates/colophon-core/src/v05/readers.rs`](../crates/colophon-core/src/v05/readers.rs).

In the same change that adds the entry:

1. Raise `READS` by one. It is one number for the whole build, and it only goes up.
2. Make `needs` answer the new `READS` for the entry, and only for it. For a new field of an old entry, look for the field.
   What an older build reads must keep its number, or people are asked about devices that are fine.
3. Add the case to `entries_ask_for_what_reads_them` in the same file.
4. Leave `V1_ASKS` alone unless the 1.0 format itself changed (`reads` in `conformance/1.0/format.json`, the same number). It is
   what every 1.0 library asks of a newcomer, whatever is in it; once the format is frozen it stays, and `READS` goes on without it.

An address with a port is such a field. Builds before level 7 refuse it, stop at the entry that names it and mostly show no
stop, so nobody would hear of it. It can stand in many places, some signed inside the entry, so `needs` looks at every text and
opens what is signed (`names_a_port`). It is part of what 1.0 freezes, so `V1_ASKS` is at least 7.

Levels 9 and 10 have no entry to know them by. An `end` signed by the approver who let the member in (10) looks as any
other, and a build before it stops there without a word. So every home, app
and command of the library is updated before an approver ends anyone; `colophon revoke` says so unless it knows they are. Level 9 judges entries and records of 1.0 libraries by rules that changed under entries that look
the same. So `needs` never answers either, and every newcomer to a 1.0 library is asked for them (`V1_ASKS`).

A number protects from the build that has it on: this one asks before it writes such an entry or lets an older app in. An
earlier build that is handed such a history still stops without a word. The few builds that take a port and still say 6 are
named as too old though they would follow.

A debug build stops with an assertion when it folds an entry whose `needs` is above `READS`, so a new kind or operation that
was not added here fails the first test that writes one. A new field of an old entry is not caught: that one is yours.

A record isn't an entry, so `needs` never sees it. A new kind of record that older builds would show wrongly takes a level too,
and whoever makes older builds show the library wrongly asks for it, in `Engine::left_behind`. For suggestions of several records
(`GROUPS`, also what a chat app suggests in a 1.0 library) that is the person who accepts the first one in a section: a waiting one shows nowhere as fact, and an agent that suggests
has nobody to ask. Only those who can open that section are named. A home reads no records, so none is asked of it. A newcomer to a 1.0
library is asked for `V1_ASKS`, which covers this one. A later level of this sort needs a rule of its own in `library_needs`.

A new record kind of a built-in section goes one further: nobody is asked, and it isn't written until every app is known to
read it. Raise `READS`, name the level as `QUEUES` does (`setQueue`, the listening queue of saved articles), and answer it from
the module's `read_since`. The engine does the rest for a write, a tool call, an import and the acceptance of a suggestion, in
every language: it refuses, before anything is signed and again at the finish, unless `Engine::every_app_reads` says yes. That is
the rule of `devices_read` below, so a library with several devices waits until its homes have kept readers for 30 days, and a
device that hasn't seen its home for a day waits for it. The refusal says which it is (`Engine::why_not_every_app_reads`):
`notReadByAll` (an app is too old, hasn't called, or could be there unseen), `noListYet` (a home hasn't said today, or keeps no
list) or `noHomeToSay`. An app in a library without a home never writes such a record: it needs a home first. What else it knows:

- This app reads what this build does, whatever its last call said before it was updated. The row is told by the app's name, so
  one without a name counts by its old row, and two installs of one app under one key would be taken for one. A device's key is
  shared by different apps, not by two installs of one.
- Another key that the same program calls with counts as this device (`Engine::set_own_keys`; the CLI names the keys in its
  folder that it can sign with).
- Where this device is the only member, another app can still share its key. A home that was let in within an hour of the
  library's first entry, by the library's own history, and has kept readers since then, has met every app there is. So a new
  library needn't wait the 30 days, only for the first list. Of a home that came later no word from before it was let in counts.
- Without a home only a host that knows that no other program opens this copy can say so (`Engine::set_only_program`). The CLI
  does, of its own folders. Two versions of the CLI used on one folder are then taken for one.
- A key that only brings records in is waited for like any other.

The first such record in a section can't be suggested, by an app or a tool call of a build with this rule (`firstIsYours`): an
app from before the rule asks nobody when it takes a yes, and an agent can't read who follows the library. That is the
suggester's own check. A program without it can still suggest one, and an app from before the rule can still say yes to that;
nothing in the records can stop it, because that app reads by the older rules. What follows is what the wait prevents: apps too
old for the record show the section without it and say they can't export it whole (`exportBlocked`), until they are updated.
Once the library holds one, suggesting another waits for nobody, since what waits shows nowhere as fact. A build with the rule
asks again before the yes to it.

A kind that an agent may only suggest names itself in the module's `suggested_only`. An agent's or a server's record of it as a
fact is refused before it is signed (`proposeOnly`), whatever its grant, and so is its yes to a suggestion of one, its own or
another's. Every reader leaves both out of the fold where they were signed all the same; a yes to several suggestions still counts
for the others it names. A group of suggestions stands or falls as one: where one in it is such a kind, an agent's yes to the
group counts for none of it. The suggestion stays open. The rule is this build's (level 8): one at level 7 stores the same records,
counts such a yes, passes over the queue in it and shows the others, until it is updated. A member that may bring records in, which only a device or an app is ever let do, says who wrote them
first and is believed, as for everything it brings.
Only a kind that is new to every build may do this: for an older one it would change what libraries show.

Two limits, both on purpose. The list is the home's word, as it is for `may_pack`. A home that lies can make apps too old for the
record block their export, and one that keeps no list holds the record back; neither lets anyone read or change more. And a
member that never calls its home holds such a record back until it does or somebody removes it. The refusal doesn't name who.

A move into a library where somebody is older stops at that
record with the same reason; run again once they are updated, it goes on. `library_needs` doesn't ask a newcomer for such a
level: an older app that joins opens the library and keeps the records, shows everything else, and holds back only the next
record of that kind.

For a new storage format, give it a number as `PACKS` has, and write it only when `devices_read` answers true for that number:
every current member, device or agent, is listed with it, on lists no older than `LIST_FRESH_MS` (24 hours).

An entry that only takes access away must never wait for a reader: if a new one does, add its kind to `PendingAction::asks`.
For a change of law `only_takes` decides, and only what is plainly less counts: each rule is the old one without the keys that
went, and each grant and account is as it was or provably says less. One that does anything else beside is an ordinary change, and so is taking a key away when a grant with a budget has several
holders: those who stay would share the whole of it. So
is taking out one of two owners who decide together: the other decides alone from then on, which is more than either had.

What follows by itself:

- An app sends its `READS` with each request, and its home keeps the last word of each key and app. Nothing signs that word.
- A change some current reader can't read is refused until a person was shown who that is and went ahead
  (`left_behind`, `leave_behind`, [session.md](session.md#devices-that-cant-follow)). One that only takes access away names
  no reader, and a home only for a person to go ahead without.
- A device that is left behind shows as needing an update to the library's other devices, and says so itself.

What doesn't: builds that say nothing count as 0, which stands for 0.7.0. Development builds after it say nothing either;
they count as 1 once they followed an entry that asks for it. `needs` follows what 0.7.0 refuses; a build
older than that may stop at an entry `needs` calls 0.
