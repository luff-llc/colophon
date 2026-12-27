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
opens what is signed (`names_a_port`). It is part of what 1.0 freezes, so `V1_ASKS` is 7 too.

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
