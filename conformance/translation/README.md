# Translations

Two apps keep the same thing in their own way: one has an `issue` with a `state`, the other a
`card` with a `column`. Neither has to give up its definition, and nobody has to agree on a third
one. A translation says how a record of one kind reads as a record of another. It is a document,
installed in a library like anything else, and it runs no code.

- **On reading.** Records stay as they were signed. A translation is applied by whoever reads.
- **No access.** It is applied to what a member can already read. What is written through it is an
  ordinary write to the original record, which needs the ordinary right and is held to the
  original kind's own rules.
- **It never guesses.** A record that does not fit is said not to fit. A write is refused unless
  reading the result back gives what was asked for and leaves the rest as it was.
- **It can be put in a row.** From A to B and from B to C is a way from A to C.

`cases.json` holds the examples every reader must answer the same way. `run.mjs` runs the
JavaScript reader over them, and the crate `colophon-translate` is the Rust one. They share no
code. Where this page and the cases differ, the cases are right.

## The document

```json
{ "format": "colophon/translation/1", "engine": "fields/1", "name": "issue-as-card",
  "about": "Open and closed issues on the board",
  "from": { "namespace": "tracker", "kind": "issue" },
  "to": { "namespace": "board", "kind": "card" },
  "only": { "draft": [false, null] },
  "fields": {
    "title": { "from": "title" },
    "column": { "from": "state", "values": [["open", "doing"], ["closed", "done"]] },
    "tags": { "from": "area", "list": "one" },
    "minutes": { "from": "hours", "times": 60, "absent": 0 },
    "board": { "value": "main" },
    "source": { "record": true } },
  "back": { "draft": false },
  "remove": { "draft": true } }
```

| Field | Holds |
| --- | --- |
| `format` | `colophon/translation/1` |
| `engine` | How `fields` is read. `fields/1` is what this page describes |
| `name` | 1 to 64 of `a–z 0–9 - .`, starting with a letter or digit |
| `about` | Optional. Up to 400 bytes |
| `from`, `to` | A closed object of `namespace` and `kind` (names as in a kind declaration, so none begins with `colophon.`). They differ |
| `only` | Optional. Field of `from` to a list of 1 to 64 values. A record is translated only if each named field holds one of its values, where `null` stands for its not being there |
| `fields` | Field of `to` to a rule. 1 to 64 |
| `back` | Optional. Field of `from` to a value: what a record made through the translation starts with. Or `false`: it is only for reading, and nothing is ever written or made through it |
| `remove` | Optional, and not with `"back": false`. Field of `from` to a value, at least one: what to write so that a record is taken out |

A rule is one of three closed objects:

- `{"from": F}`: the value of field `F`. It may also have `absent` (the value when `F` is not
  there) and at most one of
  - `values`: 1 to 256 pairs `[theirs, ours]`, no two with the same `theirs`. With `values` it may
    have `else`, the value for anything not listed. `null` as `ours` or as `else` is a field that
    is not there: `[["", null]]` reads an empty text as nothing.
  - `times`: an integer from 2 to 1,000,000,000 to multiply by.
  - `per`: an integer in the same range to divide by, rounded down: minutes are seconds `"per": 60`,
    where 119 reads as 1 and −1 as −1.
  - `list`: `"one"` makes a list of the one value; `"first"` takes the first of a list, and an
    empty list counts as `F` not being there.
  - `ref`: a closed object of `namespace` and `kind`, as in `from` and `to`. An `id` becomes the `ref`
    to the record of that kind with that `id`.
- `{"value": V}`: always `V`.
- `{"record": true}`: a `ref` to the original record.

The document is at most 65,536 bytes in Colophon's canonical JSON (names sorted by their UTF-8 bytes,
no spaces) and nests at most 64 deep. Every number in it is an integer from −(2^53 − 1) to 2^53 − 1,
written without a point or an exponent, and not `-0`: some languages cannot tell `2.0` from `2` once it
is parsed. So whoever installs a translation reads it from its text, and one that is already parsed was
checked before it was stored. Text that is not JSON, gives a name twice in one object (however it is escaped), holds a
number too large for a double or a lone surrogate, or nests more than 64 deep is malformed, whatever `format` it names.
Anything else is
**malformed**, with two exceptions that ask for a newer reader and are **later**: a `format`
`colophon/translation/N` with `N` above 1 (nothing else in it is looked at), and an
`engine` `WORD/N` (`WORD` 1 to 32 lowercase letters) other than
`fields/1`, when `format`, `name`, `from` and `to` are as above (nothing else is looked at, not even
its size). `N` has 1 to 9 digits and no leading zero. A malformed `name`, `from` or `to` wins over a
later `engine`.

## Installing

It is checked against the two kind documents. If either is in a later `language`, the answer is
**later**. Otherwise it is refused, with the first of these that is so:

1. `field`: a rule, `only`, `back` or `remove` names a field that its kind does not declare (`id` is
   none), or `back` or `remove` names the field that `from` has as its `basis`, which whoever writes
   fills in.
2. `type`: a value cannot be carried. A type carries to itself, `id` and `timestamp` also to
   `string`, and a list to a list when its items do. `times` and `per` take an integer to an integer.
   `values` takes any of `string`, `integer`, `boolean`, `id`, `timestamp` to any type that is not
   a list or `json`. `one` takes a type that is not a list or `json` to a list of what it carries
   to, and `first` the reverse. `ref` takes an `id` to a `ref`. `record` gives a `ref`. `only` names fields of the types `values`
   takes. What `values` lists is not compared with the type here.
3. `value`: a value written in the document (`value`, `absent`, `else`, either side of `values`,
   `only`, `back`, `remove`) is not one its field accepts, bounds included, but for the `null` that `only`,
   `ours` and `else` may hold. With `list`, `absent` is a value of the field in `to`, like everywhere. Or
   nothing `remove` writes is left out by `only`: the record would still be shown.
4. `required`: a field that `to` requires has no rule, or may be left out: its rule has no `absent`
   and takes its value from a field that may not be there (`from` does not require it, and `only` does
   not name it or allows `null` for it), or takes the `first` of a list. Or its rule has `null` for `ours`
   or `else`.

A kind only ever widens, so a translation that was accepted stays accepted. Whether one record fits
is seen when it is read.

The answer names three lists for whoever approves it, each sorted. `notGiven`: fields of `to` that have no
rule. `notCarried`: fields of `from`
that no rule takes (`only`, `back` and `remove` don't count). `readOnly`: fields in `fields` that cannot be
written back: `value`, `record`, `first`, and any that takes the field `from` names as its `basis`;
with `"back": false`, all of them.

Rules of the two kinds (`transitions`, `requiredWhen`, `writers`) play no part in a translation. A
write goes to the original kind, which judges it. So a record may read as one that the other kind's own
rules would not have let anyone write.

## Reading

Given a record of `from` (its `id` and `value`), the answer is one of

- **skips**: `only` leaves it out.
- its **value** as a record of `to`. It keeps the `id` of the original. A field that `to` does not
  require and whose value does not fit is left out, and `leftOut` names it (sorted, and only there when
  it names something). A value does not fit if it is not of the type its rule works on, is not listed
  where there is no `else`, gives a product past 2^53 − 1 either way, or gives what its field does not
  accept.
- **misfit**: a field `to` requires is not there or does not fit, no field is left, or the canonical JSON
  (with `id`, unless `to` is `append`) is over `maxBytes`.

An app shows a field that is left out as one it cannot show, never as empty. An app that saves a whole
form sends no `null` for such a field: that would take away what it never showed.

Values are the same when their canonical JSON is.

## Writing back

Given the record and a change (fields of `to` with new values, or `null` for a field to take away),
the answer is **refused** or what to
write to the original. It is refused whatever the change is if a translation used has `"back": false`,
and so is making a record. Otherwise:

1. If the original's kind is `append`, it cannot be changed. If the record does not read as a
   value, there is nothing to change. Every field in the change must be declared by `to` and hold a
   value it accepts, or `null`.
2. A field that already reads as asked (for `null`: is not there, and not left out either) is left alone. So `"done"` written over `"done"` keeps
   whichever of several values the original has.
3. Every other must have a rule that can be undone. `null` stays `null`, or, where
   `from` requires the field, is the first of `values` whose `ours` is `null`. Plain: the value itself. `values`: the first
   pair whose `ours` it is, never `else`. `times`: the exact quotient. `per`: the
   product, if it is within 2^53 − 1 either way. `one`: the only item. `ref`: the `id`,
   if the `ref` is to that kind and has no `anchor`. Those
   that are `readOnly` cannot. Two that give one original field different values are refused.
4. The original kind must accept each new value (`null` where it does not require the field), and reading the changed record must give what it
   read as before with exactly the change made, and leave out what it left out but for what was written. This is judged before a `basis` is filled in.
5. What to write is the new values, `null` included, when the original kind merges by `fields`, and
   the whole changed record when it is `replace`, which has to hold a field still. If nothing is left
   to change it is empty. If the original kind has a `basis` rule, the record's `operation` (the one that last wrote it) goes in that field, unless
   nothing is written or only fields that need none (`basisFree`). The original kind must accept it, `id` included.

## Removing a record

What `remove` says is written, but for the fields that hold it already, by 4 and 5 above. It is the only
write after which the record may be out of view, and by the check at installing it always is. Without a
`remove` it is **refused**, and the app says that the record can only be removed where it comes from.

Once it is written the record is out of view, so nothing more can be written to it this way. The answer
therefore also has `undo`: what to write to the original to take the removal back. That is the earlier value of each field written, `null` where
there was none, or the whole earlier record when the original kind is `replace`. It is empty if nothing was written. The app
keeps it for as long as it offers to undo, and reads the record again first: `undo` also goes over what
someone else has written to those fields since. It holds no `basis`: if the kind has one and the fields need it, whoever takes the
removal back adds the operation that last wrote the record then. The original kind judges it like any write, so a
field it lists in `once` stays, and so may one that `transitions` lets go only one way.

## Making a record

Given an `id` (none if `from` is `append`) and a value as a record of `to`, start from `back`, and
undo the rule of each field given as in 3, over what `back` says. A field with a `value` or `record`
rule may be given if it holds just that. A new `append` record has no `ref` yet, so its `record`
field cannot be given. Nothing given may be `null`. Every field `from` requires must be there, the kind must accept the record,
and reading it must give each field that was asked for as it was asked for. It is read with the `id`
given, or for an `append` kind with one of 32 zeros, as long as the one it will get. Otherwise it is
**refused**. What was given need not be a whole record of `to`: the rest may come from `value`,
`absent` and `back`.

## In a row

From one kind to another the way is the shortest row of installed translations, at most 4 long, that
never comes back to a kind. If two are equally short, as two between the same kinds are, the answer is
**ambiguous** and the app says which to use. If there is none, it is **none**.

Reading goes through each in turn, and the first `skips` or `misfit` is the answer. `record` is
always the original record, not a step on the way.

Writing back goes from the last to the first, and so does making a record. Each step is judged by
itself, by all the rules above, and passes on what it would write as the change (or the record) the
step before it is asked for. So a field on the way that nobody would see at the end cannot change
unnoticed either. Two things belong to the original kind alone: whether it is `append` or `replace`,
and filling in the `basis`. A field that is `readOnly` in a step stays so in a row.

A field that one step left out is unknown to the next, not absent: a rule that takes it does not fit
either, `absent` does not apply, and an `only` that names it makes the record a misfit, whatever else
`only` says.

Removing starts with the `remove` of the last translation. The steps before it pass that back as an
ordinary change, so their records stay in view. If one cannot, it is **refused**.

## Kinds a library does not declare

A translation needs the documents of its two kinds, not their declarations.

- **An app's own.** An app that only shows things describes what it shows as a kind document and
  brings it along. Nothing is kept as a record of it. Translations into it then say how anything else
  is shown there.
- **The built-in parts'.** Saved links, podcasts, books and notes are not records of declared kinds:
  each has its own commands and queries. `parts.json` says which of their queries answer with rows,
  and describes each row as a record of a kind, so that a translation can start from it. A record of a
  part is written only by the part's own commands, so a translation `from` one has `"back": false`.

An entry of `parts.json` has the `namespace`, the `query` to ask, where in its answer the `rows` are,
the `kind`, and `at`: where in a row a field is, or the `id`, if not under its own name (`a.b` is `b` in
`a`). To read a row as a record, take its `id` and each field the kind has. What is `null` or not there
is left out, and so is anything the kind has no field for. A number in an `integer` field is rounded
down. A row that is then not a record of the kind is a **misfit**.

`consumption` of a saved link that nobody has set is not there, and means `notStarted`. `started` and
`finished` of a book are as exact as the reader knew them: `2024`, `2024-03` or `2024-03-14`.
`authorKind` of a mark is `agent` or `person`, and `origin` of a note is `ai` for an agent, so `only`
can leave out what an agent wrote.

## What it does not do

One record reads as one record. Joining two, splitting one, looking something up in another record,
grouping, local time in a time zone, and choosing by who wrote a record stay with the app, which
does them before or after. Where an app appends a new record to amend an older one, each of them reads
by itself, and which one stands is for the app that knows. A later engine may do more; `fields/1` stays
as it is.

## Where it is kept

In the library, as a record of kind `translation` in
[`library.translations`](../../kinds/library.translations.kinds.json), with its name as `id`, or `NAME@SECTION` for one
that came in a module put into a section. A library's readers name a translation by that `id`, since
two sections may each have one with the same `name`. Only
the owner's keys may write one. A module may bring translations with it (`translations` in its
document), and whoever installs the module installs them. The record then says which module brought it
(`module`) and the SHA-256 of the canonical document it wrote (`brought`), so that taking the module out
removes only what is still as the module brought it. Every member reads the same ones, and a
record shown through one always says which record it really is.

## The cases

`cases.json` has `kinds` (by `namespace/kind`) and `cases`. Each case has a `name`, one or more
`translations` in the order they are used, `do`, and `expect`:

| `do` | Also has | `expect` |
| --- | --- | --- |
| `install` | one translation, or `text`: the document as text | `{"notCarried": […], "notGiven": […], "readOnly": […]}`, `"malformed"`, `"later"`, `"field"`, `"type"`, `"value"`, `"required"` |
| `read` | `record`: `{"id", "value"}` | `{"value": …}`, with `"leftOut": […]` if something is, `"skips"`, `"misfit"` |
| `write` | `record` (with `operation` where there is a basis), `change` | `{"write": …}` (no `id`), `"refused"` |
| `remove` | `record`, as in `write` | `{"write": …, "undo": …}` (no `id`), `"refused"` |
| `make` | `id` (absent for `append`), `value` | `{"write": …}` (no `id`), `"refused"` |
| `record` | `part`: `namespace/kind` in `parts.json`, `row` | `{"id": …, "value": …}`, `"misfit"` |
| `way` | `from`, `to` (`namespace/kind`) | a list of names, `"none"`, `"ambiguous"` |

`node run.mjs FILE` reads the cases of FILE instead, one JSON object on each line, with the same
`kinds`; a case may bring its own `kinds`, which are used instead.
