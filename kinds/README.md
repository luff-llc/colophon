# Kinds catalog

The record kinds that apps from any publisher share. A kind of data belongs to the library, not
to an app: these documents are the contract an app implements to read or write that kind, and a
library declares them with a `namespace.add` signed by its own key. Names describe the data,
never an app.

| Namespace | File | What it holds |
| --- | --- | --- |
| `body.plans` | [body.plans.kinds.json](body.plans.kinds.json) | `exercise`: an exercise the person added (`name`, `measure`, `muscles`, `equipment`, `note`). Built-in exercises have no record. `plan`: a workout to do again: `name`, `note`, `position` (its place in the list, lowest first), `archived`, and its exercises in `items` ([below](#workouts-and-plans)). An app's part |
| `body.workouts` | [body.workouts.kinds.json](body.workouts.kinds.json) | `workout`: one workout someone did: `activity`, `started` and `ended`, `name`, `note`, the `plan` it came from, totals a watch or phone measured (`seconds`, `metres`, `energy` in kilocalories, `heart`, `heartMax`), `source` with `sourceId` (where it was read from), and what was done in `exercises` ([below](#workouts-and-plans)). An app's part |
| `library` | [library.kinds.json](library.kinds.json) | `app`: an app that has used the library (name, publisher, `link`: a URL template with `{namespace}`, `{kind}`, `{id}` and `{anchor}`, the anchor as base64url JSON). `default`: the app that opens a namespace's records and is its only writer on a device; the record `id` is the namespace name and `app` is an `app` record id |
| `library.devices` | [library.devices.kinds.json](library.devices.kinds.json) | What each device decided, signed by that device and read only from records it authored: `pair` (ID `pair:<member>:<earlier library>:<kept library>`) holds the person's `choice` (`notNow`, `separate`, `bringIn`), `bringing`, `broughtIn` and `working` (`earlier` or `kept`: the side Keep Them Separate took) for a pair of libraries; `nudge` (ID `nudge:<member>`) holds the passkey nudge's `count` and `lastMs`. Replaces the app files that held them |
| `library.names` | [library.names.kinds.json](library.names.kinds.json) | One `names` record with ID `names` maps account, controller and member IDs to display labels. The v2 writer rule requires a controller-linked member. |
| `connections` | [connections.kinds.json](connections.kinds.json) | `connection`: two `ref`s, an optional `relation` (`related`, `supports`, `challenges`, `expands`), the person's own `reason`, and `via` (how it was made). A connection holds references and the person's words only, never a copied title or quote |
| `library.purchases` | [library.purchases.kinds.json](library.purchases.kinds.json) | `purchase`: a proof of purchase kept for every app the library lets in: `app` (the bundle that bought it), `product`, `jws` (the App Store transaction JWS) and `renewal` (the renewal JWS while in grace); the record `id` is the original transaction ID. An app purchase covers its kind of data, a rented home the whole library; paid services verify the proof themselves |
| `library.tiers` | [library.tiers.kinds.json](library.tiers.kinds.json) | `tier`: from where one part of the library can be opened: `local`, `tailnet`, `tunnel` or `public`. The record `id` is the namespace the tier is about; a namespace with no record is `local`. Only a controller-linked member writes it. A tier grants nothing |
| `reading.projects` | [reading.projects.kinds.json](reading.projects.kinds.json) | `project`: a reading project the person names (a years-long collection or a theme): `name`, `about`, `form` (`ordered`: read in its order, `selective`: read what you choose), `archived`. `entry`: one item in a project, a `ref` to a book (or, later, an episode or an article) with an optional `position` (its place in an ordered collection), the person's `note`, and `removed` (records are never deleted). An entry holds a reference only, never a copied title |

A part marked **an app's part** is never declared by default. It is added when an app that keeps it first opens the
library (`DeviceLibraryFlow.openParts` in Swift; the Kotlin SDK does it when an app that lists it makes the library, and
when a device that asks for it is let in), or by its owner with `colophon namespace add body.workouts`.

## Workouts and plans

`workout.exercises` and `plan.items` are JSON. A reader ignores fields it doesn't know and keeps them when it writes.
Every number is a whole number: weights in **grams**, distances in **metres**, times in **seconds**. Never pounds,
kilometres or decimals; an app shows the person's own units.

```json
{"v": 1, "items": [
  {"exercise": "bench-press", "name": "Bench Press", "measure": "weightReps", "group": 1, "note": "Slow down",
   "sets": [
    {"type": "warmup", "grams": 40000, "reps": 10},
    {"grams": 82500, "reps": 5, "effort": 85, "at": "2026-12-20T09:14:00Z"}
   ]}
]}
```

- `exercise`: a built-in exercise's id (`bench-press`) or the id of an `exercise` record. `name` is what it was called then.
- `measure`: which fields a set uses. `weightReps` (`grams`, `reps`), `bodyReps` (`reps`, and `grams` for weight added),
  `assistedReps` (`reps`, and `grams` for the help given), `reps`, `time` (`seconds`), `weightTime` (`grams`, `seconds`),
  `distanceTime` (`metres`, `seconds`), `weightDistance` (`grams`, `metres`).
- `group`: exercises with the same number are done as a superset. Optional, as is `note`.
- A set's `type` is `warmup`, `drop` or `failure`; a set without one is a working set. In a workout, `effort` is tenths of
  RPE (85 is 8.5) and `at` is when the set was done.
- A plan's item may say `rest` in seconds. Its sets say what to aim for: `reps`, or `reps` to `repsTo` for a range, with
  `grams`, `seconds` or `metres`.
- `activity` is one of `strength`, `run`, `walk`, `hike`, `ride`, `swim`, `row`, `elliptical`, `stairs`, `yoga`,
  `pilates`, `mobility`, `climb`, `ski`, `skate`, `dance`, `ball`, `racket`, `fight`, `interval`, `class`, `other`.
- A new record's `id` is a lower-case UUID. `removed: true` hides a record; skip it when reading.

## Rules


- App-specific data goes in the app's own namespace and points at shared records with `ref`;
  never add fields to a shared kind (the format is closed).
- A `ref` is not access. A reader resolves it through its own grant: shown, missing, not allowed,
  or content not available.
- Changing a namespace's `default` changes no access by itself. A default app needs `write`.

The four built-in namespaces are still compiled into the core and publish their contract as the
JSON Schema their modules export (`DomainModule::operations` and `queries`, listed by the CLI and
the MCP server): `reading.saved`, `listening.podcasts`, `reading.books` and `notes`. The first three
answer the shared `marks` query (`crates/colophon-core/src/domains/marks.rs`).
