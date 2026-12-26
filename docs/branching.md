# Branches, tags and releases

This is how Colophon's history is organised, for the people and agents who work on it.
Releases are driven by [Edition](https://github.com/luff-llc/edition) from
[`edition.toml`](../edition.toml). A release command without `--apply` prints a plan.
To execute a local change use `--apply`. A push or deploy also needs
`--confirm <receipt>`, using the receipt its dry run printed (valid once, for 30 minutes,
and only while the refs and configuration are unchanged).

## The model

- **`main`** carries the next version. It always builds as `X.Y.0-dev`, where `X.Y` is the
  line that has not been cut yet (today `0.8.0-dev`).
- **`release/X.Y`** carries a shipped line. It takes fixes only, and its version files say
  the release it will tag next (`0.5.2`, then `0.5.3`).
- **Tags** are made on a release line only:
  - `vX.Y.Z` is a release. Production homes and app pins use these and nothing else.
  - `vX.Y.Z-rc.N` is a release candidate, for builds that need outside review before the
    final tag. The version files still say `X.Y.Z`.
- **Release lines merge forward into `main`**, never the other way. `main` is never merged
  into a release branch, and fixes are not cherry-picked backwards.

CI runs on pushes and pull requests to `main` and to every `release/**` branch.

## Where builds go

| Tier | Takes | Approval | Recorded |
| --- | --- | --- | --- |
| dev | any ref, on one machine | no | no |
| staging | the tip of `main`, nothing else | no | yes |
| prod | a final `vX.Y.Z` tag, named explicitly, on `release/X.Y` and present on the remote | yes | yes |

Edition deploys the staging home (`colophon.toolsperson.com`) from `main`. The production
home (`colophon.luff.works`) only runs a final tag. Apps that embed the SDK pin a final
tag's commit so anyone can rebuild it from the public repository.

`edition status` reads the last recorded operation from `ledger.toml` on the separate
`edition/ledger` branch. Check the host's current and previous release manifests before
deploying. A direct kit deployment can change the host without writing an Edition entry.
If they disagree, record the observed bundle and rollback target before planning a change.
`edition ledger reconcile` is for pending Edition entries only.

## Common tasks

```sh
edition status                      # lines, tags, what each channel holds
edition verify --online             # invariants: versions, forward merges, tags, ledger
```

**Ship main to staging**

Take the Galley host hold and set `HOLDER` to your devdisk owner. Set the kit, site and
SSH agent variables named in `edition.toml`. Edition clears its child environment, so
pass the same holder through Edition for the Rust check and the kit on either home.

```sh
devdisk status --need 4G
export EDITION_VAR_HOLDER="${HOLDER:?set your devdisk owner}"
edition deploy staging-home main                       # prints the plan and a receipt
edition deploy staging-home main --apply --confirm <receipt>
```

**Cut a line at feature freeze**

For example, when main carries `1.0.0-dev`, preview `edition cut 1.0`. Apply the reviewed
plan with its receipt. On `release/1.0`, run `edition bump 1.0.0 --apply`. On main, bump
to the next development version. Run `cargo update --workspace --offline` on each
branch and review the lockfile together with the version changes.

**Release candidates and the release**

Use a clean checkout of the published release tip. Select a [Concordance runner](../spec/colophon/README.md)
with chain support and set `CONCORDANCE_BIN` to its absolute path. Run the following
in the build environment with the required Rust and WebAssembly toolchains.

```sh
edition verify --online
devdisk status --need 4G
pressroom run --lane colophon --toolchain rust-1.99.1 --holder "${HOLDER:?}" \
  --class gate --threads 4 --disk-gb 4 -- edition check
edition rc 1.0.0
```

Review the candidate plan and its receipt. Run `edition check` again if the tip changes.
Use the same checkout to preview `edition tag 1.0.0` after acceptance. Production deployment
requires separate approval. The release check alone never publishes a package.

**Hotfix a shipped line**

```sh
edition hotfix start 0.5 --apply          # hotfix/0.5.3 from release/0.5
# fix, edition bump 0.5.3 --apply, open a pull request into release/0.5, merge it
edition hotfix finish 0.5.3               # one plan: tag v0.5.3, publish it, open the
                                          # pull request release/0.5 -> main
```

`edition verify` fails while any release line has commits that are not in `main`, so a
forgotten forward merge is visible on the next check.

## What belongs in this repository

This repository is public. Specifications, design rationale, roadmaps and code belong
here. Working notes, questions addressed to a person, local machine paths and transcripts
do not. Edition scans what its own plans would publish here, and
`edition hooks install --apply` adds a pre-push hook that blocks other pushes carrying
such text.
