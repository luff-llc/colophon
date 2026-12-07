#!/bin/sh
# Manual staging journey. Pass the staging home origin (https://host) and a private work directory.
# Run again with the same directory after the destination's import grant becomes active.
# Requires the CLI, jq and Python 3.
set -eu
umask 077
home=${1:?pass the staging home origin}
home=${home%/}
: "${COLOPHON_STAGING_PREFIX:?set the staging home origin or libraries collection URL}"
staging=${COLOPHON_STAGING_PREFIX%/}
[ "$home" = "${staging%/v1/libraries}" ] || { echo "Choose the configured staging home origin." >&2; exit 1; }
cli=${COLOPHON:-colophon}
work=${2:?pass a work directory to keep between runs}
if [ ! -d "$work" ]; then mkdir -m 700 "$work"; fi
create() {
    "$cli" --dir "$work/$1" --json create --home "$home" \
        --namespaces reading.books,reading.saved,notes,listening.podcasts \
        --label "$1" | jq -er '.account | select(test("^[0-9a-f]{64}$"))'
}
if [ ! -f "$work/left-id" ]; then left=$(create left); printf '%s\n' "$left" >"$work/left-id"; fi
if [ ! -f "$work/kept-id" ]; then kept=$(create kept); printf '%s\n' "$kept" >"$work/kept-id"; fi
left=$(cat "$work/left-id")
kept=$(cat "$work/kept-id")
# Create uses a separate root per owner. Bring the fresh replica into the test root.
if [ ! -d "$work/kept/$left" ]; then mv "$work/left/$left" "$work/kept/"; fi
c() { "$cli" --json --dir "$work/kept" "$@"; }
write() { c --as "$member" write "$@" | jq -e '.ok and .published' >/dev/null; }
seed() {
    member="$1/device"
    side=$2
    rating=$3
    write reading.books addBook "{\"id\":\"shared\",\"title\":\"Shared\",\"creator\":\"Journey\",\"rating\":$rating}"
    write reading.books addBook "{\"id\":\"book-$side\",\"title\":\"$side\",\"creator\":\"Journey\"}"
    write reading.saved capture "{\"id\":\"saved-$side\",\"title\":\"$side\"}"
    write notes createNotebook "{\"id\":\"notebook-$side\",\"title\":\"$side\"}"
    write notes addNote "{\"id\":\"note-$side\",\"notebook\":\"notebook-$side\",\"text\":\"$side\"}"
    write listening.podcasts position "{\"id\":\"episode-$side\",\"seconds\":12}"
}
combine() { c combine --from "$left" --into "$kept/device" "$@"; }
if [ ! -f "$work/previewed" ]; then
    seed "$left" left 3
    seed "$kept" kept 5
    for source in "$left" "$left/owner" "$left/device"; do
        c combine --from "$source" --into "$kept/device" --dry-run | jq -e '.operations["reading.books"].addBook == 2 and
            .operations["reading.saved"].capture == 1 and .operations.notes.addNote == 1 and
            .operations["listening.podcasts"].position == 1 and .alreadyImported == 0 and
            .itemsPresentInBoth == 1 and .conflictsExpected == 1' >/dev/null
    done
    : >"$work/previewed"
fi

if result=$(combine); then
    printf '%s\n' "$result" | jq -e --arg kept "$kept" '.ok and .combinedInto.into == $kept'
elif printf '%s\n' "$result" | jq -e '.reason == "importPending"' >/dev/null; then
    echo "Run this command again with the same home and work directory when the import grant takes effect." >&2
    exit 75
else
    printf '%s\n' "$result" >&2
    exit 1
fi
combine | jq -e --arg kept "$kept" '.ok and .combinedInto.into == $kept'
read_kept() { c --as "$kept/device" read "$@"; }
read_kept reading.books read | jq -e '(.value.books | length) == 3 and
    (.value.conflicts.shared | any(.candidate.rating == 3))'
for ns in reading.books reading.saved notes listening.podcasts; do
    read_kept "$ns" importEvidence "{\"sourceLibrary\":\"$left\"}" |
        jq -e --arg ns "$ns" '.value.value.rows |
            length == (if ($ns == "reading.books" or $ns == "notes") then 2 else 1 end) and
            all(.evidence.signedBodyDigest | test("^[0-9a-f]{64}$"))'
done
if c --as "$left/device" write reading.books addBook \
    '{"id":"closed","title":"Closed","creator":"Journey"}' >"$work/refusal"; then
    echo "The source accepted a write after combine." >&2
    exit 1
fi
jq -e '.ok == false and (.reason == "notGranted" or .reason == "revoked" or .reason == "closed")' "$work/refusal"
# Read only the verified kept replica when comparing its history and law.
fingerprint() {
    (cd "$work/kept/$kept/device/replica" && find . -type f -print0 | sort -z | xargs -0 shasum -a 256) |
        shasum -a 256
}
copy_preview=$(c copy --from "$kept/device" --dry-run)
before=$(fingerprint)
duplicate=$(c copy --from "$kept/device" --expires 1d)
copy=$(echo "$duplicate" | jq -er '.copy')
echo "$duplicate" | jq -e --argjson preview "$copy_preview" '.counts == $preview.counts'
[ "$copy" != "$kept" ]
keyfile=$(echo "$duplicate" | jq -er '.keyFile')
python3 - "$keyfile" <<'PYMODE'
import os, stat, sys
assert stat.S_IMODE(os.stat(sys.argv[1]).st_mode) == 0o600
PYMODE
member="$copy/device"
write reading.books addBook '{"id":"copy-only","title":"Copy only","creator":"Journey"}'
[ "$before" = "$(fingerprint)" ]
read_kept reading.books read | jq -e '(.value.books | has("copy-only") | not) and (.value.books | length) == 3'
c --as "$copy/device" read reading.books read | jq -e '.value.books | has("copy-only")'
# Expiry-based garbage collection is checked separately.
c copy --delete "$copy" | jq -e --arg copy "$copy" '.deleted | index($copy) != null'
[ ! -e "$work/kept/$copy" ]
echo "Combine and copy journey passed."
