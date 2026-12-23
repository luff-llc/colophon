#!/bin/sh
# Manual staging journey. The home sweeps all three libraries at their signed deadlines.
# Requires the CLI, jq and Python 3.
set -eu
umask 077
home=${1:?pass the staging home origin}
home=${home%/}
: "${COLOPHON_STAGING_PREFIX:?set the staging home origin or libraries collection URL}"
staging=${COLOPHON_STAGING_PREFIX%/}
[ "$home" = "${staging%/v1/libraries}" ] || { echo "Choose the configured staging home origin." >&2; exit 1; }
cli=${COLOPHON:-colophon}
work=${2:?pass a fresh work directory}
mkdir -m 700 "$work"
c() { "$cli" --json --dir "$work" "$@"; }

c create --home "$home" --expires 1d --namespaces reading.books,reading.saved,notes,listening.podcasts     --label left >"$work/left.json"
left=$(jq -er '.account | select(test("^[0-9a-f]{64}$"))' "$work/left.json")
member="$left/device"
write() { c --as "$member" write "$@" | jq -e '.ok and .published' >/dev/null; }
write reading.books addBook '{"id":"book-left","title":"Left","creator":"Journey"}'
write reading.saved capture '{"id":"saved-left","title":"Left"}'
write notes createNotebook '{"id":"notebook-left","title":"Left"}'
write notes addNote '{"id":"note-left","notebook":"notebook-left","text":"Left"}'
write listening.podcasts position '{"id":"episode-left","seconds":12}'
# Keep provisioning, importing and closing separate. Each approval names its exact preview.
apply_review() {
    preview=$1
    shift
    review=$(jq -er '.review | select(test("^[0-9a-f]{64}$"))' "$preview")
    c combine "$@" --yes --review "$review"
}

set -- --from "$left" --into-new --expires 1d --label kept
c combine "$@" >"$work/setup.json"
jq -e '.intoNew and .empty' "$work/setup.json" >/dev/null
apply_review "$work/setup.json" "$@" >"$work/kept.json"
kept=$(jq -er 'select(.ok).account | select(test("^[0-9a-f]{64}$"))' "$work/kept.json")
importer=$(jq -er '.importer' "$work/kept.json")
set -- --from "$left" --into "$importer" --bring-in
c combine "$@" >"$work/bring-in.json"
jq -e '
    (.operationBlockers | length == 0) and (.blockers | length == 0) and
    .operations["reading.books"].addBook == 1 and
    .operations["reading.saved"].capture == 1 and .operations.notes.addNote == 1 and
    .operations["listening.podcasts"].position == 1' "$work/bring-in.json" >/dev/null
apply_review "$work/bring-in.json" "$@" | jq -e '.ok' >/dev/null
c combine "$@" | jq -e '.alreadyImported == 5' >/dev/null
read_kept() { c --as "$kept/device" read "$@"; }
read_kept reading.books read | jq -e '.value.books | has("book-left")'
for ns in reading.books reading.saved notes listening.podcasts; do
    read_kept "$ns" importEvidence "{\"sourceLibrary\":\"$left\"}" |
        jq -e --arg ns "$ns" '.value.value.rows |
            length == (if $ns == "notes" then 2 else 1 end) and
            all(.evidence.signedBodyDigest | test("^[0-9a-f]{64}$"))'
done
set -- --from "$left" --into "$importer" --close
c combine "$@" >"$work/close.json"
jq -e '(.alreadyClosed == false) and (.reason == null)' "$work/close.json" >/dev/null
apply_review "$work/close.json" "$@" | jq -e --arg kept "$kept" '.ok and .combinedInto.into == $kept'
if c --as "$left/device" write reading.books addBook     '{"id":"closed","title":"Closed","creator":"Journey"}' >"$work/refusal"; then
    echo "The source accepted a write after combine." >&2
    exit 1
fi
jq -e '.ok == false and (.reason == "notGranted" or .reason == "revoked" or .reason == "closed")' "$work/refusal"

fingerprint() {
    (cd "$work/$kept/device/replica" && find . -type f -print0 | sort -z | xargs -0 shasum -a 256) |
        shasum -a 256
}
copy_preview=$(c copy --from "$kept/device" --dry-run)
before=$(fingerprint)
c copy --from "$kept/device" --expires 1d >"$work/copy.json"
copy=$(jq -er '.copy' "$work/copy.json")
jq -e --argjson preview "$copy_preview" '.counts == $preview.counts' "$work/copy.json"
[ "$copy" != "$kept" ]
keyfile=$(jq -er '.keyFile' "$work/copy.json")
python3 - "$keyfile" <<'PYMODE'
import os, stat, sys
assert stat.S_IMODE(os.stat(sys.argv[1]).st_mode) == 0o600
PYMODE
member="$copy/device"
write reading.books addBook '{"id":"copy-only","title":"Copy only","creator":"Journey"}'
[ "$before" = "$(fingerprint)" ]
read_kept reading.books read | jq -e '.value.books | keys == ["book-left"]'
c --as "$copy/device" read reading.books read | jq -e '.value.books | has("copy-only")'
echo "Combine, close and copy checks passed. The home will sweep the libraries at expiry."
