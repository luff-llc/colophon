#!/bin/bash
# Record the demonstration: OpenClaw runs reproduce.sh through its exec tool, and the terminal
# output becomes a video (four frames a second, live). macOS with Swift, AppKit and ffmpeg.
#   bash video/capture.sh <out.mp4> <openclaw profile>
# The OpenClaw profile must be able to run an agent turn (see README.md).
set -euo pipefail
cd "$(dirname "$0")/.."
out="${1:?output mp4}" profile="${2:?openclaw profile}"
test ! -e "$out" || { echo "$out exists" >&2; exit 2; }
mkdir -p runs
log="runs/live-$(date -u +%Y%m%dT%H%M%SZ).log"
: > "$log"
swift video/live.swift "$log" | ffmpeg -nostdin -v error -n -framerate 4 -f image2pipe -i - \
  -r 24 -c:v libx264 -pix_fmt yuv420p -movflags +faststart "$out" &
rec=$!
trap 'touch "$log.done"' EXIT
prompt="Use your exec tool to run exactly this one command from $PWD and wait for it to finish (about a minute and a half): DEMO_LOG=$log DEMO_PACE=${DEMO_PACE:-2} bash reproduce.sh
Run it exactly once. Its last line states its exit code, so do not run it again or run anything else, and do not edit files. Then report that exit code and how many lines start with PASS and with FAIL."
{
  echo "$ openclaw agent --local --message \"... run bash reproduce.sh ...\""
  echo "  OpenClaw ($profile profile) starts the run through its exec tool"
} >> "$log"
openclaw --profile "$profile" agent --local --agent main --message "$prompt" --timeout 600 > "$log.agent" 2>&1 || true
{
  echo "=== OpenClaw's reply ==="
  grep -v '^\[' "$log.agent" | grep -v '^\s*$' | head -4
} >> "$log"
sleep 5
touch "$log.done"
wait "$rec"
ffprobe -v error -show_entries format=duration -of csv=p=0 "$out"
shasum -a 256 "$out"
