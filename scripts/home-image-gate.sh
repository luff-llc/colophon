#!/usr/bin/env bash
# May this commit's home image be published? Waits until the Colophon CI jobs that cover the image (Rust, web and home;
# the image holds no Swift) have settled in the newest CI run of GITHUB_SHA, and succeeds only when all of them passed.
# .github/workflows/home-image.yml asks before it builds, and again right before it sets the tags, so a job re-run on its
# own is judged by what CI says now. Setting a tag is what publishes: the untagged digests pushed between the two are
# not a release. (:latest only re-points at a version already published.) Tested by scripts/test-home-image-gate.py.
set -euo pipefail

: "${GITHUB_REPOSITORY:?}" "${GITHUB_SHA:?}"
required=(rust-core wasm-and-js home-and-relay workspace-with-home)
actions="repos/$GITHUB_REPOSITORY/actions"
# How often to look, once a minute: 90 minutes, longer than Colophon CI takes. The jobs that call this allow for it.
polls="${HOME_IMAGE_GATE_POLLS:-90}"

refuse() { echo "::error::$1"; exit 1; }
# The newest run for this commit from a branch push or a manual run, as "<number> <id> <attempt> <status>", or "none". A
# pull request's run tests a merge that is not this commit. Run numbers only grow, and a re-run keeps its number and
# raises its attempt.
read_run() {
  local event found all=""
  for event in push workflow_dispatch; do
    found="$(gh api "$actions/workflows/ci.yml/runs?head_sha=$GITHUB_SHA&event=$event&per_page=100" \
      --jq '.workflow_runs[] | "\(.run_number) \(.id) \(.run_attempt) \(.status)"')" || return 1
    if [[ -n "$found" ]]; then all+="$found"$'\n'; fi
  done
  if [[ -z "$all" ]]; then echo none; return; fi
  sort -n <<< "${all%$'\n'}" | tail -n 1
}
read_jobs() {
  gh api "$actions/runs/$1/attempts/$2/jobs?per_page=100" \
    --jq '.jobs[] | "\(.name)\t\(.status)\t\(.conclusion // "none")"'
}

# Prints "passed", "waiting" or "refused <why>" for the jobs of one attempt.
judge() {
  local status="$1" jobs="$2" job name its_state its_conclusion state conclusion waiting=""
  for job in "${required[@]}"; do
    state=missing conclusion=none
    while IFS=$'\t' read -r name its_state its_conclusion; do
      if [[ "$name" == "$job" ]]; then state="$its_state" conclusion="$its_conclusion"; fi
    done <<< "$jobs"
    if [[ "$state $conclusion" == "completed success" ]]; then continue; fi
    # A job the run does not list yet may still start; once the run is over it never will.
    if [[ "$state" == completed || "$status" == completed ]]; then
      echo "refused Colophon CI's $job is $state ($conclusion) on this commit"; return
    fi
    waiting=1
  done
  if [[ -n "$waiting" ]]; then echo waiting; else echo passed; fi
}

# Sets run and verdict; fails when GitHub could not be read.
look() {
  local status jobs again
  verdict=waiting
  run="$(read_run)" || return 1
  if [[ "$run" == none ]]; then return; fi
  read -r _ id attempt status <<< "$run"
  jobs="$(read_jobs "$id" "$attempt")" || return 1
  verdict="$(judge "$status" "$jobs")"
  # A pass counts only if the same attempt is still the newest, in the same state, after its jobs were read.
  if [[ "$verdict" == passed ]]; then
    again="$(read_run)" || return 1
    if [[ "$again" != "$run" ]]; then verdict=waiting; fi
  fi
}

failures=0 refused=""
for _ in $(seq 1 "$polls"); do
  if look; then
    failures=0
    case "$verdict" in
      passed) echo "Colophon CI run $id (attempt $attempt): ${required[*]} passed"; exit 0 ;;
      waiting) refused="" ;;
      # A refusal counts only when the next look agrees: GitHub can call a run over just before it says how a job ended.
      refused\ *)
        if [[ "$run $verdict" == "$refused" ]]; then refuse "${verdict#refused }"; fi
        refused="$run $verdict" ;;
      *) refuse "no verdict on Colophon CI" ;;
    esac
  else
    failures=$((failures + 1))
    if ((failures >= 10)); then refuse "Colophon CI could not be read from GitHub"; fi
  fi
  sleep 60
done
refuse "Colophon CI's ${required[*]} did not finish on this commit in time"
