"""Validate five scratch-home trials and emit only allowlisted Register fields."""

import hashlib
import json
import math
import os
from pathlib import Path
import re
import statistics
import subprocess
import sys


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def files_digest(paths):
    listing = "".join(f"{sha(path)}  {path}\n" for path in paths)
    return hashlib.sha256(listing.encode()).hexdigest()


PINS = ("Cargo.lock", "js/package-lock.json")
HARNESS = (
    "crates/colophon-core/examples/bench07_real.rs",
    "crates/colophon-core/examples/realbench/relay.mjs",
    "crates/colophon-core/examples/realbench/seal_input.py",
    "crates/colophon-core/examples/realbench/unpack.py",
    "scripts/register-07-real.sh",
    "scripts/register-07-real-local.sh",
)
CLIENT_METRICS = {
    "real_client_fold_ms_total": "fold_ms",
    "real_client_sync_ms_total": "sync_ms",
    "real_query_ms_total": "query_ms",
    "steady_sync_ms": "steady_ms",
}


def timing(value):
    assert type(value) in (int, float) and math.isfinite(value) and value >= 0
    return value


def command(*args):
    return subprocess.check_output(args, text=True).strip()


def build_input(manifest_path, lane, run, fixture_path):
    manifest = json.loads(Path(manifest_path).read_bytes())
    spec = manifest["lanes"][lane]
    digest = Path(fixture_path).read_text().strip()
    assert re.fullmatch(r"[a-f0-9]{64}", digest)
    assert spec["fixture"] == f"staging-home-backup-sha256-{digest[:16]}"
    samples = {key: [] for key in spec["metrics"]}
    trial_ids, evidence, processes, libraries = [], {}, set(), {}
    shape = None
    for i in range(1, 6):
        path = run / f"trial-{i:03d}.json"
        raw = json.loads(path.read_bytes())
        assert type(raw["pid"]) is int and raw["pid"] > 0 and raw["pid"] not in processes
        processes.add(raw["pid"])
        trial_id = f"trial-{i:03d}"
        trial_ids.append(trial_id)
        evidence[trial_id] = {path.name: sha(path)}
        trial_shape = {}
        values = {"home_cold_start_ms": timing(raw["home_cold_start_ms"]),
                  "checkpoint_fold_ms_total": 0, **dict.fromkeys(CLIENT_METRICS, 0)}
        for row in raw["libraries"]:
            prefix = row["prefix"]
            assert re.fullmatch(r"[a-f0-9]{8}", prefix) and prefix not in trial_shape
            assert set(row["kind"].split(", ")) <= {"books", "read-later", "listening", "notebooks", "other", "empty"}
            counts = [row[key] for key in ("entries", "records", "bytes")]
            assert all(type(n) is int and n >= 0 for n in counts)
            member = row.get("member")
            assert member is None or re.fullmatch(r"[a-f0-9]{8}", member)
            trial_shape[prefix] = (row["kind"], *counts, member, row.get("client_records"), row.get("queries"))
            libraries.setdefault(prefix, []).append(row)
            values["checkpoint_fold_ms_total"] += timing(row["checkpoint_ms"])
            if member:
                for metric, field in CLIENT_METRICS.items():
                    values[metric] += timing(row[field])
        assert trial_shape and (shape is None or shape == trial_shape)
        shape = trial_shape
        assert values.keys() == samples.keys()
        for name, value in values.items():
            samples[name].append(value)

    summary = []
    for prefix, rows in sorted(libraries.items()):
        row = rows[0]
        counts = {k: row[k] for k in ("prefix", "kind", "entries", "records", "bytes")}
        if "member" in row:
            counts["member"] = row["member"]
        for name in ("checkpoint_ms", *CLIENT_METRICS.values()):
            counts[name] = statistics.median(r[name] for r in rows) if name in row else None
        summary.append(counts)
    (run / "summary.json").write_text(json.dumps(summary, allow_nan=False) + "\n")

    workspace = Path("Cargo.toml").read_text().split("[workspace.package]\n", 1)[1].split("\n[", 1)[0]
    version = re.search(r'^version\s*=\s*"([^"]+)"', workspace, re.MULTILINE).group(1)
    return {
        "schema": 1, "product": manifest["product"], "suite": manifest["suite"],
        "lane": lane, "commit": os.environ["COLOPHON_COMMIT"], "version": version, "build": None,
        "pins_sha256": files_digest(PINS), "harness_sha256": files_digest((*HARNESS, manifest_path)),
        "environment": {
            "kind": "host", "fixture": spec["fixture"], "fixture_sha256": digest,
            "runner": "pressroom colophon/rust-1.99.1 on Mac mini",
            "hardware": command("sysctl", "machdep.cpu.brand_string", "hw.ncpu", "hw.memsize"),
            "os": command("sw_vers"), "toolchain": f'{command("rustc", "-V")}\nbun {command("bun", "--version")}',
            "configuration": "release; 5 sequential process-cold trials; 6 threads 8 GB; loopback; scheduler off; authority-seeded client pulls",
            "coverage_sha256": hashlib.sha256(json.dumps(shape, sort_keys=True).encode()).hexdigest(),
        },
        "trial_ids": trial_ids, "samples": samples, "evidence": evidence,
    }


if __name__ == "__main__":
    manifest, lane, run, fixture = sys.argv[1:]
    run = Path(run)
    result = build_input(manifest, lane, run, fixture)
    encoded = json.dumps(result, indent=2, allow_nan=False) + "\n"
    (run / "run-input.json").write_text(encoded)
    sys.stdout.write(encoded)
