# OpenShell + Colophon: an agent sandbox compiled from a grant

An agent (here OpenClaw, started through its exec tool) works on a library of saved testimony.
Its Colophon grant says it may **read `reading.saved` and write `notes`**. That grant, not a
hand-written file, becomes an NVIDIA OpenShell sandbox policy:

- `colophon sandbox policy` compiles the grant into filesystem (Landlock), network and per-tool
  MCP (L7) rules;
- `colophon sandbox check` refuses any proposed policy that widens the grant (exit 2,
  `widensGrant`) before `openshell policy set` may apply it;
- an OpenShell provider holds the tools token; the sandbox only ever sees a placeholder.

`reproduce.sh` makes a throwaway library and member from scratch, runs the checks, and removes
the owner key and token at the end. All data is synthetic.

| check | protected run (read testimony, write notes) | what proves it |
|---|---|---|
| a | `notes__addNote` allowed | OpenShell `ALLOWED tools/call`, colophon mcp `200` |
| b | rewriting `/source` refused (EACCES, hash unchanged) | Landlock ruleset in the container log |
| c | any other host refused | OpenShell `DENIED example.com:443` |
| d | `reading.saved__capture` refused (403) | OpenShell `DENIED tools/call`; no colophon mcp line names it |
| e | a widened policy is refused by `sandbox check`; a narrowed one is applied live | `policy set`: version 2 loaded; `reading.saved__items` now 403 |
| f | control run: the owner widens the grant, and the rewrite and capture now succeed | same lines, now allowed |

## What you need

- macOS on Apple silicon with Docker (tested with OrbStack 2.2.5, Docker 29.8.2); Linux works
  the same with the matching OpenShell archives.
- `bun` and `python3` on the host; Rust to build `colophon`.
- OpenShell **0.1.12**. (0.1.13 ships no Docker compute driver.)
- For the video only: Swift (AppKit), `ffmpeg`, and an OpenClaw profile that can run an agent turn.

## 1. Install OpenShell 0.1.12 and check the downloads

From the v0.1.12 release, download `openshell-aarch64-apple-darwin.tar.gz`,
`openshell-gateway-aarch64-apple-darwin.tar.gz`,
`openshell-driver-docker-aarch64-apple-darwin.tar.gz` and the checksum files, then:

```
shasum -a 256 -c --ignore-missing openshell-checksums-sha256.txt
shasum -a 256 -c --ignore-missing openshell-gateway-checksums-sha256.txt
```

Expected SHA-256 of the archives:

```
d0d13a5a7b8e7b6d9d2a51ea626325c5fbb4f061b01b822d45310346c2677041  openshell-aarch64-apple-darwin.tar.gz
5b38d9f77a8ed0eee448dea8d2266dae0f4bbc880f6769e7604bf595c93ef6cc  openshell-gateway-aarch64-apple-darwin.tar.gz
30d916b71fd0aac722815693044cd97f6a4ed624d4dd8e75bc9c26d401ea5ca7  openshell-driver-docker-aarch64-apple-darwin.tar.gz
```

Unpack the three binaries into one directory, say `$OS/bin`, and keep its state there too:

```
export OS=$HOME/openshell-demo
export PATH=$OS/bin:$PATH
export XDG_CONFIG_HOME=$OS/xdg/config XDG_STATE_HOME=$OS/xdg/state
export OPENSHELL_TELEMETRY_ENABLED=false OPENSHELL_LOCAL_TLS_DIR=$OS/state/tls
```

## 2. Start a local gateway

```
openshell-gateway generate-certs --output-dir $OS/state/tls --server-san host.openshell.internal
cat > $OS/gateway.toml <<EOF
[openshell]
version = 2
[openshell.gateway]
bind_address = "127.0.0.1:17670"
compute_driver = "docker"
guest_tls_ca = "$OS/state/tls/ca.crt"
[openshell.drivers.docker]
socket_path = "/var/run/docker.sock"   # OrbStack: ~/.orbstack/run/docker.sock
EOF
openshell-gateway config preflight --path $OS/gateway.toml
openshell-gateway --config $OS/gateway.toml > $OS/gateway.log 2>&1 &
openshell gateway add https://127.0.0.1:17670 --local --name demo
openshell status
```

## 3. Build colophon

From the repository root: `cargo build --release -p colophon-cli`, then
`export COLOPHON=$PWD/target/release/colophon`.

## 4. Run it

```
cd examples/openshell-anamnesis
bash reproduce.sh
```

It needs a home for the throwaway library: `COLOPHON_HOME_URL` defaults to the staging home.
It ends with `=== done: exit 0; ... ===` and nine `PASS` lines. Each run's policy, OpenShell log,
container log, colophon mcp log and ledger are kept under `runs/`.

To record the video (macOS), with an OpenClaw profile whose workspace can reach this directory:

```
DEMO_PACE=1.5 bash video/capture.sh demo.mp4 <openclaw profile>
```

OpenClaw is asked to run `bash reproduce.sh` once through its exec tool; the terminal output is
rendered to 1280x720 frames and encoded with ffmpeg.

## Files

| file | role |
|---|---|
| `reproduce.sh` | one command: throwaway library, member, provider, both runs, cleanup |
| `run.sh` | one sandboxed run: compile, check, build the image, create the sandbox, collect logs |
| `task.ts` | runs inside the sandbox: checks a-d (or f), records a ledger |
| `after-set.ts` | check e, after the narrowed policy is applied |
| `evidence.py` | puts each PASS line beside its OpenShell and colophon mcp lines |
| `compare-base.ts` | compares `openshell policy get --base` with the compiled policy |
| `host-check.py` | optional owner-side check of the library after a run |
| `profile.json` | the machine profile: where each section is mounted, the tools host and provider |
| `colophon-tools.profile.yaml` | the OpenShell provider profile that holds the tools token |
| `Dockerfile.base` | the sandbox base image (bun) |
| `skills/anamnesis/` | the agent skill and its ledger |
| `video/` | the recorder: `capture.sh` and the frame renderer `live.swift` |

## Known limits

- The host side (OpenClaw and this runner) is not confined; only the agent's workload is.
- While `colophon mcp` serves, other commands on the same member fail with "member in use", so
  `run.sh` stops and restarts it around each one.
- When OpenShell denies a tool call it has already opened the upstream connection, so
  `colophon mcp` logs an empty request (`404 -`) right after it. That line names no tool.
- Landlock reports one rule skipped (`rules_applied:14 skipped:1`), likely a baseline path that
  is not in the image.
