# Colophon 0.6 Scope & Dogfooding Plan (Bridge to 1.0)

**Status:** proposed draft, 2026-11-21.
**Dogfooding targets:** Taupe (Marginalia), Galley (devOS / CompanyOS), **Forme** (headless
multiplayer world runtime), and **Foundry** (flagship multiplayer factory automation game).

Colophon 0.5.1 proved the portable keyring identity, E2EE namespaces, scoped grants, and
single-home authority model. **Colophon 0.6** closes the protocol and home-runtime gaps listed in
[spec §21.1](../spec/colophon-0.5.md#211-what-050-does-not-do) that block real-time collaboration,
modular plugins, consumer self-hosting, and multi-tenant hosted Homes—setting up a clean **1.0**
freeze.

---

## 1. Why 0.6 Exists (What 0.5.1 Cannot Do Yet)

Using **Forme + Foundry** alongside **Taupe + Galley** exposes five concrete limits in 0.5.1:

1. **No post-genesis namespaces or live-rule registry (F5, deferred from rev 16):** An existing
   user account (created in Taupe) cannot cleanly add `game.foundry.*` or third-party plugin
   namespaces and bind deterministic reducers/validators to them after genesis.
2. **Serial 1-request-per-record sync & no home batch reads (§21.1 item 11):** Home slots return
   `405` on `/records/batch`. Cold catch-up of 2,000 records takes ~1,807 sequential requests; 100k
   records hits 7.19 GB RSS. Multiplayer worlds and active CompanyOS boards need **home batch
   reads** and **checkpoint/snapshot compaction**.
3. **No push / notices (§21.1 item 5, §17.5):** Clients must poll HTTP. Both security-sensitive
   recovery transitions (Taupe/Galley) and live multiplayer/agent updates (Forme/Foundry) need
   authenticated **push/stream notices**.
4. **No metering, entitlements, or garbage collection:** A Hosted Home running both personal
   services and game worlds needs bounded **CPU (tick/WASM fuel), storage, and transport quotas**,
   signed **entitlements** (`admitProvision` / `refused:noEntitlement`) for Managed Homes and
   **Licensed Public Servers**, plus safe **blob/record GC**.
5. **No cross-account receipts or deterministic module host (`Q47`, `Q49`):** Federated trade
   between different Homes (Foundry Supply Contracts) and third-party vibe-coded game plugins
   (Forme) need a portable **WASM Module ABI** and **cross-account admission receipts**.

---

## 2. Proposed Colophon 0.6 Work Packages

Ordered so every package is dogfooded immediately by Taupe, Galley, Forme, or Foundry:

### W1 — Fast Home Sync & Compaction (Unblocks Scale)
- Enable **`POST /records/batch` on 0.5/0.6 home slots** (authenticated by a single Colophon call
  covering the batch digest).
- Add **signed namespace checkpoints / snapshots** so a joining device or new player fetches 1
  verified checkpoint + recent intent suffix instead of replaying 100k historical records.
- Add **blob & compacted-history garbage collection** with explicit retention policies (never
  deleting uncompacted authority or retained originals).
- **Acceptance:** Joining a 10,000-op Foundry factory or Taupe library completes in `< 2 s` over a
  60 ms RTT link and `< 150 MB` RSS.

### W2 — Notices & Real-Time Stream Seam (Unblocks Live Collaboration & Security)
- Specify and implement **§17.5 Notices** (`PUT/DELETE/GET {base}/routes`, signed notice payloads,
  pluggable APNs/FCM/webhook/Galley-attention-ladder senders).
- Add a **low-latency live event stream** on the Home (`WebSocket` baseline + **QUIC/WebTransport
  UDP** profile shared with Galley Layer 2):
  - *Reliable ordered stream:* sequenced intents, authority heads, pending transitions, AI
    proposals.
  - *Unreliable datagrams (UDP/QUIC):* ephemeral presence, cursors, telemetry (never written to
    durable Colophon history).
- **Acceptance:** Two players + one MCP AI agent edit a shared Foundry floor with `< 50 ms` local
  echo and live cursor presence; a pending recovery transition triggers an immediate push notice.

### W3 — Post-Genesis Namespaces & Live-Rule / Module Registry (F5 → 1.0 Plugins)
- Implement **F5 (namespaces after genesis)** so an existing Taupe/Galley account can enable
  `game.foundry.*` or any third-party `app.<vendor>.*` namespace without creating a new account.
- Define the **Colophon Module / Plugin ABI (WASM, D33)**:
  - Deterministic state transition + intent validator + query exports.
  - Versioned metering profile (gas/fuel + memory caps, closing `Q49`) tested across Bun, browser,
    and WasmKit.
  - Modules published and attested as signed records (D31).
- **Acceptance:** A single Home runs Taupe (`listening.podcasts`, `reading.saved`), Galley
  (`devos.*`), and Forme (`game.foundry.*`) simultaneously under one account keyring.

### W4 — Metering, Signed Entitlements & Operator Licenses (Monetization & D79/D80)
- Implement **signed entitlements** in `admitProvision` (closing `refused:noEntitlement`):
  - **14-day Trial** (D80): zero paywall at creation; calm notice at expiry; local read/play never
    locks.
  - **Managed Home Tiers:** enforce per-account CPU (WASM fuel/ticks), storage, and transport
    quotas, upgradeable in place without migration.
  - **Official Public Server License:** signed operator entitlement enabling public directory
    listing and cross-home federation for community-hosted Forme/Foundry servers.
- Ship the **1-command Personal Home** packaging (Docker + macOS/Linux single-command setup) and
  the **multi-tenant Production Home** reference architecture (D79).
- **Acceptance:** A Personal Home spins up in one command and serves both Taupe and Foundry; a
  Managed Home enforces CPU/transport caps cleanly and upgrades without downtime.

### W5 — Cross-Account Admission Receipts & Deferred 0.6 Items
- Close **`Q47` (Cross-account admission witness):** signed receipts allowing Account A on Home A to
  commit a Supply Contract / trade / shared order with Account B on Home B.
- Fold in remaining rev-16 deferred items as needed: **F1** (unknown content rule), **F4**
  (raisable limits), **F6** (opaque members), **F7** (location statements), **F8** (invites /
  `CTJ2.` formalization).

---

## 3. Path to Colophon 1.0

Colophon **1.0** freezes once:
1. W1–W5 are specified with conformance vectors and cross-platform tests (Rust, JS/WASM, Swift,
   Kotlin).
2. Real dogfooding passes on **physical devices** across all four workloads: Taupe (personal media),
   Galley (CompanyOS/devOS), Forme (headless world host), and Foundry (multiplayer factory + 24/7 AI
   agents).
3. At least one **third-party / vibe-coded plugin** runs on Forme without modifying Colophon core.
