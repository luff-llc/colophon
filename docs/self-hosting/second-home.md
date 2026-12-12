# A second home for a library

A library can name up to eight homes. The main home orders history. Devices carry records
and media to the homes the library names. A new home can take time to catch up. Keep the
first home and a working device until you have read the records and opened the media you
need from the second home. A change that requires more witnesses can still have to wait.

## Before you start

Use an owner device with an existing home and at least two keys allowed to change the
library’s keys. The simplest setup is the device key and an owner passkey. If another
device also controls the library, a change can stay pending.

Give the new home its own HTTPS origin, for example `https://home-b.example.org`.
Use the default HTTPS port and a certificate the devices trust. The two homes need
separate storage and distinct signing keys. Copying the first home would give both
servers the same identity.

## Run a new home

Use the [Docker instructions](docker.md) with a fresh volume, or run the same entry
point directly with Bun. For an existing installation see [moving a home](docker.md#moving-an-existing-home-into-the-container).

For Bun, use an unprivileged account, a private terminal and a clean environment with
no other Colophon settings. From the checkout root, build the home module with Rust
1.99.1 and the `wasm32-unknown-unknown` target. The image uses Bun 1.4.5.

```sh
cargo build --locked --release --target wasm32-unknown-unknown -p colophon-home-wasm
```

Run the following from the same directory. Replace the example origin. If you use
a custom Cargo target directory, point `wasm` at the absolute path to its output.
Choose a new, persistent data directory outside the checkout.

```sh
wasm="$PWD/target/wasm32-unknown-unknown/release/colophon_home_wasm.wasm"
test -s "$wasm" &&
  COLOPHON_HOME_WASM="$wasm" COLOPHON_DATA="$HOME/colophon-home-b" \
  COLOPHON_PUBLIC_URL=https://home-b.example.org COLOPHON_MAX_SLOTS=5 \
  COLOPHON_HOST=127.0.0.1 PORT=8788 bun --no-env-file relay/container-entry.js
```

On the first start the entry point creates `secrets/home-key.jwk` inside the data
directory. Save the value printed after `COLOPHON_PROVISION_TOKEN=` privately as
the setup code. The home stores only its hash. Keep the terminal output out of
shared logs. Restart with the same settings and directory. Compare `colophonHome.member`
in the first JSON line of each startup. It should stay the same and no new code should appear.

Forward HTTPS traffic to `127.0.0.1:8788` using a [local reverse proxy](docker.md#tls-and-reverse-proxies).
From a second terminal on the server, check the listener. Then check the HTTPS
address from the devices’ network. Both should return `{"ok":true}`.

```sh
curl -fsS http://127.0.0.1:8788/healthz
curl -fsS https://home-b.example.org/healthz
```

## Add the home from an app

In an app with the shared library screens, open **Library → Advanced → Home**
(**Homes** if there are several). Choose **Add a Home**, enter the HTTPS origin
and setup code, then choose **Add Home**. The code lets the app request a place
on the server. The library’s controlling keys authorize the change.

Confirm the passkey prompt if asked. Wait for the new home to appear and sync
the library. Resolve any pending change or sync warning before moving the main
home. To check recovery, use a separate clean device and the new home’s address
as described below. With only the new home reachable from that device, a sync
warning is expected. Check whether the library actually opens and the records and
attachments are readable. If another home was required to open it, recovery from
the second home alone remains unverified.

## Change the main home or remove a home

Long-press the second home and choose **Make Main Home**. Wait for **Main home**
to appear on that row. To retire the old home, long-press its row, choose
**Remove** and confirm **Remove Home**. Only a non-main home can be removed.

## Open a library at your own home

In a build with the shared address screen, choose **Use a Library You Already Have**.
Enter your home’s HTTPS address or the full library address and choose
**Use Passkey at This Home**. Use the existing library passkey. The app reads
the library history from that home without asking a directory where to find it.
The home address does not change which passkey can open the library.

For approval by an existing device, paste the full library address and choose
**Ask to Join**. This route remains available when an empty library already has
a home and cannot be set aside through the passkey action.
