# A second home for a library

A library can have up to eight homes (spec 0.5 §13.1). Each one holds a full copy: the apps send
every change to every home the library names, and the main home orders history. A second home is
a live backup: if one home is down, the apps keep syncing with the other; if one is lost, the
person removes it and adds another.

This page sets up a home on a computer you run (a Mac mini, for example) beside a home in the
cloud, and adds it from an app's library page.

## What the person needs first

- **Two keys that can change the library**: the device's own key and a passkey (or security key).
  An app refuses to add a home with one key, because with one key a lost home could never be
  removed (spec §20). With the device and the passkey together, adding or removing a home takes
  effect as soon as the homes accept it; no waiting period.
- **An `https` address** for the new home. Apps contact no plain `http` home except on loopback
  in tests. On a home computer, put the relay behind any TLS front (a tunnel or a reverse proxy).

## Run the home

Make a home key and a setup code once, outside the repository:

```sh
bun relay/server.js token          # prints a setup code and its SHA-256; keep the code private
```

A config file (`COLOPHON_RELAY_CONFIG=home.json`), with your own public address:

```json
{
  "home": { "keyFile": "/path/outside/the/repo/home-key.jwk" },
  "provision": {
    "enabled": true,
    "prefix": "https://home.example/v1/libraries/",
    "gate": "token",
    "tokenSha256": "<the SHA-256 printed above>",
    "maxSlots": 5
  }
}
```

```sh
COLOPHON_RELAY_CONFIG=home.json COLOPHON_RELAY_DATA=./home-data bun relay/server.js
```

The rest of the relay's settings (Docker, metrics, private listener for provisioning) are in
`relay/README.md` and `docs/self-hosting/docker.md`.

## Add it from an app

Library > Homes > Add a Home. Type the home's address (`https://home.example`) and the setup code.
The app asks the home for a place for this library (`POST /v1/provision`, the setup code as the
bearer token), asks the person's passkey to sign with the device, and appoints the home. From then
on every app on every device syncs with both homes, including apps that were built knowing only
LUFF's home: a session reaches every home the verified history names.

The setup code only lets a device ask this home for a place. It authorizes nothing in a library
(spec §14), and the app does not keep it.

## Make main, remove

- **Make Main Home** moves the ordering of history to that home. Do it before removing the
  current main home; an app refuses to remove the main one.
- **Remove** revokes the home, signed with the device and the passkey, so a home that is gone is
  not needed to agree.

## Open a library at your own home

In a build with the shared address screen, choose **Use a Library You Already Have**.
Enter your home’s HTTPS address or the full library address and choose
**Use Passkey at This Home**. Use the existing library passkey. The app reads
the library history from that home without asking a directory where to find it.
The home address does not change which passkey can open the library.

For approval by an existing device, paste the full library address and choose
**Ask to Join**. This route remains available when an empty library already has
a home and cannot be set aside through the passkey action.

## What is not built yet

- Homes forward history to each other, not data; each device carries data to every home. A home
  added later fills up as devices sync.
