# Same-device approval: a confirmed pairing from a local handoff

**Status:** design draft, revision 2, 2026-12-01, for review. Not implemented. It changes no wire object and no
verifier verdict. It proposes one new source of a confirmed pairing (spec §9.1), the host rules that make it safe,
and the platform channels that can carry it. Platform statements cite documentation; where documentation is silent
the statement is marked **unverified** and is an acceptance test, not an assumption.

**Scope.** One device. An app that is already a member of an account and holds a controller key permitted to
approve (the *holder*, H) admits another app from the same developer (the *requester*, R) without the person
comparing a six-digit code. The person still consents, once, in H.

**Out of scope.**

- A delegated approval key that would admit R without H coming to the foreground.
- A library with no Home. R must be able to read the grant after H signs it; without a Home that needs a shared
  medium between the two apps, which is separate work.
- Two devices. Pairing by code or by scan is unchanged.
- Moving a seed (§7.4). A local handoff never authorises it.
- An account whose `memberRule` is `control`, or whose approving controller H does not hold as an app-held key. H
  then gathers signatures as it does today; only the pairing source changes.

**Fallback.** Wherever a rule below cannot be met, the two apps use the code comparison. Nothing here removes it.

---

## 1. What the code comparison does, and what must replace it

§9.1 requires every approval to consume a **confirmed pairing**: a single-use token, bound to the account and to
the exact `member.signing` of the request, issued by the core from one of two sources.

| Source | What the person and the protocol establish |
| --- | --- |
| Code (§7.3) | The exact key takes part in a code both screens show. The holder's nonce is chosen after the requester commits, so the ceremony is live. The person sees the requester displaying that key now. |
| Scan (§7.3, §9.1) | The person aims the camera at the screen that is displaying the exact request envelope. |

Each establishes two things:

- **P1, who is asking:** the thing the person is looking at.
- **P2, whose key:** the request being approved is that thing's own request, in a ceremony happening now.

Neither defends against a requester that is itself compromised: it shows a matching code for its own key.

**A local channel gives P1 only.** An operating system can tell H which application called it. It does not tell H
where the bytes came from. A listed application that can be made to forward bytes (a link followed in a web view,
a deep-link handler, a redirected intent) becomes a confused deputy: the system truthfully names it, the consent
screen names it, and H admits a key the attacker holds. Revision 1 of this document made that mistake.

So a local handoff qualifies only when it also establishes P2:

> **The requester's own SDK, running in the requester's process, confirms to the holder, in answer to a fresh
> holder challenge, that the request digest is that of its own bound admission attempt.**

How that confirmation is carried differs by platform (§5). On platforms where only running code can make the call
(a Binder transaction, an XPC message), the call itself carries it. Where a call can be induced by content (a URL
open), it needs a round trip with a secret the content cannot see.

**What never qualifies.** A request found in shared storage, on the pasteboard or in a shared keychain group; a
request carried by a URL, intent or other input that the requester received from outside; a caller the system does
not identify.

---

## 2. Requirements on a channel

| | Requirement |
| --- | --- |
| C1 | **Authenticated peers.** H knows it is talking to a listed application, and R knows it is talking to the holder it addressed, from the operating system or from a reply only that application can have produced. Never from the message's own claims. |
| C2 | **Bound request.** The requester's SDK confirms the SHA-256 of the canonical request envelope against its bound attempt (admission design §3.5), in answer to H's challenge `nA`. The SDK offers no call that takes an envelope from its caller. |
| C3 | **Initiated here.** The requester's SDK answers a challenge only for a handoff it started itself, in this process, within the last 60 s. |
| C4 | **Foreground consent.** H is in the foreground and the person takes an explicit action in H, after C1 to C3 hold and before anything is signed. |
| C5 | **Private.** The envelope carries no private key, but its account, label, terms and endpoints are private application data. It is not placed in a URL, a log, or a message another developer's application could receive. |
| C6 | **Stated limits.** What the platform does not attest is written down (§5). |

---

## 3. The flow

```
R (requester SDK)                        H (holder SDK)
1  attempt has a bound request;
   start(): record the handoff,
   set "initiated" (C3)
2  ── start {locator} ───────────────▶  3  listed peer? (C1)  acquire a permit;
                                           reserve durably; choose nA
   ◀── challenge {nA, digest?} ───────  4
5  initiated here, in time? digest is
   my bound attempt's? (C2, C3)
6  ── confirm {nA, digest} ──────────▶  7  nA matches the reservation? digest of the
                                           envelope H holds equals the confirmed one?
                                           account, kind, terms cap (§4)?
                                        8  consent: the listed name, the terms.
                                           Person allows. (C4)
                                        9  core issues the pairing; H prepares, signs
                                           and publishes the grant
10 ◀── done {digest} ────────────────
11 read the history. Joined only when
   a Home confirms.
```

On a channel where one call carries C1 to C3 (§5, Android and macOS), steps 2 to 6 are one call and its reply.

**How H gets the envelope.** In the channel's own message where the channel is private and large enough.
Otherwise R's SDK writes it under the locator in storage both apps can read, and H reads it there. Either way H
trusts only the digest R's SDK confirmed at step 6: an envelope that does not hash to it is refused.

**H's reservation (step 3).** Before any screen:

1. H acquires a permit from the pairing failure limiter (§7.3: no more than 5 failed sessions per hour, across all
   peers; a nuisance limit per listed peer may be lower).
2. H durably writes a reservation: peer identity, account, the locator, `nA`, and the permit's time. With the
   request digest once known (step 7), it is the replay identity of the ceremony.
3. A second handoff for a request digest that has a live reservation, or that was approved, is refused. A new
   locator or a new `created` value does not make a request new.

The pairing's lifetime starts at the permit, as it does for every confirmed pairing, and is 600 s. Any `created`
value in a message is diagnostic and is never the security clock. The limiter's clock floor applies: a wall clock
moved backwards extends nothing.

**H's checks (step 7), in order. Any failure consumes the reservation as a failed session, signs nothing and shows
no consent screen.**

1. The peer is on the allow-list (§4) and is the peer of step 2.
2. `nA` is the reservation's, and the reservation is live.
3. The envelope hashes to the confirmed digest, parses strictly, is canonical, verifies under its own key, names
   the account H has open, and has `kind` `app`. Another account stops with a plain statement; H does not switch.
4. The envelope's `label` is the label the allow-list fixes for that peer.
5. The member ID and both points are new to the account (§9.2).
6. The **exact grant H would sign** is within the peer's cap (§4).

**Consent (step 8).** The screen shows the allow-list's name and icon for the peer, and every effective field of
the grant in plain words. One action allows; one refuses. Dismissal is a refusal. Where the controller key needs
the device's unlock, that happens here. H re-reads its account state after consent and before signing: a
controller removed, or a history advanced so that the grant no longer verifies, is a refusal.

**The pairing (step 9).** The core issues a confirmed pairing from exactly one payload, the canonical request
envelope, bound to the account and its `member.signing`. Like a scanned request it carries no nonces: it may
approve a member and can never move a seed. It is never persisted and is consumed by the one approval attempt,
whether that succeeds or fails.

**Death and retry.**

| H dies | Result |
| --- | --- |
| Before the reservation is durable | Nothing happened. R starts again. |
| After the reservation, before signing | The reservation is spent as a failed session. R starts a new handoff from the same bound attempt; the request is the same and is accepted again because it was never approved. |
| After signing, before publishing | As any grant: the outbox rolls it forward, or the late-approval rule applies (admission design §3.9). |
| After publishing, before step 10 | R learns from the history. |

**Two holders.** Two apps on the device may both hold approving keys. Each has its own reservations, and R may
start a handoff with each. Both may sign. The grants compete as any two grants of one request do: the member ID
is new only once (§9.2), so one is accepted and the other refused at the Home. Single use is per pairing, not per
request across holders. R's SDK allows one handoff in flight at a time.

**The return (step 10)** carries no authority. R claims `joined` only from the verified history and a Home's
confirmation asked with its member key. A return that is forged, lost or late changes nothing.

---

## 4. The allow-list and the cap

H is built with a closed list. Each entry:

| Field | Use |
| --- | --- |
| Peer identity | What §5's channel must establish, per platform. |
| Name and icon | Shown on the consent screen. |
| Label | The exact `label` a request from this peer must carry. It becomes the member's label; the peer cannot choose another. |
| Cap | Bounds on every field of a grant: `records` (namespaces, access, kinds), `services`, `serves`, `import`, `expires`, `writes`, `depth`, `conditions`. A field the cap does not name is not granted. An unknown field or term fails closed. |

**The cap is applied to the grant, not to the request.** §9.2's "covered by" compares requested and granted
`records`, `services` and `serves`, and leaves `import`, `expires`, `writes`, `depth` and `conditions` to the
approver. H therefore checks both: the grant is covered by the request (§9.2), and every field of the grant is
within the cap.

Rules:

- The list is compiled into H. It is not read from shared storage, a server or the request. An application absent
  from an older H's list uses the comparison. Updating a list by a signed configuration would be a new protocol
  with its own signer, versioning and rollback rules; it is not proposed.
- Extensions are never listed.
- Test entries exist only in builds with a separate application identifier and signing identity. Release
  packaging inspects the final binary and manifest and fails if a test entry is present.

---

## 5. Platform channels

### 5.1 Android: a bound service

| | |
| --- | --- |
| Channel | H exports a service protected by a `signature`-level permission. R's SDK binds it and calls it. |
| C1 | Inside the transaction H reads `Binder.getCallingUid()`, which Android documents as the UID of the process that sent the transaction. H resolves the UID to exactly one package (a UID shared by several packages is refused), requires it to be a listed package, and checks its signing certificate with `PackageManager.hasSigningCertificate` against the digest in the list. A `signature` permission is granted only to an application signed with the declaring application's certificate. R, having bound an explicit component, checks H's certificate the same way. |
| C2, C3 | Only code in R's process can transact. The SDK's call takes no envelope from its caller and reads the bound attempt. A redirected intent or web content cannot bind a service and call it. The challenge and confirmation are one call and its reply. |
| C5 | The envelope travels in the transaction. |
| Consent | H starts its own **non-exported** activity for step 8: explicit component, its own task affinity, touches refused while fully or partially obscured, overlays hidden where the OS allows. |
| Limits | The build of R is not attested. Certificate policy: the list pins the current signing certificate; an older certificate in a rotation history is not accepted unless listed. Task manipulation is mitigated by the OS only on recent versions; the SDK states a minimum OS for this path and uses the comparison below it. |

### 5.2 macOS: XPC with a code requirement on both ends

| | |
| --- | --- |
| Channel | Members of one app group may communicate by Mach IPC and XPC under names prefixed with the group identifier (Apple, App Groups entitlement). R connects to a service H provides. |
| C1 | Each end sets a code-signing requirement on the connection before it is resumed (`NSXPCConnection.setCodeSigningRequirement`, macOS 13). The requirement names the Apple anchor, the exact identifier and the exact team: `anchor apple generic and identifier "<id>" and certificate leaf[subject.OU] = "<team>"`. A requirement without the anchor is not acceptable: self-signed code can claim any identifier. A process ID is never used. |
| C2, C3 | As Android: only running code can send the message, and the SDK's call reads the bound attempt. |
| C5 | The envelope travels in the message. |
| Limits | Ad-hoc and unsigned builds fail the requirement and use the comparison. The app-group container's protection (macOS 15) restricts files; it is not peer identity and is not relied on. |
| Open | How H provides the listener (Q1). Until a prototype passes A3, macOS keeps the comparison. |

### 5.3 iOS, iPadOS, visionOS: universal links, both ways

A URL open can be caused by content inside an application, so a single open proves nothing about the request
(§1). There is no public call-and-reply channel between two applications. The design is the round trip of §3 over
links that only the intended application can receive.

| | |
| --- | --- |
| Channel | Each application registers universal links on a domain the developer controls. A universal link is delivered only to the application the domain's association file names; a custom URL scheme may be registered by anyone, and Apple documents that the receiver is then undefined. Custom schemes are not used. Each open passes `universalLinksOnly`, so a link that would fall back to a browser fails and the SDK uses the comparison. |
| C1 | R's start reaches the genuine H. H's challenge, carrying `nA`, reaches the genuine R. A confirmation that carries `nA` can therefore only have been produced by code that received it in R. |
| C2, C3 | R's SDK handles the challenge link before any other handler in R. It answers only if it started a handoff in this process in the last 60 s and the digest is its bound attempt's. Content in R can cause a link to open, but cannot read `nA` and cannot make the SDK answer. |
| C5 | Links carry a random locator, `nA` and a digest only. The envelope is written by R's SDK to the app-group container under the locator and read by H; H trusts only the confirmed digest. |
| Defence in depth | Where the system reports the sender of an open, H requires it to be the listed bundle identifier. Apple documents that this value is the sender's bundle identifier for a sender of the receiver's team and nil otherwise. It is not relied on for P2, and its presence for universal links is **unverified** (A1). |
| Limits | Four application switches: R to H, H to R, R to H, then back to R after consent. Whether that is acceptable to a person is for a prototype to show (Q2). The path needs the association file to have been fetched for both applications; where it has not, the first open fails and the comparison is used. The build of R is not attested. A host application that routes its universal links into a web view before the SDK sees them breaks C2; the SDK's handler must be first, and A1 tests it. |

### 5.4 Web

A browser has no other application of the developer to hand to. Not applicable.

### 5.5 What remains inside the trust boundary

On every platform, code execution inside a **listed** application can have that application admitted, with at most
its cap and its fixed label, after the person allows it in H. The comparison has the same limit. Code execution in
an unlisted component (an extension, another application of the developer) gains nothing on this path: it cannot
answer the challenge.

---

## 6. Changes

### 6.1 Spec

No wire change. A new subsection beside §9.1, proposed for the 0.5 revision that 0.6 references. §9.1's sentence
on sources gains "or the local path (§9.1.1)". The subsection:

> **9.1.1 Local path.** A host MAY obtain a confirmed pairing for a request of `kind` `app` made by another
> application on the same device, without §7.3, when all of the following hold.
>
> 1. *Peers.* The approving application has established, by an operating-system mechanism and not from message
>    contents, that its peer is an application on a list fixed in the approving application at build time; and the
>    requesting application has established the same of the approving application.
> 2. *Challenge.* After acquiring a permit under §7.3's failure limit, the approving application chose 32 random
>    bytes `nA`, recorded them durably with the permit's time, and delivered them only to that peer.
> 3. *Confirmation.* The requesting application's SDK, in a ceremony it started in the same process no more than
>    60 s earlier, returned `nA` together with the SHA-256 of the canonical request envelope of its own bound
>    request. It MUST NOT confirm a request it did not create, or accept an envelope or digest from its caller.
> 4. *Envelope.* The envelope the approving application holds has that digest.
> 5. *Consent.* The person, in the approving application, allowed that named peer and the exact terms to be
>    granted.
>
> The pairing is issued from exactly one payload, that envelope, and is bound to the account and to its
> `member.signing`. It carries no nonces: it MAY be consumed by an approval and MUST NOT be accepted by §7.4. Its
> lifetime is 600 s from the permit. It is not persisted, and an approval attempt consumes it whether or not the
> approval succeeds. A ceremony that fails any condition is a failed session under §7.3's limit. A request found
> in shared storage, or relayed from outside the requesting application, MUST NOT be approved on this path.

### 6.2 Core

One constructor beside the scanned-request one: it takes the envelope, the account and the permit, refuses a
`kind` other than `app`, and yields a nonce-free pairing dated from the permit.

**What the core cannot enforce.** Conditions 1 to 3 and 5 happen outside it, exactly as the core cannot see a
camera. They are normative duties of the SDK's platform adapters. Language visibility is not a security boundary:
the generated bindings are public, and a host that calls them directly can mint a pairing, as it already can by
claiming to have scanned a request. The protection is that the SDK's high-level approval call is the supported
route, and that a host application is trusted with its own controller key in any case.

### 6.3 SDKs and UI kit

- Requester: `startLocalHandoff()` on an attempt, with no envelope parameter; a handler for the challenge.
- Holder: a handler that performs steps 3 to 7 and returns either a refusal or the values for the consent screen;
  a second call, after consent, that issues the pairing and approves. Reservations live in the holder's store.
- One consent screen. The join's `confirm` state is not entered on this path. Every rule about rereading the
  device's selected library, and about when `joined` is claimed, is unchanged.

---

## 7. Attack and failure cases

| # | Case | Result |
| --- | --- | --- |
| 1 | Web content, a deep link or a redirected intent in a listed application causes a handoff carrying an attacker's request | Android, macOS: content cannot make the call. iOS: content can open the start link, but the SDK did not start a handoff (C3) and the digest is not its bound attempt's (C2); it does not confirm. No consent screen. |
| 2 | Content in a listed application replays that application's own genuine handoff | C3 refuses unless the SDK itself started one in the last 60 s; if it did, the request is the application's own. |
| 3 | Another developer's application | Android: no permission to bind. macOS: fails the requirement. iOS: it cannot receive either universal link, so it never sees `nA` or a locator. |
| 4 | An extension or unlisted application of the developer writes an envelope into shared storage | H reads only the envelope a listed peer's SDK confirmed by digest. |
| 5 | The envelope in shared storage is replaced after R wrote it | It no longer hashes to the confirmed digest. Refused. |
| 6 | The same request is presented again with a new locator | The reservation and the approval record are keyed by request digest. Refused while live or once approved. |
| 7 | The same request goes to two holders | Both may sign; one grant is accepted (§3). |
| 8 | A listed application asks for more than its cap, or the grant would exceed it in an approver-set field | Refused at check 6. |
| 9 | A request carries a deceptive label | Refused at check 4. |
| 10 | A listed application is compromised | It can be admitted with its own cap and label after the person allows it. Same as the comparison. |
| 11 | A listed application raises the consent screen repeatedly | The failure limit and the per-peer nuisance limit. |
| 12 | The account changes between the checks and the signature | H re-reads after consent; a grant that no longer verifies is refused. |
| 13 | H is a different library from the one R expects | Check 3 refuses. |
| 14 | The return is forged, lost or late | It carries no authority. |
| 15 | H dies at any step | §3, death and retry. |
| 16 | The clock moves backwards or forwards | Lifetimes run from the permit under the limiter's clock floor. |
| 17 | An overlay or an injected touch on Android | The consent activity refuses obscured touches; the minimum OS for this path is stated. |
| 18 | The local pairing is offered to a seed move | Refused: it carries no nonces. |

---

## 8. Acceptance tests

- **A1** (iOS, iPadOS, visionOS, on devices): universal links between two installed applications of one team
  deliver app to app with `universalLinksOnly`, on cold launch, warm launch and with several scenes; an open fails
  when the association is missing; an application of another team cannot receive either link; a link opened by
  content in a web view of R reaches H but draws no confirmation; the SDK's handler runs before the host's; what
  the system reports as the sender, recorded.
- **A2** (Android): a caller without the permission cannot bind; a UID shared by two packages is refused; a wrong
  or rotated-away certificate is refused; a redirected intent cannot reach the service method; the consent
  activity is not exported and refuses fully and partially obscured touches.
- **A3** (macOS, after Q1): a peer failing the requirement, including an ad-hoc build of a listed application,
  cannot connect in either direction.
- Every row of §7, with the refusal observed and no signature produced.
- Reservation durability: process death before and after the reservation, consent, signature and publication;
  a storage write that fails; two processes of one holder.
- The cap: every approver-set field, unknown terms, and a request whose label differs by one byte.
- Clock: forward, backward, restart, and the limiter's floor.
- Release packaging: the final binary and manifest contain no test allow-list entry.

---

## 9. Open questions

1. **macOS listener.** How the holder provides an XPC service under a group-prefixed name without a separately
   installed helper, or whether a connected UNIX-domain socket with the peer's audit token and a full
   code-signature validity check is the better transport. Decided by a prototype against A3.
2. **Four switches on iOS.** Whether the round trip is better for a person than comparing six digits. A prototype
   decides. If it is not, iOS keeps the comparison: a single open does not establish P2.
3. **Passkey-owned accounts.** When H holds no app-held controller, the grant needs a passkey assertion in H after
   consent. Is that acceptable on this path, or does R use the admission design's flow B?
4. **An application-specific key.** A platform attestation of R's code identity over the digest and `nA` (for
   example Apple's App Attest) would give P2 in one open. It needs a network call to the platform at key creation
   and is not available in every context. Worth a separate look if Q2 fails.
