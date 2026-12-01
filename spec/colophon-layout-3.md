# Colophon authority layout 3

An account enters layout 3 through the signed transition in [0.5 §20](colophon-0.5.md#20-versions). The account ID, authority chain, grants and cryptographic suite carry forward. A new account starts at layout 2. The same raise enables both extensions below.

Before proposing `{"layout":3}`, read `GET {base}` at a configured endpoint of each current home. Each answer must identify that home's member in `home.member` and include 3 in `layouts`. A home pending final revocation still counts. This readiness check belongs to the proposer. The signed change follows the ordinary control, recovery-consent, receipt and veto rules. A reader applies layout 3 from the entry that makes the activation final. With witnesses, this can be later than the activation itself. A fork or veto that displaces a provisional raise leaves the account at layout 2.

## Declaring an application namespace

After the raise is final, controllers may append an immediate `colophon/authority/5` entry of kind `namespace.add`. Its `epochs` field is a nonempty array sorted by namespace. Each name follows the §8.2 grammar, must be new on the branch, and must lie outside the reserved `colophon.` prefix. The total after addition may reach 256. The genesis limit remains 64.

Each item introduces epoch 1 with exactly one §11.1 HPKE seal addressed to the current vault. The signer set must meet the current control rule. The vault must have finished any retirement. The declaration and its epoch take effect at the same sequence. Controllers open the epoch through their vault slots. A member needs a grant covering the new namespace and the corresponding key share.

## Durable replaceable records

Use the existing signed operation envelope and `state/<author>/<namespace>/<slot>.json` path. For an application kind, `payload.id` must be a string of 1–256 UTF-8 bytes. The slot is the lowercase hexadecimal SHA-256 of those bytes. All kinds for one author, namespace and entity ID therefore share the slot. The `colophon.` kind prefix is reserved. The authority, epoch, signature, write grant, uncaveated-writer requirement, generation bounds, equivocation and retention rules still apply. An application module may project an admitted head into its view.

Readers use the layout at the authority sequence cited by the signed header. A record citing a layout 2 prefix keeps the 0.5 podcast eligibility rules even when read after the raise. This also applies to its exact signed copy retained at an immutable operation path. A generic reader can read a layout 3 head without a module for its namespace. The listening kit continues to project passive position samples into playback state.

The Swift, Kotlin and JavaScript sessions expose `proposeLayoutUpgrade`. It returns the transition digest through the usual proposal workflow. Namespace declaration and generic durable writes use the account engine's signing and storage paths. The temporary session carrier continues to use its own frames and retention lifetime.
