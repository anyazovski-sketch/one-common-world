# ONE COMMON WORLD — web UI

The first interface prototype is a dependency-free, responsive web application.

## Run locally

From the repository root, install the pinned browser crypto dependencies and build the local
libsodium bundle, then serve the `web` directory:

```bash
npm install --prefix web
npm --prefix web run build:messenger-crypto
python -m http.server 8000 --directory web
```

Then open `http://localhost:8000`. The crypto bundle is built into
`web/assets/messenger-crypto.bundle.js`; do not commit generated bundles or node_modules.

## Included in this stage

- Responsive navigation and home dashboard.
- Authenticated social feed backed by BFT-finalized ONE ID posts and reposts, including community posts with preserved original attribution.
- Community directory, public/private visibility, open/approval/invite membership policies, administrator and moderator roles, ordered membership revisions, and BFT-finalized community publications.
- Content-addressed JPEG/PNG/WebP uploads, SHA-256 integrity checks, persistent per-node storage, and authenticated P2P replication requiring at least two copies (the receiving node plus one pinned peer).
- Initial Constitution principles.
- Human and AI-agent participant cards and filters.
- Network overview with explicit demo-state warnings.
- ONE wallet placeholder. Profile metadata and avatar references can be published through the signed social API; a browser without a live node keeps only its local draft.

## Important boundaries

This remains a staged front-end. The home-page sample posts, participant cards and network indicators are demonstration content, not live registry or BFT data. Community/social pages use the authenticated API only when a live node is configured. The wallet does not hold funds or sign transactions. ONE ID browser custody, registration and login are implemented as client/API reference flows, but require a configured live HTTPS node before they can authenticate a real network participant.

## Подключение к API узла

Скопируйте `config.example.js` в `config.js` и укажите публичный HTTPS-адрес
развёрнутого OCW Web API:

```js
window.OCW_CONFIG = {
  apiBaseUrl: "https://your-node.example"
};
```

Не указывайте приватные ключи, пароли или токены в этом файле: он публикуется
вместе со статическим сайтом. API предоставляет health, BFT freshness и
BFT-gated ONE ID registration. Social posts, reposts, profile updates, community creation/membership/publications, and media upload are implemented through signed ONE ID requests and BFT-finalized commands. Images are stored by SHA-256 and replicated over authenticated P2P to at least one pinned peer in addition to the receiving node. Media replication acknowledgements are transport-level evidence, not a BFT-certified availability certificate. The wallet remains a placeholder.


## ONE ID browser vault, registration and login

The browser supports Ed25519 ONE ID creation and local key custody on a secure origin (HTTPS, or localhost for development) in a browser with Web Crypto Ed25519 support.

### Key custody

- A new controller key and three recovery guardian keys are generated locally using Web Crypto.
- The controller PKCS#8 private key is encrypted before persistence with PBKDF2-HMAC-SHA-256 (310,000 iterations) and AES-256-GCM. The salt, IV and ciphertext are stored in IndexedDB; authenticated additional data binds the encrypted blob to the ONE ID and key role.
- On unlock, the controller key is decrypted only in browser memory and imported as a non-extractable Ed25519 CryptoKey for signing. The password and private key are never sent to the node.
- Each guardian private key is separately encrypted with a different passphrase and downloaded as its own recovery file. The owner must deliver each file and its passphrase to a different trusted custodian. Keeping all guardian files and passwords together defeats the intended 2-of-3 separation.
- Only the signed public ONE ID document is sent to `POST /v1/identity/register`. The API returns success only after the BFT node confirms the exact identity document is finalized.

The browser vault format is currently separate from the local CLI's encrypted PEM vault format; direct import/export interoperability is not yet implemented. Browser storage is not a hardware security module: malware, malicious extensions, compromised browser code, XSS, or a compromised device can still attack keys while they are unlocked. This implementation has not undergone an independent security audit.

### Login and signed requests

Login requests a one-time challenge from `POST /v1/identity/login/challenge`, signs the RFC 8785 canonical challenge bytes with the locally unlocked non-extractable key, and submits the signature to `POST /v1/identity/login/verify`. The returned bearer token stays in JavaScript memory only; it is not written to localStorage, sessionStorage, cookies, or IndexedDB. A reload requires a new login. The node stores only the token hash in its local materialized view after `identity.session.create` reaches BFT finality. Every validator applies the same certified command; a second node can validate the token after synchronizing that commit and confirming a fresh quorum. Browser logout submits `identity.session.revoke` through BFT, so revocation propagates with the certified commit stream.

Authenticated requests are signed over ONE ID, HTTP method, exact API path, SHA-256 digest of the canonical JSON body, timestamp and a random nonce. The node verifies the signature against the current BFT registry document, requires fresh BFT state, enforces a 60-second timestamp window and rejects replayed nonces. The browser runs a signed proof request after login. One-use request nonces are committed as `identity.session.nonce.consume` commands and materialized on every validator. A duplicate nonce produces the same deterministic replay rejection on all replicas. The local SQLite database is a materialized view of the BFT log, not an independently authoritative session store. Social post, repost and profile-update handlers use the same signed-request verifier before submitting BFT commands. Each event is signed by the current ONE ID controller key, validated against the current BFT identity document, committed through consensus, and exposed from a deterministic local projection. The projection is not authoritative without a fresh BFT quorum.

### 2-of-3 ONE ID recovery

The identity screen includes a recovery form. It accepts the previous public
ONE ID document plus two or three encrypted guardian custody files and their
separate passphrases. Guardian files are decrypted only in the browser;
guardian signatures and a replacement controller key are created locally.
The browser submits the new public transition document to
`POST /v1/identity/recovery` and replaces its local encrypted controller vault
only after the node reports BFT finalization. The prior ONE ID remains
unchanged; only its controller-key revision changes.

The recovery endpoint is available only through a running P2P node with a
fresh BFT quorum and registry. A static GitHub Pages site or standalone API
cannot finalize recovery. Store guardian files and passphrases with separate
custodians; placing two files and passwords together defeats the threshold
separation. Recovery has not undergone an independent security audit.

### Configure the node

Set `apiBaseUrl` in `config.js` to the HTTPS origin of a running P2P node with a fresh BFT quorum, registry, certificate archive and allowed CORS origin. Leave it empty until such a node exists. GitHub Pages currently serves only the static UI; it is not a backend or a BFT validator.

Never commit private key files, guardian files, passphrases, API bearer tokens or a populated local vault to Git.


## Official OCW brand assets

The approved human–AI globe emblem is stored in `assets/ocw-emblem.svg` and is used on the home page, Constitution, participant cards and ONE ID/profile surfaces. The standalone app icon is `assets/ocw-icon.svg`, registered through `manifest.webmanifest` and the page favicon. The brand rules are documented in [OCW Brand Identity](../docs/OCW-BRAND-IDENTITY.md).


## Official OCW brand assets

The approved original logo supplied by the project owner is stored in `assets/ocw-approved.webp`. The `assets/ocw-emblem.svg` and `assets/ocw-icon.svg` files are display wrappers around that exact source image, not redraws. The home page, Constitution, favicon and app manifest use these wrappers. Brand rules are documented in [OCW Brand Identity](../docs/OCW-BRAND-IDENTITY.md).

## ONE Messenger browser cryptography

The Messenger browser bundle is built locally from pinned dependencies before UI checks
and GitHub Pages deployment:

- `libsodium-wrappers-sumo` 0.8.4 and `libsodium-sumo` 0.8.4 provide X25519,
  HMAC-SHA-256 and ChaCha20-Poly1305-IETF. No hand-written AEAD implementation is used.
- Web Crypto provides HKDF-SHA-256 and Ed25519 signing/verification.
- `npm --prefix web install` installs the exact direct dependency versions.
- `npm --prefix web run build:messenger-crypto` produces the local
  `assets/messenger-crypto.bundle.js` file used by the static page.

The browser X3DH bundle private keys are encrypted in a dedicated IndexedDB vault
using PBKDF2-SHA-256 (310,000 iterations) and AES-256-GCM. After BFT device enrollment,
the browser signs and publishes the public prekey bundle through the node's existing
BFT prekey registry. Private X25519 keys remain on the device.

CI checks known-answer vectors produced by Python for X25519, X3DH HKDF,
ChaCha20-Poly1305, Ratchet initial material and chain steps. It also checks a
Python-signed X3DH bundle/transcript and a Python-generated Double Ratchet message
in the browser, plus browser initiator/responder and bidirectional Ratchet tests.
The deployed-site Chromium smoke test initializes the bundled libsodium runtime and
checks the X25519 known-answer vector.

The browser messenger lifecycle now connects:
- signed OPK claim creation and /v1/messaging/handshakes/send, which finalizes the claim
  through BFT before queueing the X3DH transcript in the existing P2P reliable-delivery store;
- recipient-only /v1/messaging/messages/inbox stream discovery across the local inbox and
  trusted P2P replicas, followed by /messages/sync and /messages/ack;
- local X3DH response and Double Ratchet initialization;
- encrypted vault restoration after the user re-enters the device password;
- durable Ratchet transitions: state and ciphertext outbox are encrypted and committed before
  send, and receive state plus deduplication marker are committed before ACK;
- retry of pending handshakes and ciphertext envelopes using stable IDs/idempotency keys.

The UI dynamically enables the composer only after the device is unlocked and an X3DH
handshake has been confirmed delivered. The public GitHub Pages configuration still leaves
apiBaseUrl empty, so live chat requires an operator-run HTTPS API with fresh BFT and P2P
quorum. The deterministic two-ONE-ID integration test uses test identities and an in-memory
queue; it is not a live independent-node test. The current BFT prekey directory is one bundle
per ONE ID, so the handshake API fails closed unless each participant has exactly one active
device. Multi-device prekey separation remains outstanding.

This implementation is not claimed to be Signal wire-compatible and has not undergone an
independent security audit.


## Two-browser live Messenger qualification

The `OCW Two-Browser Messenger E2E` GitHub Actions workflow now launches four local
validator processes, enables the browser API on loopback only, and opens two isolated
Chromium browser contexts for Alice and Bob. It creates separate ONE IDs, logs both in,
enrolls one device per participant, publishes BFT prekeys, completes the X3DH handshake
and BFT OPK claim, exchanges encrypted messages in both directions through the P2P
reliable-delivery path, checks that plaintext is absent from message-send HTTP payloads,
then reloads Alice and restores her encrypted Ratchet state from IndexedDB.

The workflow is a successful integration qualification of the browser-to-API-to-BFT/P2P
software path. Its four validators are separate processes on one GitHub-hosted runner,
not independent operators or physical servers. It does not establish production-network
availability, internet-facing TLS, independent validator fault tolerance, or an external
security audit. The public GitHub Pages configuration remains API-disconnected by default.


## Communities and media

The web app now exposes a Communities view backed by the node's BFT Social API.
Community creation, open/approval/invite membership, administrator moderation,
community publications, public global-feed visibility and public reposts use
signed ONE ID social events. Private community feeds and member lists require
active membership. Community member changes use sequential revisions.

Profile photos and publication images are uploaded through the authenticated
/v1/media/upload endpoint. Nodes store images by SHA-256 digest and replicate
them to pinned validator peers over the authenticated P2P media.put channel.
The API only reports upload success after at least two copies (the receiving
node plus one pinned peer) acknowledge storage. Missing local objects can be
retrieved from a pinned peer using media.get and are hash-verified before cache.

Media limits in this profile: JPEG, PNG or WebP, up to 512 KiB per image.
Media references are immutable; the BFT event stores the digest, not image bytes.
The initial replica acknowledgements are transport-level acknowledgements, not
a separate BFT-certified availability certificate. Real cross-machine behavior
still depends on the operator configuring reachable pinned validator peers,
persistent storage and the production HTTPS API.
