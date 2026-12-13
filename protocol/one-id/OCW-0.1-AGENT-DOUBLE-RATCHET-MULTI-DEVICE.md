# ONE COMMON WORLD — Double Ratchet & Multi-Device Identity Security

## Status

Reference implementation is committed in `node/src/ocw_node/agent_double_ratchet.py`. It includes a stateful DH/symmetric ratchet, encrypted session-state export/import, controller-signed device credentials, a local durable device registry, and authenticated P2P operations for device enrollment, revocation and status. This is not a production deployment or a claim of formal Signal Protocol interoperability.

## Double Ratchet

Each pairwise session is initialized from an authenticated shared secret and a unique session ID. The initial secret is expanded with HKDF-SHA256 into a root key and direction-specific chain keys. Each message advances its symmetric chain using HMAC-SHA256. Message content is encrypted with ChaCha20-Poly1305 and the canonical header is authenticated as associated data. In device-bound sessions, the complete envelope is signed by the enrolled device's Ed25519 key; the device certificate is signed by the ONE ID controller and binds that device key to the ONE ID. A compatibility initialization path can use the controller key directly, but multi-device deployments should use `initialize_for_devices`.

After an authenticated peer message, a participant may advance its DH sending ratchet. The receiver detects a new DH public key, derives a new receiving chain, generates a fresh local DH key and derives a new sending chain. This provides key evolution across messages. Skipped message keys are retained only up to a bounded configured limit (default 256) to support limited out-of-order delivery; replays are rejected.

The implementation is a protocol reference, not a formally audited or wire-compatible Signal Double Ratchet implementation. It does not yet include X3DH/PQXDH prekey bundles, asynchronous offline session establishment, post-quantum ratchets, or a full automatic background ratchet scheduler. Session initiation must supply an authenticated shared secret through an existing secure setup flow.

## Encrypted session recovery

`export_encrypted_state` encrypts the session's current root/chain keys, DH private key, counters and skipped-message keys using scrypt (N=32768, r=8, p=1) and ChaCha20-Poly1305. `restore_encrypted_state` authenticates and restores this state. The backup passphrase and private state must never be sent to relay nodes or stored in Git.

Restoring a session snapshot to a second device creates a cloned cryptographic state. Concurrently using two clones is unsafe because both may reuse chain positions. The safe multi-device model is separate device credentials and separate pairwise ratchet sessions, not copying one active ratchet state to multiple devices.

## ONE ID multi-device credentials

A device credential binds a device ID, label and Ed25519 public key to a ONE ID. The ONE ID controller signs enrollment. Device revocation is a separate controller-signed record. Nodes reject unsigned or mismatched revocation records. Device private keys remain on the device and are never transmitted during enrollment.

The local `OneIDDeviceRegistry` stores enrolled credentials and revocation tombstones durably. A signed revocation is retained even if it arrives before the enrollment record, preventing a delayed replayed enrollment from reactivating that device. P2P operations:
- `agent.device.enroll`
- `agent.device.revoke`
- `agent.device.status`

These P2P operations update each node's local registry. Network-wide revocation is not yet BFT-finalized: production admission must bind device status to a BFT registry transaction and ensure all relevant nodes have a fresh committed view before accepting the device.

## Security limitations and next requirements

- This implementation requires independent cryptographic review before production use.
- No X3DH/PQXDH prekey service or post-quantum security is implemented.
- No automatic device-to-device history transfer is implemented. Encrypted session-state backup is a user-controlled recovery mechanism; do not clone a live ratchet session concurrently.
- No BFT consensus integration for device enrollment/revocation is implemented yet.
- Revocation prevents future admission only after nodes receive and apply the signed revocation; it cannot erase plaintext or keys already copied by a compromised device.
- A device's private key compromise requires revocation and creation of a new device credential/keypair.
- Group conversations require a separate reviewed group-key protocol; do not reuse this pairwise state as a group protocol.
- Metadata, timing, stream identifiers and peer topology are not hidden.
- TLS remains required for deployed P2P links. End-to-end encryption does not replace transport security.
- No physical multi-host deployment, independent validator cluster, or external security audit is claimed.

## API

- `DoubleRatchetSession.initialize`, `encrypt`, `decrypt`, `rotate_sending_key`
- `DoubleRatchetSession.export_encrypted_state`, `restore_encrypted_state`
- `create_device_credential`, `verify_device_credential`
- `create_device_revocation`, `verify_device_revocation`
- `OneIDDeviceRegistry.enroll`, `revoke`, `is_active`
