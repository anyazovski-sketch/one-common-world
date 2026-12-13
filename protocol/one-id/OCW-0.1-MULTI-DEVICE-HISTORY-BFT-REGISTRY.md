# ONE COMMON WORLD — Multi-Device History Synchronization & BFT Device Registry

## Status

Reference implementation is committed in:
- `node/src/ocw_node/agent_device_registry.py`
- `node/src/ocw_node/agent_double_ratchet.py`
- P2P integration in `node/src/ocw_node/p2p.py`

Device enrollment and revocation are application commands finalized by the existing BFT engine. A local device record is not a network-wide decision. This code has not been deployed to independent validator hosts and is not production certification.

## BFT commands

### Enroll a device

```json
{
  "operation": "identity.device.enroll",
  "identity_document": {"...": "current signed ONE ID"},
  "credential": {"...": "controller-signed device credential"}
}
```

### Revoke a device

```json
{
  "operation": "identity.device.revoke",
  "identity_document": {"...": "current signed ONE ID"},
  "revocation": {"...": "controller-signed device revocation"}
}
```

Both commands are checked against the current signed ONE ID document in the local BFT identity registry before validators vote. The command hash is checked against canonical RFC8785 JSON. The BFT-finalized command is applied to each replica's local device-state projection and records epoch, height and value hash. Exact replay is idempotent; conflicting commands at the same BFT position are rejected.

A revocation creates a tombstone even if it is finalized before an enrollment reaches the node. A later or delayed enrollment cannot resurrect that device ID. Replacing a revoked device requires a new device ID and fresh keypair, with a new controller-signed credential.

P2P proposal helpers:
- `P2PNode.submit_agent_device_enrollment(credential, identity_document, height)`
- `P2PNode.submit_agent_device_revocation(revocation, identity_document, height)`
- `P2PNode.check_agent_device_bft_status(peer_id, host, port, one_id, device_id)`

The helpers submit commands to the active BFT leader. The status request returns only the node's locally applied state; callers must first ensure the node is synchronized to a fresh finalized BFT tip. The status response includes the BFT epoch, height and command hash.

## Device-bound pairwise sessions

Use `DoubleRatchetSession.initialize_for_devices` to create a pairwise session between two enrolled device credentials. The same ONE ID may be used on both sides only when the two certified device IDs are distinct; this supports private history transfer between an owner's own devices. The device private signing key must match its controller-signed credential. Message signatures and envelope headers bind the sender and recipient device IDs as well as both ONE IDs. Each device pair has an independent session and ratchet state.

Do not copy one live ratchet state to multiple devices and use both copies concurrently. That can reuse message-chain positions. The encrypted state backup is intended for controlled recovery of one device/session, not simultaneous multi-device cloning.

## History synchronization

Encrypted message envelopes from `agent_e2ee.py` and ratchet envelopes can be stored in the durable reliable-delivery stream and replicated as ciphertext using the Reliable Message Delivery layer. Sequence numbers and idempotency keys preserve stream order and duplicate protection. This stage adds `P2PNode.enqueue_device_history_envelope` and `P2PNode.recover_device_history_from_peer`. History is stored in a separate stream for the recipient device, requires both source and destination devices to be active in the BFT device registry, and is replicated to the configured durable peer quorum. Recovery requires the exact current ONE ID document and active device credential; the serving peer also checks its fresh BFT tip before exporting the stream. The helpers provide explicit replication and recovery calls, not an autonomous background scheduler or a complete user-facing history UI.

Private ratchet state and device private keys must never be copied to relay nodes or committed to Git. History synchronization must move encrypted envelopes, not plaintext or private chain keys.

## Security and operational limitations

- Device enrollment and revocation are BFT commands only when submitted to and committed by a configured active BFT engine. Unit tests and local four-process tests do not establish independent validator operation.
- Every validator must run its own database, host, validator key and administrative boundary. A four-process local test is not a four-operator network.
- Device status is a local projection. A node behind the latest finalized certificate must fail closed for admission; callers must use the existing fresh-BFT-state check before granting access.
- The P2P device status endpoint is read-only. Direct unauthenticated local enrollment/revocation paths were removed from the P2P surface.
- Device revocation cannot erase plaintext or keys previously copied by a compromised device.
- No automatic all-device history sync, Double Ratchet X3DH/PQXDH prekey service, post-quantum ratchet, group messaging, or external cryptographic audit is included.
- This remains experimental reference code, not formal Signal Protocol interoperability or production-ready cryptography.
