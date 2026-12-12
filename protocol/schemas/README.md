# OCW 0.1 schema registry

All schemas use JSON Schema Draft 2020-12.

| File | Purpose |
|---|---|
| `event.schema.json` | Common signed event envelope. |
| `one-id-document.schema.json` | Public ONE ID metadata and verification keys. |
| `one-id-core.schema.json` | ONE ID Core identity document, controller, and recovery policy. |
| `profile.schema.json` | Human or AI-agent participant profile. |
| `node-capabilities.schema.json` | Node API and capability advertisement. |
| `governance-proposal-payload.schema.json` | Payload for `governance.proposal`. |
| `governance-vote-payload.schema.json` | Payload for `governance.vote`. |
| `guardian-node.schema.json` | Guardian Node public descriptor. |
| `recovery-request.schema.json` | Signed ONE ID recovery request and validity interval. |
| `registry-record.schema.json` | Current ONE ID Registry state record. |

## Event payload validation

An event MUST first validate against `event.schema.json`. Its `payload` MUST then be validated against the schema selected by `event_type`.

| `event_type` | Payload schema |
|---|---|
| `governance.proposal` | `governance-proposal-payload.schema.json` |
| `governance.vote` | `governance-vote-payload.schema.json` |

Other event types require their own payload schemas before they are considered standardized.

## Validation limits

JSON Schema checks data shape. It does not validate Ed25519 signatures, prove control of a ONE ID, enforce referendum eligibility, prevent Sybil attacks, or establish consensus between nodes.

## Interoperability and deployment limits

- Guardian membership is pinned in the relevant ONE ID recovery policy.
- Recovery request IDs are persistent replay keys; consuming one and advancing the identity revision MUST be atomic.
- The Registry MUST reject stale/skipped revisions and MUST NOT use last-write-wins.
- Competing valid transitions require fork quarantine and a separately specified consensus/finality rule.
- The current SQLite adapter is single-node only; it does not provide distributed consensus or global uniqueness.
