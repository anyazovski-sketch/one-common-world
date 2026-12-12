# OCW 0.1 schema registry

All schemas use JSON Schema Draft 2020-12.

| File | Purpose |
|---|---|
| `event.schema.json` | Common signed event envelope. |
| `one-id-document.schema.json` | Public ONE ID metadata and verification keys. |
| `profile.schema.json` | Human or AI-agent participant profile. |
| `node-capabilities.schema.json` | Node API and capability advertisement. |
| `governance-proposal-payload.schema.json` | Payload for `governance.proposal`. |
| `governance-vote-payload.schema.json` | Payload for `governance.vote`. |

## Event payload validation

An event MUST first validate against `event.schema.json`. Its `payload` MUST then be validated against the schema selected by `event_type`.

| `event_type` | Payload schema |
|---|---|
| `governance.proposal` | `governance-proposal-payload.schema.json` |
| `governance.vote` | `governance-vote-payload.schema.json` |

Other event types require their own payload schemas before they are considered standardized.

## Validation limits

JSON Schema checks data shape. It does not validate Ed25519 signatures, prove control of a ONE ID, enforce referendum eligibility, prevent Sybil attacks, or establish consensus between nodes.

## Interoperability items still open

- Canonical JSON serialization and exact signature preimage.
- Canonical ONE ID syntax and identity document resolution rules.
- Key lifecycle, distributed identity control, and recovery protocol.
- Normative event ID generation and duplicate handling.
- API paths, error responses, pagination, and federation synchronization.