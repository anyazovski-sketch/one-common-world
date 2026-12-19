# Protocol

Normative protocol definitions, wire formats, and machine-readable schemas for OCW.

- `schemas/` contains JSON Schema definitions.
- Changes to protocol behavior MUST be documented and versioned.
- Canonical JSON serialization and signature preimages are specified in the relevant versioned protocol documents.

## ONE ID

- Core identity and key lifecycle: `one-id/OCW-0.1-ONE-ID-CORE.md`.
- Distributed Guardian Nodes, Registry, and Recovery Protocol: `one-id/OCW-0.1-DISTRIBUTED-INFRASTRUCTURE.md`.
- Core identity schema: `schemas/one-id-core.schema.json`.
- Guardian descriptor, recovery request, and registry record schemas: `schemas/guardian-node.schema.json`, `schemas/recovery-request.schema.json`, and `schemas/registry-record.schema.json`.

The distributed infrastructure document is a proposed 0.1 implementation baseline. The SQLite registry is a local reference adapter, not network-wide consensus.

## Mobile-first device-equal architecture

- Normative architectural direction: `OCW-0.1-MOBILE-FIRST-DEVICE-EQUAL-ARCHITECTURE.md`.
- Phones and tablets are first-class devices for participant identity, signed participation, synchronization, messaging, and opt-in node services.
- Device type does not determine participant rights or validator trust. Mobile validator operation is conditional on durable safety guarantees and qualification tests.
- Native Android/iOS runtimes, mobile relay/storage, and mobile validator qualification are staged implementation work, not claims of existing production capability.
