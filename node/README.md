# Node

Reference node implementation area. The initial stage will define the HTTP API, peer discovery, event validation, replication, storage, and node capability reporting.
## Automated tests

GitHub Actions runs the Python test suite for changes under `node/`,
`protocol/schemas/`, and `tests/vectors/`.

## ONE ID Core

The identity module is in `src/ocw_node/one_id.py`. It supports:

- `create_one_id(...)` — create a stable random ONE ID and its initial signed document.
- `verify_one_id(document)` — validate a document's self-signature and basic structure.
- `rotate_controller_key(previous, old_private_key, new_private_key)` — rotate the controller key while preserving the identifier.
- `verify_one_id_transition(previous, current)` — independently verify the adjacent revision and its old-key or guardian authorization proof.
- `create_recovery_approvals(...)` and `recover_one_id(...)` — threshold-based key recovery.
- `encrypt_private_key(...)` and `decrypt_private_key(...)` — password-encrypted PKCS#8 private-key serialization.

See `../protocol/one-id/OCW-0.1-ONE-ID-CORE.md` for the protocol baseline and security limitations.
