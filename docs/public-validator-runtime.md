# OCW Public Validator Runtime

The dedicated `ocw-public-node` launcher is the public P2P/BFT runtime entrypoint.
It is separate from the four-process loopback qualification harness.

## What it loads before opening a port

1. A strict JSON operator configuration.
2. The signed Genesis Trust manifest, verified against an Ed25519 public key
   provisioned out-of-band (never downloaded from a peer).
3. The unanimous initial-validator Genesis ceremony certificate and the operator's
   independently pinned ceremony digest.
4. The local Ed25519 validator key and exact validator public-key roster.
5. A mutual-TLS certificate, private key and CA bundle.
6. A dedicated persistent state directory for BFT, P2P replay protection, ONE ID
   registry, guardian and Genesis-finalization SQLite databases.

The launcher cross-checks the Genesis network ID, Genesis hash, validator-set hash,
Ruleset hash (through exact Genesis-object equality), ceremony digest and every
validator public key before starting the listener. It requires at least three
separately identified peer operators for the current four-validator profile.

## Install

From the repository root:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e ./node
ocw-public-node --config /etc/ocw/node.json --check-only
ocw-public-node --config /etc/ocw/node.json
```

The validator private key and TLS private key must be owner-only files (0600 or
stricter). The validator key may be PEM-encrypted; supply its passphrase through
`OCW_VALIDATOR_KEY_PASSPHRASE` using the operator's secret manager, not a command
line argument or committed file.

## Operator configuration

Start from `protocol/examples/public-validator-runtime.example.json`. Replace
every placeholder with real operator-approved values. The example is not a
deployable network configuration. Never commit real private keys, live TLS
material, or a production state path into Git.

- `genesis_trust_authority_public_key` is the canonical unpadded base64url
  Ed25519 public key pinned out-of-band.
- `expected_ceremony_digest` is independently pinned and must match the
  unanimous ceremony certificate.
- The local validator public key and `node_id` must match the private key.
- Every peer has a distinct operator ID, validator ID, endpoint and public key.
- The TLS certificate must contain the advertised DNS name in its SAN. Every
  peer must trust the configured CA and present a certificate issued by it.
- `state_dir` must be a dedicated absolute path on persistent storage, outside
  the source tree, with mode 0700. Do not point it at an ephemeral container layer.

## TLS

The P2P listener uses mutual TLS 1.2 or newer. It requires a client certificate
issued by the configured CA. Outbound connections validate the CA chain and the
peer hostname/SAN. After TLS, OCW still verifies the signed P2P envelope against
the operator-pinned Ed25519 peer key; TLS identity does not replace OCW identity.

For a real network, each operator should provision a separate certificate and
private key through an independently controlled CA process. Do not share one
validator's TLS private key with other operators.

## Persistent state and recovery

The launcher stores the following under `state_dir`:

- `bft.sqlite3`
- `p2p.sqlite3` and its subsystem databases
- `registry.sqlite3`
- `guardian.sqlite3`
- `genesis-finalization.sqlite3`

Back up with a SQLite-aware online backup or a clean shutdown and snapshot. Do
not copy a live SQLite database with ordinary file-copy while WAL writes may be
active. Test restore before joining any real network. Persistent storage must
survive process restart and redeploy; ephemeral Render storage is not acceptable.

## Quarantine and current scope

This launcher intentionally constructs `P2PNode(require_bootstrap=True)`.
The node can establish authenticated P2P/TLS connections and participate in
initial Genesis finalization, but application admission remains quarantined until
the full Unified Node Bootstrap verifies validator epochs, checkpoints, Registry,
Rules Engine history, Census, Governance, finality, multi-source state and Treasury
replica attestations.

This implementation does **not** silently mark the node as admitted, does not
expose the browser HTTP API, and does not claim that a public OCW network is live.
The production Governance/Treasury stack, verified catch-up, operator independence
evidence and deployment-grade monitoring still need their own integration and
multi-host qualification.

## Render notes

A Render deployment must use a persistent disk mounted at the configured
`state_dir`, a dedicated service per independently operated validator, and
public TCP reachability for the P2P port. A single Render service or one shared
disk cannot represent four independent validator operators. The current free
Render tier does not provide persistent disks, so it is unsuitable for a durable
validator. Do not add a Render Blueprint until a persistent paid disk or
operator-owned durable host is available and the full bootstrap gates pass.
