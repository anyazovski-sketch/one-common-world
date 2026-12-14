# ONE COMMON WORLD — Portable Four-Process Validator Runtime

This package provides a laptop qualification environment for an AMD x86-64 machine with 8 GB RAM. It includes a real four-process runtime using the repository's existing authenticated P2P transport, PBFT-style BFT state machine, Ed25519 signatures, and SQLite persistence.

## What this runtime does

- Starts four separate operating-system processes, each listening on its own loopback TCP port.
- Generates four distinct Ed25519 private keys; files are created locally with mode 0600 and are never committed.
- Gives each validator its own BFT database, P2P replay database, and ONE ID registry database.
- Pins the four validator public keys and uses the existing signed OCW P2P envelopes.
- Uses the existing BFTStateMachine with f=1 and quorum=3 of 4.
- Includes a signed demo ONE ID genesis command that is proposed through the elected BFT leader and applied by each validator only after BFT commit.

This is a local qualification network. Four processes on one computer are not four independent validator operators or failure domains. The harness is not a production bootstrap for the full Governance/Treasury stack.

## Prerequisites

- Ubuntu 24.04 LTS (recommended), 64-bit AMD64.
- Python 3.12 recommended (the package supports Python >=3.10).
- Git.
- No Google Cloud account, billing account, bank card, Docker, or paid resources are required for direct process execution.

## Install

From the repository root:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e "./node[test]"
```

## Create the local cluster

Choose an empty directory outside the Git repository so private keys cannot be committed accidentally:

```bash
ocw-cluster init --directory "$HOME/ocw-local-cluster"
```

The command creates `cluster.json`, four unique private keys under `keys/`, and an empty `data/` directory. It refuses to overwrite a non-empty target directory. Keep the whole directory private and make a backup only to encrypted storage.

## Start four validator processes

Open four terminal tabs. In each, activate the virtual environment and run one command (use the same manifest path):

```bash
ocw-cluster run-validator --manifest "$HOME/ocw-local-cluster/cluster.json" --validator-id NODE_ID_0
ocw-cluster run-validator --manifest "$HOME/ocw-local-cluster/cluster.json" --validator-id NODE_ID_1
ocw-cluster run-validator --manifest "$HOME/ocw-local-cluster/cluster.json" --validator-id NODE_ID_2
ocw-cluster run-validator --manifest "$HOME/ocw-local-cluster/cluster.json" --validator-id NODE_ID_3
```

Replace each `NODE_ID_n` with the corresponding `node_id` value from `cluster.json`. Each process prints a JSON `validator_started` record with its port, epoch and quorum size. List node IDs with:

```python
python -c 'import json, pathlib; d=json.loads(pathlib.Path.home().joinpath("ocw-local-cluster/cluster.json").read_text()); print("\\n".join(n["node_id"] for n in d["nodes"]))'
```

Stop a validator with Ctrl+C. The P2P listener is bound only to 127.0.0.1.

## Connect the browser Messenger to the local BFT/P2P cluster

The four-process runner can optionally expose the real node browser API from one validator.
The API is bound to loopback only; it uses that validator's BFT identity/session registries,
BFT prekey/device registries, and the existing P2P reliable-delivery store. It does not start
a separate chat database or create a public endpoint.

Start validators 1, 2 and 3 as shown above. Start validator 0 with the browser API enabled:

```bash
ocw-cluster run-validator --manifest "$HOME/ocw-local-cluster/cluster.json" \
  --validator-id NODE_ID_0 --api-host 127.0.0.1 --api-port 18769 \
  --allow-origin http://127.0.0.1:8000 --api-refresh-interval 2
```

Use the actual first node ID from `cluster.json`. The API is plain HTTP only on loopback
for this local qualification profile; it is not suitable for internet exposure. CORS permits
only the exact local browser origin above.

In a fifth terminal, submit the local Genesis and demo identity transaction:

```bash
ocw-cluster propose-demo --manifest "$HOME/ocw-local-cluster/cluster.json"
```

Wait until `http://127.0.0.1:18769/v1/network/status` reports
`"state": "quorum_verified"` and at least three matching validators.

Build the browser cryptography bundle and configure the local API address:

```bash
npm install --prefix web
npm --prefix web run build:messenger-crypto
cp web/config.local.example.js web/config.js
python -m http.server 8000 --directory web
```

Open `http://127.0.0.1:8000` on the same computer. Use two separate browser profiles
(or one regular and one private window) to create two independent test ONE IDs, enroll one
device for each, and test a private conversation. Keep the four validator terminals running.
The local test identities and keys are disposable; do not use real funds or production secrets.
After testing, stop the processes and restore the public-safe browser config with:

```bash
git checkout -- web/config.js
```

The browser can only connect while the local API, all required validators, and the local
static web server are running. The local cluster remains four processes on one computer, not
four independent operators or production infrastructure.

## Submit a real BFT demo transaction

With all four processes running, open a fifth terminal:

```bash
ocw-cluster propose-demo --manifest "$HOME/ocw-local-cluster/cluster.json"
```

This creates a signed test-only ONE ID genesis document and submits `identity.genesis` through the active BFT leader. The transaction should be finalized by a 3-of-4 quorum and independently applied to each validator's registry.

Verify that all four databases contain the same ONE ID:

```bash
python - <<'PY'
import json, pathlib, sqlite3
root = pathlib.Path.home() / "ocw-local-cluster"
manifest = json.loads((root / "cluster.json").read_text())
for node in manifest["nodes"]:
    db = root / manifest["data_root"] / node["state_dir"] / "registry.sqlite3"
    with sqlite3.connect(db) as conn:
        rows = conn.execute("SELECT one_id, revision FROM identities").fetchall()
    print(node["validator_id"], rows)
PY
```

## Run tests

From repository root:

```bash
pytest node/tests -q
```

The multi-process integration test launches four actual subprocesses, submits a signed identity genesis through P2P/BFT, and verifies that all four independent registry databases converge.

## Security and scope boundaries

- Keys generated by `ocw-cluster init` are disposable local qualification keys, not production keys.
- Private keys are unencrypted PKCS#8 PEM files protected by filesystem mode 0600. Use only on a trusted, single-user test machine; do not reuse for real assets.
- Never commit `cluster.json`, the `keys/` directory, or `data/` into Git.
- The P2P listener is loopback-only; do not expose these ports to the public internet.
- This runtime exercises P2P + BFT + registry finality. It does not configure the complete production Governance, Census, Rules Engine, Treasury, reward bridge, HSM/KMS, TLS, or verified epoch transition trust chain.
- A single laptop cannot establish real validator independence. Later, the four processes should be distributed across separately administered machines for operational testing.
- Four local processes use more memory than the 3 GB qualification-test container. On an 8 GB laptop, close memory-heavy applications and start the nodes one at a time. If the machine becomes unstable, stop the test rather than increasing swap blindly.

## Current status

- Four-process P2P/BFT runtime: implemented and exercised by CI.
- Optional loopback browser API: implemented; CI verifies CORS and fresh 3-of-4 BFT status.
- Four separate keys and independent SQLite databases: implemented and exercised by CI.
- End-to-end BFT demo transaction and registry convergence: exercised by CI.
- Physical laptop run and live two-browser ONE ID conversation: pending access to the computer.
- Multi-host validator independence and production deployment: not performed.
