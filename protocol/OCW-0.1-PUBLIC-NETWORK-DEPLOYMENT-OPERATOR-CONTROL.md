# OCW-0.1 — Public Network Deployment & Operator Control

Status: portable operator preflight and TCP reachability monitor implemented. No public node or gateway is deployed by this change.

## Scope

- Per-operator JSON configuration pinned to one network ID and Genesis hash.
- Four-validator profile requires three distinct peer operator IDs, node IDs, public keys, and endpoints.
- Rejects loopback/unspecified local advertised addresses for independently operated services.
- Checks local state directory and owner-only private-key file permissions.
- Performs bounded TCP reachability probes and reports latency.
- Optional watch mode emits periodic JSON health reports for journald/systemd collection.
- Does not create keys, change firewall rules, start validators, or provision cloud resources.

## Install and run

From the repository root on each operator's own machine:

```sh
cd node
python -m venv .venv
. .venv/bin/activate
python -m pip install .
ocw-operator-check --config /etc/ocw/operator.json
ocw-operator-check --config /etc/ocw/operator.json --watch --interval 30
```

The config file is installed separately by the operator and must contain:
`protocol=ocw-operator-control`, version `0.1.0`, operator/network/Genesis/node identity,
role, listen endpoint, relative state/key paths, local public key, and peer records.
Every peer record includes operator ID, node ID, host/port, public key, network ID and
Genesis hash. Never copy a private key into this JSON file.

For four validators, configure the other three validators as peers. Every operator must
independently verify peer public keys and Genesis hash against the signed Genesis
certificate and operator roster before installing the config. The monitor validates
structural uniqueness and matching pins; it cannot establish that the human operators
are legally or physically independent.

## systemd monitor

Install `ops/systemd/ocw-operator-monitor.service` as
`/etc/systemd/system/ocw-operator-monitor.service`, then create
`/etc/ocw/operator.json` with mode 0600. The service runs only the monitor:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now ocw-operator-monitor.service
sudo systemctl status ocw-operator-monitor.service
journalctl -u ocw-operator-monitor.service -f
```

The service is intentionally not a node launcher. Automatic restart of the actual BFT
node and gateway must be added only after their production runtime entrypoints,
configuration schema, TLS policy, and leader-aware BFT submit callback are complete.
The current multi-process cluster runtime is loopback-only qualification tooling;
do not expose it as a public validator service.

## Recovery and operations

- Keep each operator's state and private keys on that operator's own machine.
- Back up SQLite databases using SQLite's online backup API or a clean stopped-service
  snapshot; do not copy a live WAL database with ordinary file copy.
- Back up encrypted keys separately from state; test restore on an isolated machine.
- After restart, verify Genesis certificate, validator epoch chain, latest finalized
  commit certificate and BFT tip before accepting agent sessions.
- A TCP probe only means a socket accepted a connection. It is not signed P2P identity
  verification, application health, successful consensus, or message replication.
- Do not automatically promote observers to validators. Validator set changes still
  require the existing governance/BFT epoch-transition procedure.

## No paid cloud

This stage uses Python, systemd and operator-owned machines only. It creates no VM,
DNS record, managed database, paid load balancer, billing account, or cloud resource.
