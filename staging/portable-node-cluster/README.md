# ONE COMMON WORLD — Portable Node Cluster Preparation

This package provides a low-resource qualification environment and a strict configuration preflight for the OCW node code. It targets an AMD x86-64 laptop with 8 GB RAM.

## Scope and safety boundary

The repository already contains `UnifiedNodeBootstrap`, the fail-closed synchronization/admission coordinator for a joining node. This package adds a portable cluster manifest validator and CLI entrypoint. It does **not** yet instantiate four live BFT validator processes: production node construction requires a fully wired Registry, Rules Engine, Census, Governance, Treasury, epoch history, TLS, pinned peers, trusted genesis and external signing/key custody providers.

Do not mistake four containers or four local processes for four independent operators. A single laptop is a deterministic protocol test environment only.

## Laptop resource budget

- Target: AMD x86-64, 8 GB RAM.
- Qualification container limit: 3 GB RAM and 2 CPU cores.
- Remaining memory is reserved for Ubuntu, Docker and the desktop.
- Close memory-heavy applications during the full test suite.
- A 64-bit OS and hardware virtualization support are recommended.

## Prerequisites

- Ubuntu 24.04 LTS (recommended) or another supported 64-bit Linux distribution.
- Docker Engine and Docker Compose v2.
- Git.

No Google Cloud account, billing account, bank card, HSM or cloud resources are required.

## Run the existing node qualification suite

From the repository root:

```bash
docker compose -f staging/portable-node-cluster/compose.yaml --profile qualification build
docker compose -f staging/portable-node-cluster/compose.yaml --profile qualification run --rm ocw-qualification
```

The container installs the node package and test dependencies from `node/pyproject.toml`, then runs `node/tests`. It uses a read-only root filesystem, bounded temporary storage, no added Linux capabilities, and explicit CPU/memory/PID limits.

## Validate a four-validator manifest

The example at `staging/portable-node-cluster/cluster.example.json` is deliberately a template: its public keys and derived node IDs must be replaced with four independently generated test identities before it can validate. Never copy a private key between validators and never commit private keys.

After installing the node package in a local virtual environment:

```bash
python -m pip install -e "./node[test]"
ocw-node validate-config staging/portable-node-cluster/cluster.example.json
```

The preflight checks:
- exactly four validator entries;
- Ed25519 public-key encoding and node-ID binding;
- unique validator IDs, node IDs, public keys, ports, state directories and key-file paths;
- loopback-only bind addresses for laptop qualification;
- paths remain inside the configured cluster directory.

The command does not create keys, read private-key files, open ports, or start nodes. A successful result means only that the manifest passed structural preflight.

## Four live-validator implementation gates

Before Compose may start four actual validator processes, the runtime still needs:
1. A single supported constructor/factory that wires the existing P2P, BFT, epoch, Governance, Census, Rules, Decision and Treasury components in the documented recovery-safe order.
2. A trusted genesis configuration and historical epoch resolver, pinned independently by the operator.
3. Four separate Ed25519 test keys (and later external signer/HSM adapters), with no shared private-key material.
4. Four isolated persistent state volumes and independent SQLite databases.
5. Authenticated peer pins, peer addresses, TLS configuration and a safe loopback-only local profile.
6. A startup gate that runs the existing recovery/bootstrap checks before enabling BFT signing.
7. Process health checks that do not confuse process liveness with BFT quorum.
8. End-to-end four-process tests for 3/1 and 2/2 partitions, restart/rejoin, epoch rotation and state-root convergence.
9. Memory profiling under the 8 GB host budget.

## Security

- Never commit private keys, API tokens, cloud credentials or real validator secrets.
- Local test keys must be disposable and explicitly test-only.
- Do not expose P2P ports to the public internet during initial laptop testing.
- Do not store real ONE balances or treat the laptop cluster as production.
- A single host cannot prove independent validator operators or failure domains.

## Current status

- Resource-limited qualification image and CI workflow: prepared.
- Strict four-validator manifest preflight and CLI: implemented; CI verification pending.
- Unified fail-closed bootstrap coordinator: exists in the node library; wiring a complete deployable runtime remains pending.
- Full test execution on the user's laptop: pending access to the computer.
- Four live BFT validator processes: not yet implemented.
- Production deployment: not performed.
