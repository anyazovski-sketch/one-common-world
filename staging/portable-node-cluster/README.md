# ONE COMMON WORLD — Portable Node Cluster Preparation

This package is the first computer-ready, low-resource qualification environment for the OCW Python node code. It is designed for a laptop with 8 GB RAM and an AMD x86-64 processor.

## Important scope boundary

This is **not yet a running four-validator BFT network**. The repository currently contains consensus and recovery components and deterministic multi-node integration tests, but it does not yet expose a single supported production node bootstrap/CLI that can safely instantiate four independent runtime nodes from a portable configuration. Starting four generic containers and calling them validators would be misleading.

This package therefore provides a reproducible, resource-limited container image for running the existing node qualification suite on the laptop. The next implementation gate is a real node bootstrap entrypoint and four distinct validator configurations, private state directories, keys, peer identities, and genesis trust configuration. Only after that exists should Compose start four validator processes.

## Laptop resource budget

- Target: AMD x86-64, 8 GB RAM.
- Container memory limit: 3 GB for the qualification runner.
- CPU limit: 2 cores.
- Remaining memory is reserved for Ubuntu, Docker, and the desktop.
- Keep other memory-heavy applications closed during the full test suite.
- A 64-bit OS and hardware virtualization support are recommended.

## Prerequisites

- Ubuntu 24.04 LTS (recommended) or another supported 64-bit Linux distribution.
- Docker Engine and the Docker Compose v2 plugin.
- Git.

No Google Cloud account, billing account, bank card, HSM, or cloud resources are required for this local qualification workflow.

## Run on the laptop

From the repository root:

```bash
docker compose -f staging/portable-node-cluster/compose.yaml --profile qualification build
docker compose -f staging/portable-node-cluster/compose.yaml --profile qualification run --rm ocw-qualification
```

The container installs the node package and test dependencies from `node/pyproject.toml`, then runs the complete `node/tests` suite. It has a read-only root filesystem, a bounded temporary filesystem, no added Linux capabilities, and explicit CPU/memory/PID limits.

To remove the built image after testing:

```bash
docker image rm ocw-portable-qualification:local
```

## Four-validator implementation gates

Before this becomes a genuine four-node cluster, implement and test all of the following:

1. A supported `ocw-node` runtime entrypoint and validated configuration schema.
2. Four separate node identities and Ed25519 signing keys; never copy one validator private key to another node.
3. Four isolated persistent state volumes and independent SQLite/database files.
4. A trusted genesis validator set and deterministic initial epoch configuration.
5. Explicit peer addresses and authenticated peer identity binding.
6. A startup readiness gate that refuses to sign before genesis, key, epoch, and recovery checks pass.
7. Compose health checks and controlled start ordering without assuming that container health equals BFT quorum.
8. Fault tests for 3/1 and 2/2 partitions, restart/rejoin, epoch rotation, and state-root convergence.
9. Memory profiling under the 8 GB host budget; reduce worker concurrency or test scope if needed.

A single laptop can test process isolation and protocol behavior, but it cannot prove independent validator operators, independent failure domains, or production network resilience. For those claims, validators must eventually run on separately administered machines.

## Security

- Never commit private keys, API tokens, cloud credentials, or real validator secrets.
- Local test keys must be disposable and clearly marked as test-only.
- Do not expose P2P ports to the public internet during initial laptop testing.
- Do not use the laptop cluster as a production network or store real ONE balances there.

## Current status

- Portable resource-limited qualification image: prepared in this package.
- Full test execution on a user's laptop: pending access to the computer.
- Four live BFT validator processes: pending implementation of the supported runtime bootstrap described above.
- Production deployment: not performed.
