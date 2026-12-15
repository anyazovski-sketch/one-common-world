# OCW multi-host validator qualification

This procedure is the next stage after the loopback four-process test. It is
intended to prove that separately installed OCW nodes can establish the real
P2P transport across machine boundaries. It does **not** by itself qualify
independent validator operators or authorize a production network.

## What this test proves

The new command:

```sh
ocw-public-node --config /etc/ocw/validator.json --probe-peer VALIDATOR_ID
```

performs all of the following against one configured peer:

1. Opens TCP to the peer's configured host and port.
2. Verifies the peer's TLS certificate against the locally pinned CA and checks
   that the certificate SAN matches the configured peer host.
3. Presents the local node's client certificate (mutual TLS).
4. Sends a signed OCW P2P ping.
5. Verifies the response envelope against the exact peer Ed25519 public key
   pinned in the local configuration.
6. Checks that the response node ID is the ID derived from that pinned key.

A successful result is reported as `peer_reachable`. This is a transport and
cryptographic peer-identity test, **not** a BFT commit or a Genesis-finality test.

## Machine layout

The OCW initial BFT profile uses four validators with fault tolerance f=1 and a
3-of-4 quorum.

- Minimum for a cross-machine transport test: two physical machines, with the
  four validator processes split between them (for example 2 + 2).
- Stronger operator-independence test: four separately administered machines,
  one validator per machine, with separate OS accounts, key custody and
  operational control.
- Four processes or four containers on one computer do not count as a
  multi-machine test.

Use a private LAN or an authenticated private overlay network for the first
qualification. A public DNS name is not required if each node can reach the
other nodes by a stable private IP and the TLS certificate contains that exact
IP address as an IP Subject Alternative Name. Do not expose a node to the
public internet just to perform this test.

## Requirements on every machine

- Same reviewed OCW source revision and Python package version.
- A unique validator ID, Ed25519 validator key and TLS key/certificate.
- A TLS certificate signed by the same test CA; its SAN must match the host
  string used by every peer configuration.
- The CA certificate, unanimous Genesis ceremony certificate, signed Genesis
  trust manifest and the out-of-band pinned Genesis trust-authority public key.
- Persistent state directory outside the source/config tree, mode 0700.
- Private validator and TLS key files mode 0600 (or stricter).
- TCP port 18765 reachable between all four nodes; restrict firewall ingress to
  the other validator addresses.
- System clocks synchronized. OCW P2P envelopes reject timestamps outside the
  configured clock-skew window.

Never copy a validator private key to another machine. Each operator receives
only the public keys of the other three validators. Each machine has its own
configuration file and state directory.

## Per-validator configuration

Start from
`protocol/examples/public-validator-runtime.example.json`. Fill in the
`node_id` and `validator_public_key` fields for the local validator. The
`peers` array must contain exactly the other three initial validators, with
their Genesis-pinned public keys and reachable host/port endpoints.

All four configurations must agree on:

- `network_id`;
- the exact Genesis validator IDs and public keys;
- the same unanimous ceremony certificate;
- the same signed Genesis trust manifest and pinned trust-authority key;
- the same expected ceremony digest.

Only the local `private_key_file` and local TLS certificate/key paths differ.
The `state_dir` must be local persistent storage and must not be shared between
validators.

## Run the qualification

Install the same reviewed revision on each host:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e "./node"
```

First validate each node's complete configuration and trust material:

```sh
ocw-public-node --config /etc/ocw/validator.json --check-only
```

Then start one validator on each host:

```sh
ocw-public-node --config /etc/ocw/validator.json
```

From each host, probe each of the other three validators:

```sh
ocw-public-node --config /etc/ocw/validator.json --probe-peer VALIDATOR_ID_2
ocw-public-node --config /etc/ocw/validator.json --probe-peer VALIDATOR_ID_3
ocw-public-node --config /etc/ocw/validator.json --probe-peer VALIDATOR_ID_4
```

Replace the example IDs with the three peer IDs in that host's own config.
Repeat from all four hosts. Save the JSON result from every probe, but never
publish private keys, passphrases, session tokens or complete local config
files.

## Acceptance criteria

The transport qualification passes only if:

- all four validators start with the same network and ceremony digests;
- all twelve directed peer probes (four nodes × three peers) report
  `peer_reachable`;
- each probe reports `mutual_tls_verified` and
  `ed25519_signature_verified`;
- a deliberately wrong peer key, wrong TLS CA, hostname/SAN mismatch and
  blocked TCP port each cause the probe to fail closed;
- restarting one node preserves its state directory and does not change its
  validator identity.

A separate BFT qualification must then demonstrate a real 3-of-4 commit across
the hosts, followed by a one-node outage/rejoin and certified state catch-up.
A successful ping must never be reported as proof of BFT finality.

## Current implementation boundary

The public validator launcher verifies a signed Genesis trust manifest and
unanimous ceremony certificate before starting. The repository currently
contains the trust-manifest **verification** primitive; production trust
authority key custody and the offline manifest-issuance procedure must be
completed and reviewed before the public runtime can be provisioned from
scratch. Do not replace this with an automatically generated or self-trusted
authority key.

The current CI checks run on GitHub-hosted runners and cannot substitute for
the physical multi-host qualification described above. No paid cloud host,
domain or public endpoint is required for the initial private-network test.
