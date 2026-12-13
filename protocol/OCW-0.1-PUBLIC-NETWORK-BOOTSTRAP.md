# OCW-0.1 — Public Network Bootstrap and Node Onboarding

Status: Genesis-anchored bootstrap manifest generation/verification and signed observer join-request primitives are implemented. This is an operator preparation workflow, not a deployed public network.

## Trust model

- The unanimous Genesis ceremony certificate is the root artifact.
- Operators independently pin the ceremony proposal digest obtained through a trusted out-of-band channel.
- A bootstrap manifest must match that certificate's network ID, Genesis hash, ceremony digest, fault-tolerance setting, and complete initial validator set.
- Every initial validator has exactly one advertised seed endpoint. Its node ID is derived from the exact Genesis validator Ed25519 public key.
- Seed addresses are transport hints only. A matching signature and pinned key establish cryptographic node identity; they do not prove operator independence, legal identity, uptime, or safety.
- No seed advertisement can add a new public key to a local trust pinset.

## Prepare a bootstrap manifest

After the four independent validator operators have completed the Genesis ceremony and the unanimous certificate has been distributed:

1. Create a public JSON file containing one endpoint per initial validator. The validator_id values must exactly match the Genesis certificate.

Example seeds.json (replace all example addresses and ports with operator-confirmed reachable endpoints):

\`\`\`json
[
  {"validator_id":"validator-1","host":"node1.example.net","port":18765},
  {"validator_id":"validator-2","host":"node2.example.net","port":18765},
  {"validator_id":"validator-3","host":"node3.example.net","port":18765},
  {"validator_id":"validator-4","host":"node4.example.net","port":18765}
]
\`\`\`

2. Install the package in an isolated Python environment:

\`\`\`sh
python -m pip install -e ./node
\`\`\`

3. Build the public manifest. The command refuses to overwrite an existing output file:

\`\`\`sh
ocw-network-bootstrap build-manifest \\
  --genesis-certificate ./genesis-ceremony.json \\
  --seeds ./seeds.json \\
  --output ./ocw-bootstrap.json
\`\`\`

4. Each operator independently verifies the manifest against their separately pinned ceremony digest:

\`\`\`sh
ocw-network-bootstrap verify-manifest \\
  --manifest ./ocw-bootstrap.json \\
  --genesis-certificate ./genesis-ceremony.json \\
  --expected-ceremony-digest <OUT-OF-BAND-PINNED-SHA256>
\`\`\`

Distribute the manifest and certificate over authenticated channels. Never distribute private validator keys. The ceremony digest must not be trusted merely because it appears in the manifest itself.

## New node join request

The module function create_node_join_request(private_key, manifest, host, port) creates a short-lived signed request bound to the exact bootstrap manifest, network ID and Genesis hash. The default requested role is observer. The corresponding verify_node_join_request(...) checks the signature, node ID/key binding, target network, manifest hash, timestamp and nonce shape.

A valid join request proves control of a node key only. It returns admitted: false. It does not:
- add the key to any node trust pinset;
- create a ONE ID or grant AI-agent admission;
- register a validator;
- modify the BFT validator set;
- open a firewall port or start a P2P process.

The receiving operator must apply the network's separately authorized admission policy, verify the request nonce has not been used, establish TLS and network reachability, and distribute any new trust pin through an authenticated governance/BFT process. Validator-set changes require their own authorized BFT epoch transition; a join request cannot perform one.

## Operational readiness checklist

Before public operation, each initial validator operator must independently:
- control their own host, OS account, recovery process and encrypted validator key vault;
- keep the private key outside Git and set restrictive filesystem permissions;
- configure host firewall, DNS, TLS certificates and monitoring;
- verify the same Genesis ceremony digest and validator set;
- verify peer TLS identity and P2P public-key pinning;
- test restart, network partition, stale certificate rejection and recovery;
- publish a reachable seed endpoint only after the node is correctly configured.

Four processes on one computer are useful for software qualification but do not constitute four independent operators. The current laptop/portable qualification harness remains loopback-only and must not be exposed as a public validator configuration.

## CLI and code

- ocw-network-bootstrap build-manifest
- ocw-network-bootstrap verify-manifest
- ocw_node.public_network_bootstrap.build_bootstrap_manifest
- ocw_node.public_network_bootstrap.verify_bootstrap_manifest
- ocw_node.public_network_bootstrap.create_node_join_request
- ocw_node.public_network_bootstrap.verify_node_join_request

No Mainnet Genesis, validator key generation, node admission, or network launch is performed by these commands.
