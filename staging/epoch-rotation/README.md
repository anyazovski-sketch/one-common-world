# ONE COMMON WORLD — Epoch Rotation Staging Qualification

## Purpose

This package defines the repeatable software-staging qualification for validator
epoch rotation. It exercises the repository's deterministic BFT, recovery,
external-signer adapter, activation-journal, and validator-independence tests.

**This is not a physical deployment.** A passing GitHub Actions run proves that
the tested software suite passed in GitHub's hosted runner. It does not prove
that a real HSM/KMS, independent organizations, separate cloud accounts,
multihost networking, or physical crash recovery has been tested.

## Qualification entry point

Run the GitHub Actions workflow **OCW Epoch Rotation Staging Qualification**
using `workflow_dispatch` and select `software-staging`.

The workflow:
1. installs the node package and test dependencies;
2. runs the complete `node/tests` suite;
3. emits a JUnit report;
4. uploads the report as a 30-day artifact.

A push touching epoch-rotation code or this staging package also runs the
qualification workflow.

## Local reproduction

From the repository root:

```bash
python -m pip install -e "node[ test ]"
python -m pytest -ra --junitxml=epoch-rotation-staging-junit.xml node/tests
```

If editable extras syntax differs on a local shell, run from `node/`:

```bash
python -m pip install -e ".[test]"
python -m pytest -ra --junitxml=../epoch-rotation-staging-junit.xml
```

## Required real-infrastructure staging topology

Before a physical staging qualification, provision at least four validators
under independently administered failure domains. The target topology must
document, for every validator:

- organization and beneficial-control domain;
- cloud/provider account and hosting region;
- network ASN and network/control plane;
- independent power and storage failure domain;
- HSM/KMS tenancy, key handle, key version, and key export policy;
- software build digest and node configuration digest;
- named operator, emergency contact, and incident procedure.

Use the signed profiles and evidence callbacks in
`ocw_node.validator_independence.ValidatorIndependenceAssessor`.
The callbacks that verify organizational and infrastructure evidence must be
operated independently of the validator being assessed. A validator's own
signed declaration is not independent proof of its claims.

## Physical staging test plan

Do not mark a test complete until evidence is attached to the staging record.

1. Provision four nodes in separate administrative and infrastructure domains.
2. Create one non-exportable Ed25519 key per validator in the selected HSM/KMS.
3. Exercise signing, invalid signature, denied signing, throttling, timeout,
   outage, recovery, key revocation, and key-version rotation.
4. Commit an epoch transition with a quorum while one validator is offline.
5. Partition the network 2/2 and confirm neither side can commit.
6. Stop a node at each activation boundary: before PREPARED, after PREPARED,
   after BFT rotation, after certificate/checkpoint rebinding, and before ACTIVE.
7. Restart each node and invoke operator-controlled
   `recover_pending_validator_epoch_activation()`; verify the node remains
   quarantined until recovery completes.
8. Rejoin a removed validator as observer and confirm it cannot sign.
9. Rejoin an admitted validator using the correct KMS key and verify its
   validator identity and epoch.
10. Compare certified state roots and application-store commitments across all
    nodes; retain logs, KMS audit events, packet captures, and signed operator
    profiles.
11. Run a sustained soak test and correlated-failure exercise approved by the
    staging operators.

## Release gates

A production epoch is not eligible for activation until all are true:

- all validators validate the same transition chain and BFT anchor;
- every active key is bound to the exact public key in the new validator set;
- external signing succeeds without exporting private key material;
- operator and infrastructure evidence passes independent review;
- no validator has a pending PREPARED activation marker;
- all nodes agree on epoch, validator-set hash, checkpoint, and application
  commitments;
- the 2/2 partition test does not produce a commit;
- removed validators are unable to emit valid new-epoch votes;
- crash/rejoin tests pass on the actual deployment platform;
- an independent reviewer signs the staging report.

## Evidence classification

| Evidence | Status after software CI |
|---|---|
| Deterministic BFT partition/rejoin tests | Software-tested |
| External signer callback contract | Software-tested |
| Activation PREPARED/ACTIVE journal | Software-tested |
| Fail-closed admission gate | Software-tested |
| Signed operator declaration validation | Software-tested |
| Real PKCS#11/HSM/KMS device | Not tested |
| Independent operator ownership audit | Not tested |
| Separate physical/cloud failure domains | Not tested |
| Physical multihost network and power-loss tests | Not tested |
| Production soak test | Not tested |

A workflow success must never be reported as completion of the physical tests.
