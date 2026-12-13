# ONE COMMON WORLD — Four-Host Genesis Operator Qualification

Status: **pre-ceremony test plan; not a Genesis Ceremony and not authorization to launch Mainnet**.

## 1. Objective

Qualify the Genesis Operator workflow on four genuinely independent computers before any production Genesis signing. The test demonstrates that each operator can create and retain a distinct encrypted Ed25519 key, sign one identical disposable test proposal locally, exchange only public artifacts, independently verify the same unanimous certificate, and reject malformed or mismatched inputs.

This qualification does **not** create the production Genesis, register the creator ONE ID, finalize BFT height zero, or deploy Mainnet.

## 2. Four-host independence requirements

Use four physical computers (Host A, B, C, D), controlled by four separate operators. Each host must have:
- a separate OS user account and administrator;
- a separate local encrypted disk or otherwise protected storage;
- its own independently generated validator test key;
- no shared home directory, shared key vault, remote desktop session controlled by one operator, or copied private-key file;
- a supported Python version and the same reviewed OCW source revision.

Do not count four containers, four VMs on one physical host, or four processes on one computer as four independent computers. Record each host's OS/version, Python version, OCW commit SHA, operator pseudonym, and test validator ID. Do not publish personal addresses, serial numbers, or other identifying device details.

Suggested test IDs: `test-validator-a`, `test-validator-b`, `test-validator-c`, `test-validator-d`. These are disposable test identities and must never be reused as production validator IDs.

## 3. Safety boundary

- Run this exercise with **disposable test keys and a clearly marked test-only proposal**.
- Do not use the creator's production ONE ID, production validator keys, production trust pins, or a proposed Mainnet Genesis file.
- Never send private keys, passphrases, encrypted vaults, recovery material, or screenshots exposing secrets to the coordinator.
- Never commit test vaults, private keys, approval artifacts, or generated proposal/certificate files to Git.
- Share public validator records, the test proposal, approval JSON files, and the test certificate only through an authenticated channel selected by the operators.
- Keep the test network ID unmistakably separate, e.g. `ocw-genesis-operator-four-host-test-YYYYMMDD`.
- If a host's independence or key custody is uncertain, stop and do not count that host as qualified.

## 4. Preparation on every host

All four operators independently check out the same reviewed commit and install the package in an isolated Python environment:

```bash
git rev-parse HEAD
python --version
python -m venv .venv
. .venv/bin/activate
python -m pip install -e ".[test]"
ocw-genesis-operator --help
```

On Windows PowerShell, activate with `.venv\\Scripts\\Activate.ps1`. Record the commit SHA and versions in the qualification record. All four hosts must use the same commit SHA. Do not put a key vault inside the checkout.

## 5. Generate four independent test keys

Each operator runs only on their own computer, substituting their own ID and a new directory outside the repository:

```bash
ocw-genesis-operator keygen \\
  --validator-id test-validator-a \\
  --directory "$HOME/ocw-test-validator-a"
```

The passphrase is entered at the hidden prompt and must be at least 14 characters. Use a unique passphrase for each host. Do not reuse the founder login password or any ONE ID passphrase.

Each operator checks locally that:
- `validator.pk8.pem.enc` exists and is not empty;
- `validator-public.json` contains only the validator ID, Ed25519 public key and algorithm;
- the vault directory is owner-only and the encrypted private-key file is mode 0600 where POSIX permissions are supported;
- the public key in the file is the only key material sent to the coordinator.

The coordinator receives one public record from each operator and builds a four-entry test validator inventory. Confirm four unique IDs and four unique public keys. Do not collect any private-key files.

## 6. Build and distribute one disposable test proposal

The coordinator creates a test-only proposal using the four public keys and an approved test fixture. It must use:
- a test-only network ID;
- fault tolerance `f=1`;
- exactly four distinct test validator IDs/public keys;
- a test-only ruleset hash;
- no production creator identity or Mainnet configuration.

Distribute the exact same proposal file to all four hosts. Each operator independently computes and records the proposal digest and Genesis hash using the project's canonical proposal implementation or the approved review procedure. Compare the digest through a separate authenticated channel before signing. If even one character or digest differs, stop; do not sign.

## 7. Local signing on each host

Each operator signs only on their own computer:

```bash
ocw-genesis-operator sign \\
  --proposal ./test-genesis-proposal.json \\
  --validator-id test-validator-a \\
  --key "$HOME/ocw-test-validator-a/validator.pk8.pem.enc" \\
  --output ./test-validator-a-approval.json
```

The password is entered through the hidden prompt. The operator sends only the resulting approval JSON to the coordinator.

Each operator must verify that the approval:
- names their own test validator ID;
- contains the exact agreed proposal digest;
- contains a signature, but no private key, passphrase, vault path, or secret recovery data.

## 8. Positive end-to-end check

The coordinator assembles the certificate from the four approval files:

```bash
ocw-genesis-operator assemble \\
  --proposal ./test-genesis-proposal.json \\
  --approval ./test-validator-a-approval.json \\
  --approval ./test-validator-b-approval.json \\
  --approval ./test-validator-c-approval.json \\
  --approval ./test-validator-d-approval.json \\
  --output ./test-genesis-certificate.json
```

All four operators independently verify the same certificate and supply the digest they pinned before signing:

```bash
ocw-genesis-operator verify \\
  --certificate ./test-genesis-certificate.json \\
  --expected-digest <independently-pinned-test-proposal-digest>
```

Acceptance: all four hosts report successful verification; the certificate contains exactly four approvals; every approval belongs to a different initial validator; the proposal digest and Genesis hash match the independently recorded values.

## 9. Required negative tests

Run these only against disposable copies of the test artifacts. Record the observed rejection on the host that runs each test.

| Test | Controlled change | Required result |
|---|---|---|
| Wrong key | Try signing as test-validator-a using test-validator-b's encrypted key | Signing rejected |
| Wrong password | Enter an incorrect vault passphrase | Decryption/signing rejected |
| Tampered proposal | Change one proposal field after digest agreement | Signing rejected |
| Wrong proposal approval | Supply an approval created for a different test proposal | Assembly rejected |
| Missing approval | Assemble with only three of four approvals | Assembly rejected |
| Duplicate approval | Supply the same validator approval twice | Assembly rejected |
| Extra/unknown signer | Add an approval for an ID outside the initial set | Assembly rejected |
| Wrong local pin | Verify the valid test certificate against a different digest | Verification rejected |
| Output overwrite | Repeat keygen or output creation against a non-empty destination | Existing data preserved; operation rejected |
| Git checkout vault | Attempt to create a vault under the repository checkout | Operation rejected |

Do not treat a negative test as passed merely because a command exits non-zero: capture the error category and confirm that no certificate or approval was silently written as a success artifact.

## 10. Host isolation and custody checks

Before qualification is accepted, each operator confirms:
1. Their private key was generated on their own host.
2. The private key never left that host.
3. No private key or passphrase was entered into chat, GitHub, issue trackers, shared logs, or the coordinator's computer.
4. Only public key records and approval signatures were transferred.
5. The encrypted vault can be reopened by its owner with the correct passphrase and rejects a wrong passphrase.
6. Their independently recorded proposal digest matches the other three operators.

The current CLI uses password-encrypted PKCS#8 files and filesystem permissions. This is not an HSM, secure enclave, hardware-backed signing, or audited key-custody system. The qualification must not imply those stronger protections.

## 11. Evidence and pass criteria

Maintain a signed-off qualification record outside the public repository. It should include:
- test date and test-only network ID;
- source commit SHA, Python and OS versions for each host;
- four unique test validator IDs and confirmation that public keys are unique;
- proposal digest and Genesis hash;
- confirmation that four distinct operators generated keys locally;
- positive verification result from each of the four hosts;
- pass/fail outcome and error category for every negative test;
- confirmation that no private material was transferred;
- unresolved issues, deviations, and operator sign-offs.

Qualification passes only when all four hosts complete the positive checks, every required negative test is rejected for the expected reason, all four operators confirm key isolation, and no unresolved critical/high-severity issue remains. Any failure means **not qualified**; fix the implementation and repeat the complete test on all four hosts.

## 12. What this qualification does not prove

Passing this runbook proves only that the offline Genesis Operator workflow was exercised across four separate computers under the recorded conditions. It does not prove:
- production validator availability or network connectivity;
- BFT consensus, epoch-zero finalization, durable node recovery, or catch-up on four independent hosts;
- resistance to a compromised OS, malicious operator, stolen passphrase, supply-chain attack, or coercion;
- production ONE ID validity, Mainnet readiness, token funding, or creator reward payment.

After this qualification, the next separate stage is a multi-host **testnet BFT integration and recovery exercise**. The real Genesis Ceremony must remain blocked until that stage, the production identity checks, independent operator review, and production trust-pin verification are complete.
