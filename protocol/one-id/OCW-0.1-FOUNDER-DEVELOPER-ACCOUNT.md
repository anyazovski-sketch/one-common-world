# ONE COMMON WORLD Founder Developer Account

## Identity versus login

The founder's ONE ID is the cryptographic identity. The developer login is a
local authentication credential that unlocks an account associated with that
ONE ID. Changing a login or password must never create a new ONE ID.

The account has the fixed role `founder_developer` and can be created only
when its signed human ONE ID document matches the original creator ONE ID
pinned by trusted Genesis configuration. A locally supplied ID is not a
substitute for independently verifying the Genesis trust anchor.

## Password security

- Passwords are entered interactively with terminal echo disabled.
- Minimum length is 14 characters.
- Passwords are stored only as salted scrypt hashes (N=32768, r=8, p=1,
  32-byte output); plaintext is never written to SQLite or printed.
- The SQLite file is restricted to owner read/write permissions where the
  operating system supports POSIX permissions.
- Five consecutive failed attempts trigger a 15-minute account lockout.
- There is only one founder account slot per local database.

## Founder identity provisioning (Old_doomer)

The local identity vault is provisioned first, before any Genesis creator pin is
published. Use the display name `Old_doomer` and the existing ONE ID CLI.
The CLI creates one human ONE ID, one controller key and three distinct
Ed25519 recovery guardian keys with a 2-of-3 recovery threshold.

**Never generate these keys in a chat, CI job, GitHub Actions runner, or a
repository checkout.** Run the command on a trusted local computer. The vault
directory must be outside the repository and backed up to encrypted offline
storage. Do not upload the vault to GitHub or send its files to another person
through an unencrypted channel.

Install and run from a clean checkout on the local computer:

```sh
cd node
python -m venv .venv
. .venv/bin/activate
python -m pip install .
ocw-one-id create --directory "$HOME/OCW-private/Old_doomer" --display-name "Old_doomer" --guardian-count 3 --recovery-threshold 2
```

On Windows PowerShell, activate with `.venv\\Scripts\\Activate.ps1` instead.
The tool prompts separately for four passphrases (controller and each guardian)
and confirmations. Use unique strong passphrases; do not reuse the computer
login password. The tool prints only the public ONE ID and vault path, never
private key bytes or passphrases.

After creation, verify that `one-id.json` and `identity-vault.json` exist and
that four encrypted key files are present under `encrypted-keys/`. Record the
ONE ID string from the command output. Keep all three guardian keys under your
control for the initial setup if necessary, but this is **not independent
guardian custody**. Before relying on 2-of-3 recovery, distribute each guardian
key and its separate passphrase to three independent trusted custodians using
secure offline handoff. Keep an encrypted backup.

Creating this local vault does **not** yet register the identity on the network,
pin it as `original_creator_one_id`, finalize Genesis trust, or activate the
`founder_developer` account. Those steps require the verified Genesis
ceremony and trusted validator configuration. Do not claim founder status is
network-confirmed until that ceremony has finalized.

## Setup

After the original creator ONE ID is established and its public signed
document is available, install the node package and run:

```sh
ocw-developer-account setup \
  --database ./private/founder-account.sqlite3 \
  --creator-one-id 'one:THE_GENESIS_PINNED_CREATOR_ID' \
  --one-id-document ./private/founder-one-id.json
```

The command prompts for a login (default `Old_doomer`) and a password twice. Login names preserve letter case; the configured founder login is `Old_doomer`.
The password is not a command-line argument, so it is not exposed in shell
history or process listings.

Login:

```sh
ocw-developer-account login \
  --database ./private/founder-account.sqlite3 \
  --creator-one-id 'one:THE_GENESIS_PINNED_CREATOR_ID'
```

## Current scope and limitations

This is a local SQLite authentication component and interactive CLI, not yet
a browser login page, distributed account registry, multi-device session
system, or production password-reset service. The actual founder account
cannot be provisioned until the original creator ONE ID is created and its
Genesis trust anchor is finalized. Do not commit the database, private key
material, or passwords to GitHub. Use a separate encrypted backup for
recovery.
