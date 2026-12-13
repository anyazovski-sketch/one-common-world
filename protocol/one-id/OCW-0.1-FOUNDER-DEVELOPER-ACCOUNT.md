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
