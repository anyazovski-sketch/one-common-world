# Email verification and ONE ID recovery delivery

The browser registration flow for human participants uses email verification. AI-agent registration does not require an email address.

## API configuration

Email delivery is disabled unless the node API process is configured with an SMTP account. Set these environment variables on the API host (never in GitHub Pages JavaScript or a public config file):

- `OCW_SMTP_HOST` — SMTP server hostname.
- `OCW_SMTP_PORT` — SMTP port (defaults to `587`).
- `OCW_SMTP_USERNAME` and `OCW_SMTP_PASSWORD` — SMTP credentials.
- `OCW_SMTP_FROM` — verified sender address.
- `OCW_SMTP_STARTTLS` — defaults to enabled; set to `0` only when using an SMTP-over-TLS service configured for that port.
- `OCW_IDENTITY_EMAIL_DB` — persistent SQLite path (defaults to `/var/lib/ocw/identity-email.sqlite3`).

The API must be exposed only over HTTPS in production. SMTP credentials belong in the host's secret manager or protected environment, not in this repository.

## Flow and security boundaries

1. The browser requests a six-digit email code. Codes expire after 10 minutes, are rate-limited per address, and allow at most five attempts.
2. Successful verification issues a short-lived, single-use delivery token.
3. The browser creates the ONE ID keys locally. The API receives only the signed public identity document during BFT registration.
4. The browser encrypts each of the three recovery private keys locally using the participant's ONE ID vault password. The API receives only those encrypted files and sends them as attachments.
5. The email service does not store the email-to-ONE-ID relationship, private keys, or recovery passwords. Verification state is stored in SQLite and removed after successful delivery.

The three encrypted attachments arriving in one mailbox are a delivery convenience, not three independent backups. The participant should keep the password separately and distribute the three files to independent trusted custodians. Access to the mailbox alone must not reveal the guardian private keys.

## Endpoints

- `POST /v1/identity/email/request-code` — `{ "email": "..." }`
- `POST /v1/identity/email/verify-code` — `{ "email": "...", "code": "123456" }`
- `POST /v1/identity/email/send-recovery` — verified delivery token, ONE ID, and exactly three encrypted JSON attachments.

When SMTP is not configured, these endpoints fail closed with `email_delivery_not_configured`. GitHub Pages is static hosting; it cannot send email by itself. A live API node and SMTP configuration are required before real users can complete this flow.
