# OCW API — Render deployment readiness

Status: **compatible at the Python/HTTP hosting layer; not ready for a useful public deployment**.

This document records the Render compatibility review performed on 2026-12-14.
It is deliberately not a deployment manifest: creating a public service before the
validator runtime and durable state model are ready would expose a health-only API
or a single non-production validator.

## Verified compatibility

- The node package is a Python project in `node/pyproject.toml`, requires Python
  `>=3.10`, and its dependencies are declared in the project metadata.
- The browser API already accepts environment-driven host and port settings:
  `OCW_WEB_API_HOST`, `OCW_WEB_API_PORT`,
  `OCW_WEB_API_ALLOWED_ORIGINS`, and
  `OCW_WEB_API_REFRESH_SECONDS`.
- For a Render web service, the HTTP listener must bind to `0.0.0.0` and use
  Render's injected `PORT` (default `10000`; do not hardcode it). When the API is started by a configured P2PNode,
  map `PORT` to `OCW_WEB_API_PORT` and set `OCW_WEB_API_HOST=0.0.0.0`.
- CORS is an exact-origin allowlist. Set
  `OCW_WEB_API_ALLOWED_ORIGINS=https://anyazovski-sketch.github.io`
  for the current GitHub Pages frontend; do not use a wildcard.
- Render terminates public HTTPS at its edge. The current API listener is plain
  HTTP and should only be reachable through the platform's private service
  boundary/reverse proxy, not by exposing a separate unencrypted listener.

## Blocking issues — do not deploy the real OCW API yet

1. **No production validator launcher.** The documented
   `staging/portable-node-cluster` runtime is qualification tooling: it binds
   P2P listeners to loopback and runs four processes on one host. Its README
   explicitly says it is not a public validator launcher or production bootstrap.
2. **Standalone API is not the application API.** Running
   `python -m ocw_node.web_api` exposes health endpoints only. ONE ID registration,
   authentication, BFT status, recovery and private messaging require a configured,
   running `P2PNode` with its BFT registries and authenticated peers.
3. **Validator independence is absent.** One Render web service cannot substitute
   for separately administered validator operators. The local four-process
   qualification result is not four independent failure domains.
4. **Durable state is not configured for hosted operation.** Identity/email
   challenge SQLite state and validator databases must live on storage with an
   explicit backup/restore and restart policy. Ephemeral container storage is not
   acceptable for permanent ONE ID or validator state.
5. **Email delivery is SMTP-only today.** Render Free web services block outbound
   SMTP ports 25, 465 and 587. Since the project must avoid paid services, the
   current SMTP adapter cannot deliver mail from a Free Render web service. A
   transactional email HTTPS provider adapter and its secret configuration are
   required before public email registration can be enabled.
6. **Public edge controls are incomplete.** Rate limiting, request-size/connection
   controls, trusted proxy policy, operational alerting and an independent
   security review remain required before production exposure.

## Environment mapping for a future staging service

| Variable | Future staging value |
|---|---|
| `OCW_WEB_API_HOST` | `0.0.0.0` |
| `OCW_WEB_API_PORT` | Render's `PORT` value |
| `OCW_WEB_API_ALLOWED_ORIGINS` | Exact GitHub Pages origin |
| `OCW_WEB_API_REFRESH_SECONDS` | `15` or higher during initial staging |
| `OCW_IDENTITY_EMAIL_DB` | Path on explicitly mounted persistent storage |
| Email provider credentials | Secret environment variables only; never commit them |

Render documents that Free web services spin down after 15 minutes without
inbound traffic and lose local filesystem changes on restart, redeploy or
spin-down; Free services cannot attach persistent disks. Free Postgres, if used,
expires after 30 days. These limits make Free Render suitable only for disposable
staging checks, not permanent ONE ID or validator state.

The table is a configuration target, not a claim that the current service can
safely boot from these values. The P2P node must first have a supported public
runtime entrypoint and verified multi-host validator configuration.

## Required gates before creating a Render Blueprint

- [ ] A supported P2P node launcher that loads operator-pinned Genesis trust,
      validator roster, TLS identities, and durable state paths.
- [ ] A multi-host deployment design with independent validator operators;
      never place all validators in one Render service.
- [ ] A persistent storage and SQLite backup/restore test, including restart
      during active identity and messaging operations.
- [ ] An HTTPS email-provider adapter with mocked tests and provider-side
      verification; no SMTP credentials in source code.
- [ ] A staging-only service plan with no production ONE ID data or real funds.
- [ ] CORS, rate-limit, body-size, health/readiness and shutdown tests behind
      the Render HTTPS edge.
- [ ] Render Blueprint schema/platform validation and a reviewed cost/resource
      plan before any service is created.

## Current decision

The existing Python HTTP API code is portable enough for Render's web-service
hosting model, but the complete OCW API is **not deployment-ready**. No Render
service, database, disk, Blueprint sync, or public endpoint was created during
this review. Keep GitHub Pages' `apiBaseUrl` empty until the staging API passes
the gates above.
