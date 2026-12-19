# OCW Android mobile node

The Android app is the mobile shell for the shared ONE COMMON WORLD interface.

## Shared interface

- The app opens the published OCW web interface in an Android WebView.
- It uses the same navigation, feed, communities, ONE Messenger, ONE ID, participant and network screens, plus the same responsive CSS and logo as the web version.
- The app currently requires an internet connection and the published GitHub Pages site. This is not yet an offline-bundled web application.
- Navigation is restricted to the HTTPS GitHub Pages origin and the OCW project path.

## Native Android device security

The device Ed25519 key is created and retained locally. Its private PKCS#8 material is AES-256-GCM encrypted at rest; the AES wrapping key is held by Android Keystore. This does not claim that the Ed25519 key itself is hardware-backed.

The device key and the ONE ID controller key are separate roles. The device key must not be used to impersonate the ONE ID controller. A signed device-enrollment intent is proof of possession only; it is not a ONE ID credential, controller authorization, BFT command or completed network registration. Actual enrollment still requires the network's authenticated challenge and controller-signed device credential flow. ONE ID recovery policy is 2-of-3 Guardian Nodes.

## Android Network Connector

`NetworkConnector` is the first native transport layer for a configured OCW node API:

- Requires an explicitly supplied HTTPS API origin; it never assumes GitHub Pages is a backend.
- Rejects plain HTTP, embedded credentials, URL query/fragment and path-based origins.
- Uses bounded connect/read timeouts, disables redirects, requests JSON and rejects non-2xx or non-JSON responses.
- Reads `GET /health` as a process-health signal and `GET /v1/network/status` as a separate consensus-freshness signal.
- Exposes `NetworkStatus.usable` only when the node reports `state=quorum_verified`, a connected network, sufficient matching validators, and a complete BFT checkpoint (`epoch`, `height`, `value_hash`). A healthy HTTP process alone is not network finality.

Call the synchronous methods from a background thread (never the Android UI thread). The Android WebView exposes a narrow `OCWAndroid` bridge to the trusted GitHub Pages origin. The Network screen can save an HTTPS node API origin locally; native status checks call `NetworkConnector` off the UI thread and report health separately from a complete quorum-verified BFT checkpoint. The web login flow reuses `web/identity.js`: it decrypts the locally stored ONE ID controller key in the browser, imports it as a non-extractable signing key, signs the node challenge and keeps the returned bearer token in memory only. Neither the device key nor controller private key, passphrase or bearer token is exposed through the Android bridge. Browser login requests still require the node API to allow the GitHub Pages origin through CORS. A configured endpoint is not proof that its operator is independent or trusted.

## Current limitations

- No public production API endpoint is bundled or preconfigured. The endpoint must be supplied by the user and is stored locally.
- The integrated native connector performs read-only health and network-status requests for one user-configured HTTPS origin. `TrustedNodeConsensus` remains a separate multi-origin consistency gate and is not yet wired to the endpoint settings screen. Status visibility does not register identities, submit BFT commands, send messages or transfer ONE. Trusted origins still need secure out-of-band provisioning.
- Social/network features that require a node remain unavailable until trusted HTTPS node endpoints are configured and independently qualified.
- The app needs the hosted site to load. Offline asset packaging and an explicit offline fallback are future work.
