# OCW Android mobile node

The Android app is the mobile shell for the shared ONE COMMON WORLD interface.

## Shared interface

- The app opens the published OCW web interface in an Android WebView.
- It uses the same navigation, feed, communities, ONE Messenger, ONE ID, participant and network screens, plus the same responsive CSS and logo as the web version.
- The app currently requires an internet connection and the published GitHub Pages site. This is not yet an offline-bundled web application.
- Navigation is restricted to the HTTPS GitHub Pages origin and the OCW project path.

## Native Android device security

The Android shell exposes a deliberately narrow JavaScript bridge to the trusted OCW page:

- Read the public device descriptor.
- Create or reuse the local device key.
- Run a fixed Ed25519 signature self-test.
- Create a signed device-enrollment intent.

Only public descriptors, signatures and test results cross the bridge. The private key is never exported through JavaScript. Arbitrary message signing is not exposed.

The Ed25519 private key is AES-256-GCM encrypted at rest. The AES wrapping key is held by Android Keystore. This does not claim that the Ed25519 key itself is hardware-backed.

A signed enrollment intent is proof of possession only. It is not a ONE ID credential, controller authorization, BFT command or completed network registration. Actual enrollment still requires the network's authenticated challenge and controller-signed device credential flow. ONE ID recovery policy is 2-of-3 Guardian Nodes.

## Current limitations

- The web UI and native Android cryptography are integrated, but the web identity controller key and native device key remain distinct roles.
- No live node API endpoint is configured by default. Social/network features that require a node remain unavailable until a trusted HTTPS API is configured.
- The app needs the hosted site to load. Offline asset packaging and an explicit offline fallback are future work.
