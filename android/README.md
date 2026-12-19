# OCW Android Mobile Node Core (prototype)

## Included
- Android 13+ Ed25519 device key generated locally after explicit user action.
- PKCS#8 private key encrypted at rest with AES-256-GCM; wrapping key held by Android Keystore.
- Public device ID, public key and SHA-256 fingerprint; no private-key export API.
- Durable SQLite outbox with stable operation IDs and distinct queued, peer-accepted and finalized states.
- Signed local device-enrollment intent binding device ID, public key, random nonce and issue time to an Ed25519 proof-of-possession signature.

## Enrollment boundary
The enrollment intent is **not** a ONE ID credential, BFT command, or proof of network registration. It is the device's signed proof-of-possession for a future authenticated gateway challenge. The existing network registry requires a current valid ONE ID document and a controller-signed device credential before a BFT-finalized `identity.device.enroll` command can become active.

The app has no configured network gateway and does not possess a ONE ID controller key. It therefore does not claim network registration. Next steps are an authenticated challenge endpoint and a separate controller/guardian authorization flow. Recovery policy is 2-of-3 guardians; no guardian may unilaterally replace the controller.

## Security limits
The Ed25519 private key is decrypted briefly in app process memory for signing. Android Keystore protects the AES wrapping key; this prototype does not claim hardware-backed Ed25519 custody. Android 13+ is required. No independent security audit has been performed. Never copy private keys, passwords, recovery files or tokens into GitHub, screenshots or chat.

## Build and tests
```sh
gradle -p android :app:assembleDebug
gradle -p android :app:connectedDebugAndroidTest
```
Instrumentation tests cover local key persistence/signing, enrollment proof-of-possession, and durable outbox idempotency.
