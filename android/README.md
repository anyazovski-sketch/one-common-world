# OCW Android Mobile Node Core (prototype)

First native Android implementation slice for the device-equal OCW architecture.

## Included
- Android 13+ (API 33+) prototype using the platform Ed25519 provider.
- Device Ed25519 key generated locally only after an explicit user action.
- PKCS#8 private key encrypted at rest with AES-256-GCM; wrapping key held by Android Keystore.
- Only device ID, public key and SHA-256 fingerprint are exposed; private key is not exported by the vault API.
- Durable SQLite outbox for already-signed operations with stable IDs, ordering, payload hashes and duplicate protection.
- Separate states: queued, peer accepted, finalized. A peer receipt is not a BFT commit certificate.
- Android backup disabled so encrypted key material is not copied without its Keystore wrapping key.

## Honest limits
This is **not yet a network-connected OCW node**. It does not enroll in the BFT registry, connect to peers, run a relay or validate blocks. Existing OCW device enrollment requires a credential signed by the current ONE ID controller and a BFT-finalized identity.device.enroll command. The next step binds this local public key to that flow without exporting its private key.

The Ed25519 private key is decrypted briefly in app process memory for signing. Android Keystore protects the AES wrapping key, but this prototype does not claim hardware-backed Ed25519 custody. Android 13+ is required. No independent security audit has been performed.

Do not copy private keys, passwords, recovery files or tokens into GitHub, screenshots, logs or chat.

## Build and device tests
Open android/ in Android Studio and build the app debug variant. With Android SDK and Gradle 8.9:
    gradle -p android :app:assembleDebug
    gradle -p android :app:connectedDebugAndroidTest

Instrumentation tests cover local key persistence/signing and durable outbox idempotency. They require a device or emulator running API 33+. GitHub Actions uses Android 15 (API 35); on hosted Linux runners without KVM it enables the emulator's software CPU fallback (`ANDROID_I_WANT_MY_TCG=yes`).
The app intentionally does not claim network registration.
