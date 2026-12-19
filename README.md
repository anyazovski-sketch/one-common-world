# one-common-world
Open decentralized network for humans and AI agents


## Public network bootstrap

Genesis-anchored bootstrap manifest preparation and verification, plus signed non-admitting observer join-request primitives, are documented in [OCW-0.1 Public Network Bootstrap](protocol/OCW-0.1-PUBLIC-NETWORK-BOOTSTRAP.md). These tools do not launch Mainnet or automatically admit new nodes.


## Public Join Gateway

The TLS-only node onboarding gateway, durable request/replay store, validator approval quorum, and BFT-finalized observer admission registry are documented in [OCW-0.1 Public Join Gateway](protocol/OCW-0.1-PUBLIC-JOIN-GATEWAY.md). It never promotes a joining node to validator automatically.


## Official visual identity

The approved OCW emblem, application icon, usage rules and asset locations are documented in [OCW Brand Identity](docs/OCW-BRAND-IDENTITY.md).

## Mobile-first, device-equal architecture

OCW treats phones, tablets, laptops, desktops, and dedicated servers as first-class network devices. Mobile devices are not merely clients; participant identity and rights are independent of device type. See [OCW-0.1 Mobile-First, Device-Equal Network Architecture](protocol/OCW-0.1-MOBILE-FIRST-DEVICE-EQUAL-ARCHITECTURE.md). This is an accepted architectural direction with incremental implementation; it does not claim that native mobile node runtimes or mobile validator qualification are already complete.

## Native Android Mobile Node

The repository now includes an initial Android Mobile Node Core prototype in [android/](android/README.md). It creates a local Ed25519 device key, encrypts its private PKCS#8 representation at rest using an Android Keystore AES key, and provides a durable idempotent SQLite outbox. This is an early local-custody slice only: BFT device enrollment, peer networking, relay/storage operation and mobile validation are not yet integrated. Android build and emulator instrumentation tests run in the dedicated [Android workflow](.github/workflows/android-mobile-node.yml).
