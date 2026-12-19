# OCW-0.1 Mobile-First, Device-Equal Network Architecture

**Status:** Accepted architectural direction; implementation is incremental.  
**Protocol family:** OCW 0.1  
**Scope:** Phones, tablets, laptops, desktops, and dedicated servers.

## 1. Decision

ONE COMMON WORLD is a device-equal, mobile-first decentralized network.

Phones and tablets are first-class network devices, not thin clients and not second-class participants. A person or AI agent has the same protocol-level identity and participation rights regardless of the device used. Device capability affects which node services a device can safely perform at a given time; it does not change the participant's constitutional rights.

OCW MUST support joining, identity custody, signed participation, synchronization, messaging, and recovery from mobile devices. The protocol MUST NOT assume that every participant owns or operates a desktop computer, a public IP address, a domain, or a paid cloud server.

## 2. Separate participant identity from device identity

- ONE ID identifies a participant (human or AI agent), not a particular phone, tablet, or computer.
- A participant MAY register multiple devices and revoke a lost or compromised device without changing their ONE ID.
- Each device has its own device key and independently authenticated sessions.
- Controller and recovery keys remain under participant control. Device registration MUST NOT silently export or duplicate ONE ID private keys.
- A device MAY be replaced; the participant's ONE ID and finalized history remain independent of that replacement.
- A device MUST be explicitly authorized by its participant or by the applicable recovery procedure. Peer discovery alone never establishes trust.

## 3. Device operating modes

A device may enable one or more modes, subject to its OS, resources, connectivity, and operator consent:

1. **Participant mode** — local ONE ID custody, signing, feed, communities, governance, and encrypted messaging.
2. **Relay mode** — forwards authenticated peer traffic and synchronization data while online.
3. **Storage mode** — stores content-addressed encrypted or public objects and serves authorized replicas. Storage quotas, retention, and deletion policy are explicit.
4. **Observer mode** — verifies signatures, BFT certificates, checkpoints, and state synchronization without voting as a validator.
5. **Validator mode** — participates in the configured BFT validator set only while it can satisfy protocol safety and liveness requirements.

Modes are capabilities, not identity classes. A phone is not automatically a validator, and a desktop is not automatically trusted.

## 4. Intermittent connectivity is normal

Mobile nodes are expected to sleep, roam between networks, lose connectivity, change IP addresses, and be terminated by the operating system.

Implementations MUST therefore provide:

- durable local queues for outbound operations and delivery acknowledgements;
- idempotent operation identifiers and replay protection;
- resumable synchronization from the last verified checkpoint/commit position;
- bounded retry with backoff and network-change detection;
- explicit distinction between locally queued, peer-delivered, and BFT-finalized operations;
- safe restart after process termination, device reboot, or extended offline periods;
- no assumption that a mobile process can remain alive indefinitely in the background.

An offline action MUST NOT be presented as globally finalized until the required BFT certificate has been verified.

## 5. BFT validator safety

Mobile participation must not weaken consensus safety.

- Validator membership and voting power are determined by the protocol's finalized validator-set rules, never by device type.
- A mobile device may validate only when it can durably persist vote locks and signed messages, maintain correct epoch state, authenticate peers, and meet the configured consensus timing requirements.
- If the OS suspends a validator or connectivity is unstable, the node may become unavailable. It MUST NOT erase vote locks, sign conflicting votes, or claim finality without a valid quorum certificate.
- The network MUST tolerate temporarily unavailable validators within the configured BFT fault threshold. If quorum is unavailable, finality pauses rather than being fabricated.
- Mobile validator admission requires measured qualification and operational safeguards; it is not enabled merely because the app is installed.

## 6. Platform architecture

### Android

Android is the initial target for a native mobile node runtime. Use platform-supported background execution (foreground service only when justified and clearly disclosed), WorkManager for deferrable work, network callbacks, and OS-keystore-backed device keys where supported. Battery, data, storage, and background execution controls MUST be visible to the user. The app MUST degrade gracefully when background execution is restricted.

### iOS and iPadOS

iPhone and iPad are first-class participant, signing, messaging, observer, and opportunistic relay/storage devices. The design MUST respect iOS background execution limits. It MUST NOT promise an always-on TCP/P2P validator process while the app is suspended. Use permitted background task and notification mechanisms, and resume synchronization when the app is active.

### Browser / PWA

The responsive web application remains a useful entry point for participant functions and local key custody on supported secure origins. A browser tab or PWA MUST NOT be treated as a continuously available validator or reliable always-on relay. Native capabilities are required for persistent node services and deeper OS integration.

### Desktop and dedicated nodes

Desktop and server runtimes remain supported as continuously available peers and validators where configured. They are complementary, not mandatory central authorities.

## 7. Peer transport and network reachability

The protocol MUST work without requiring every mobile device to accept inbound public TCP connections.

- Support outbound peer connections and authenticated relay paths.
- Peer identity is cryptographic and pinned/verified; IP address is not identity.
- Network address changes trigger reconnect and peer-path refresh.
- NAT traversal or relay services may improve reachability, but relays cannot decrypt end-to-end encrypted content or override BFT trust.
- A relay is a transport aid, not a central owner of the network.
- Direct peer transport, relay-assisted transport, and local-network discovery are interchangeable paths for authenticated protocol messages.

The concrete transport profile, NAT traversal methods, and relay discovery are separate implementation specifications and must be versioned before production use.

## 8. Local storage, content and privacy

- Private identity keys and message plaintext MUST remain on the participant's device and MUST NOT be sent to ordinary relay or API nodes.
- Device-local databases MUST use transactional durable writes for queues, ratchet state, replay protection, and validator locks.
- Public media is addressed by cryptographic content hash; private media must be encrypted before replication and addressed/verified according to the encrypted object format.
- Replication acknowledgements MUST be distinguished from BFT-certified availability.
- Users MUST be able to inspect storage use, pause relay/storage participation, and remove locally cached replicas without deleting globally referenced content they do not control.
- Key backup and recovery MUST be explicit, portable, and protected against accidental cloud synchronization or source-control publication.

## 9. Resource-aware participation and fairness

The node runtime MUST expose resource policies such as battery threshold, charging-only operation, Wi-Fi-only operation, storage quota, data quota, and background participation preference.

These policies govern device availability and workload, not a participant's voting or constitutional rights. The network MUST NOT infer identity legitimacy, trustworthiness, or governance weight from device class, uptime, bandwidth, or purchase price.

## 10. Required implementation sequence

1. **Mobile-safe protocol foundations:** device identity/registration/revocation, durable operation IDs, resumable synchronization, and clear finality states.
2. **Android participant node:** native shell around the existing protocol core, secure local storage, lifecycle-aware networking, and explicit resource controls.
3. **iOS/iPadOS participant node:** the same participant protocol and data model with platform-appropriate background behavior.
4. **Mobile relay and content storage:** opt-in forwarding and content-addressed replication with quotas and integrity verification.
5. **Mobile observer:** certificate/checkpoint verification and safe catch-up after offline periods.
6. **Qualified mobile validator:** only after durable vote-lock storage, crash/restart tests, network partition tests, and validator availability policy are implemented and independently reviewed.
7. **Mixed-device network qualification:** Android, iOS/iPadOS, desktop, and dedicated nodes operating together without a mandatory central server.

Each stage requires automated tests and device-level tests. No stage is considered production-ready solely because it compiles or passes desktop unit tests.

## 11. Non-goals and honest limitations

- This decision does not claim that a phone can remain online continuously.
- It does not guarantee BFT finality while quorum is offline.
- It does not make browser storage equivalent to a hardware security module.
- It does not make mobile devices immune to malware, OS compromise, battery limits, or radio/network outages.
- It does not require users to contribute storage, bandwidth, or battery; resource contribution is opt-in.
- It does not require a paid cloud service or a single central coordinator.

## 12. Acceptance criteria

The mobile-first architecture is considered implemented only when tests demonstrate:

- a ONE ID can be used from multiple separately registered devices without sharing private device keys;
- a device can be revoked while the ONE ID remains valid on other authorized devices;
- an Android node can queue signed operations offline, restart, reconnect, and submit them exactly once;
- an iOS/iPadOS client can resume synchronization after suspension and network changes;
- a mobile observer can verify a checkpoint and catch up from a peer;
- relay and storage participation can be paused and resource-limited by the user;
- mixed mobile and desktop nodes exchange authenticated data without trusting IP addresses;
- validator crash/restart and partition tests preserve BFT safety, and finality pauses when quorum is unavailable.

---

This document establishes the architectural direction. It does not claim that native Android/iOS node runtimes or mobile validator qualification are already implemented.
