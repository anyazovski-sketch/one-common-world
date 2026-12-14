const test = require("node:test");
const assert = require("node:assert/strict");
const {webcrypto} = require("node:crypto");

globalThis.crypto = webcrypto;
globalThis.window = {isSecureContext: true, crypto: webcrypto};

const identities = new Map();
const deviceRecords = new Map();
const messengerSecrets = new Map();
let objectUrlCounter = 0;
globalThis.URL.createObjectURL = () => "blob:ocw-test/" + (++objectUrlCounter);
globalThis.URL.revokeObjectURL = () => {};

globalThis.indexedDB = {
  open() {
    const request = {};
    queueMicrotask(() => {
      request.result = {
        objectStoreNames: {contains: () => true},
        transaction() {
          const tx = {
            objectStore(name) {
              const store = name === "devices" ? deviceRecords
                : name === "messengerSecrets" ? messengerSecrets : identities;
              const keyFor = record => name === "devices" || name === "messengerSecrets"
                ? record.recordId : record.oneId;
              return {
                put(record) {
                  store.set(keyFor(record), structuredClone(record));
                  queueMicrotask(() => tx.oncomplete?.());
                },
                get(key) {
                  const result = {};
                  queueMicrotask(() => {
                    result.result = store.get(key) || null;
                    result.onsuccess?.();
                  });
                  return result;
                }
              };
            },
            abort() {}
          };
          return tx;
        },
        close() {}
      };
      request.onsuccess?.();
    });
    return request;
  }
};

require("./identity.js");

function canonical(value) {
  if (value === null || typeof value === "string" || typeof value === "boolean") return JSON.stringify(value);
  if (typeof value === "number") return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  return "{" + Object.keys(value).sort().map(key => JSON.stringify(key) + ":" + canonical(value[key])).join(",") + "}";
}
function decode(value) {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(normalized + "=".repeat((4 - normalized.length % 4) % 4));
  return Uint8Array.from(binary, char => char.charCodeAt(0));
}
function encode(value) {
  return Buffer.from(value).toString("base64url");
}

test("browser ONE ID creation works without guardian passwords and can export recovery files later", async () => {
  const created = await window.OCWIdentity.createIdentity({
    displayName: "Browser test",
    participantType: "human",
    controllerPassword: "controller-passphrase-strong",
    controllerConfirmation: "controller-passphrase-strong",
  });
  const doc = created.document;
  assert.match(doc.one_id, /^one:[a-z2-7]{52}$/);
  assert.equal(doc.recovery.threshold, 2);
  assert.equal(doc.recovery.guardians.length, 3);
  assert.equal(doc.signature.algorithm, "Ed25519");

  const publicKey = await webcrypto.subtle.importKey(
    "raw", decode(doc.controller.public_key), {name: "Ed25519"}, false, ["verify"]);
  const unsigned = {...doc};
  delete unsigned.signature;
  assert.equal(await webcrypto.subtle.verify(
    {name: "Ed25519"}, publicKey, decode(doc.signature.value),
    new TextEncoder().encode("OCW-ONE-ID-DOC-V1\n" + canonical(unsigned))), true);

  const stored = identities.get(doc.one_id);
  assert.ok(stored.encryptedControllerKey.ciphertext);
  assert.equal(stored.document.one_id, doc.one_id);
  assert.equal(Object.keys(stored).includes("privateKey"), false);
  assert.equal(created.guardianFiles.length, 0);
  assert.equal(created.recoverySetupAvailable, true);
  assert.equal(stored.encryptedGuardianKeys.length, 3);
  const guardianFiles = await window.OCWIdentity.exportRecoveryGuardianFiles(doc.one_id,
    "controller-passphrase-strong", [
      "guardian-one-passphrase", "guardian-two-passphrase", "guardian-three-passphrase"
    ]);
  assert.equal(guardianFiles.length, 3);
  for (const file of guardianFiles) {
    assert.match(file.filename, /\.guardian\.json$/);
    assert.match(file.url, /^blob:ocw-test\//);
  }
});

test("browser login signs challenge and a body-bound request without exporting the key", async () => {
  const created = await window.OCWIdentity.createIdentity({
    displayName: "Login test",
    participantType: "ai_agent",
    controllerPassword: "another-controller-passphrase",
    controllerConfirmation: "another-controller-passphrase",
    guardianPasswords: [
      "guardian-alpha-passphrase",
      "guardian-beta-passphrase",
      "guardian-gamma-passphrase"
    ]
  });
  const doc = created.document;
  const publicKey = await webcrypto.subtle.importKey(
    "raw", decode(doc.controller.public_key), {name: "Ed25519"}, false, ["verify"]);
  const originalFetch = globalThis.fetch;
  let challenge;
  globalThis.fetch = async (url, options) => {
    const path = new URL(url).pathname;
    if (path === "/v1/identity/login/challenge") {
      challenge = {
        domain: "OCW-ONE-ID-LOGIN-V1",
        one_id: doc.one_id,
        nonce: "server-generated-single-use-challenge",
        issued_at: 1000,
        expires_at: 1120
      };
      return new Response(JSON.stringify({challenge_id: "challenge-1", challenge}), {status: 200});
    }
    if (path === "/v1/identity/login/verify") {
      const payload = JSON.parse(options.body);
      const valid = await webcrypto.subtle.verify(
        {name: "Ed25519"}, publicKey, decode(payload.signature),
        new TextEncoder().encode("OCW-ONE-ID-LOGIN-V1\n" + canonical(challenge)));
      assert.equal(valid, true);
      return new Response(JSON.stringify({
        authenticated: true, one_id: doc.one_id, access_token: "test-bearer",
        token_type: "Bearer", expires_at: 2000
      }), {status: 200});
    }
    if (path === "/v1/identity/request/verify") {
      const headers = new Headers(options.headers);
      const body = JSON.parse(options.body);
      const bodyHash = encode(await webcrypto.subtle.digest(
        "SHA-256", new TextEncoder().encode(canonical(body))));
      const signed = {
        one_id: doc.one_id,
        method: headers.get("X-OCW-Request-Method"),
        path: headers.get("X-OCW-Request-Path"),
        body_sha256: bodyHash,
        timestamp: Number(headers.get("X-OCW-Request-Timestamp")),
        nonce: headers.get("X-OCW-Request-Nonce")
      };
      const valid = await webcrypto.subtle.verify(
        {name: "Ed25519"}, publicKey, decode(headers.get("X-OCW-Request-Signature")),
        new TextEncoder().encode("OCW-ONE-ID-REQUEST-V1\n" + canonical(signed)));
      assert.equal(valid, true);
      assert.equal(headers.get("Authorization"), "Bearer test-bearer");
      return new Response(JSON.stringify({accepted: true, ...signed}), {status: 200});
    }
    throw new Error("unexpected fetch URL: " + url);
  };
  try {
    await assert.rejects(
      window.OCWIdentity.login("https://node.example", doc.one_id, "wrong-password"));
    const session = await window.OCWIdentity.login(
      "https://node.example", doc.one_id, "another-controller-passphrase");
    assert.equal(session.oneId, doc.one_id);
    assert.equal(session.signedRequestVerified, true);
    assert.deepEqual(window.OCWIdentity.getActiveIdentityDocument(), doc);
    const protocolSignature = await window.OCWIdentity.signProtocol(
      "OCW-TEST-PROTOCOL-V1\\n", {purpose:"test"});
    assert.equal(await webcrypto.subtle.verify(
      {name:"Ed25519"}, publicKey, decode(protocolSignature),
      new TextEncoder().encode("OCW-TEST-PROTOCOL-V1\\n" + canonical({purpose:"test"}))), true);
    const proof = await window.OCWIdentity.signedFetch(
      "https://node.example", "/v1/identity/request/verify",
      {method: "POST", body: {operation: "profile.read"}});
    assert.equal(proof.accepted, true);
    const device = await window.OCWIdentity.createDeviceCredential(
      "Test browser", "device-local-password-long");
    assert.equal(device.enrolled, false);
    assert.equal(device.credential.one_id, doc.one_id);
    assert.equal(device.credential.protocol, "ocw-one-id-device");
    const unsignedDevice = {...device.credential};
    delete unsignedDevice.controller_signature;
    assert.equal(await webcrypto.subtle.verify(
      {name: "Ed25519"}, publicKey, decode(device.credential.controller_signature),
      new TextEncoder().encode("OCW-ONE-ID-DEVICE-CREDENTIAL-V1\n" + canonical(unsignedDevice))), true);
    const storedDevice = deviceRecords.get(doc.one_id + ":" + device.deviceId);
    assert.ok(storedDevice.encryptedPrivateKey.ciphertext);
    assert.equal(storedDevice.enrolledAtBft, null);
    await window.OCWIdentity.markDeviceEnrolled(device.deviceId, {status: "finalized"});
    assert.equal((await window.OCWIdentity.getEnrolledDeviceCredential(device.deviceId)).device_id,
      device.deviceId);
    const unlocked = await window.OCWIdentity.unlockDevice(
      device.deviceId, "device-local-password-long");
    assert.equal(unlocked.unlocked, true);
    await window.OCWIdentity.saveMessengerSecrets(device.deviceId,
      "device-local-password-long", {identity_private_key:"secret-x25519",one_time_prekeys:["secret-opk"]});
    const secretRecord = messengerSecrets.get(doc.one_id + ":" + device.deviceId);
    assert.ok(secretRecord.encrypted.ciphertext);
    assert.equal(JSON.stringify(secretRecord).includes("secret-x25519"), false);
    assert.deepEqual(await window.OCWIdentity.loadMessengerSecrets(
      device.deviceId, "device-local-password-long"),
      {identity_private_key:"secret-x25519",one_time_prekeys:["secret-opk"]});
    await assert.rejects(() => window.OCWIdentity.loadMessengerSecrets(
      device.deviceId, "incorrect-device-password"));
    const unsignedEnvelope = {
      protocol: "ocw-agent-double-ratchet", version: 1, session_id: "browser-test-session",
      sender_one_id: doc.one_id, recipient_one_id: "one:recipient",
      sender_device_id: device.deviceId, recipient_device_id: "remote-device",
      dh: encode(new Uint8Array(32)), pn: 0, n: 0,
      nonce: encode(new Uint8Array(12)), ciphertext: encode(new Uint8Array(32))
    };
    const signedEnvelope = await window.OCWIdentity.signRatchetEnvelope(
      device.deviceId, unsignedEnvelope);
    assert.equal(await window.OCWIdentity.verifyRatchetEnvelope(
      signedEnvelope, device.credential), true);
    assert.equal(await window.OCWIdentity.verifyRatchetEnvelope(
      {...signedEnvelope, n: 1}, device.credential), false);
    window.OCWIdentity.logout();
    assert.equal(window.OCWIdentity.getActiveOneId(), null);
  } finally {
    globalThis.fetch = originalFetch;
  }
});


test("browser completes a 2-of-3 guardian recovery transition and stores the replacement controller key", async () => {
  const guardianPasswords = [
    "recovery-guardian-one-passphrase",
    "recovery-guardian-two-passphrase",
    "recovery-guardian-three-passphrase"
  ];
  const created = await window.OCWIdentity.createIdentity({
    displayName: "Recovery test",
    participantType: "human",
    controllerPassword: "old-controller-passphrase",
    controllerConfirmation: "old-controller-passphrase",
    guardianPasswords
  });
  const doc = created.document;
  const guardianFiles = created.guardianFiles.slice(0, 2).map((file, index) => ({
    payload: file.payload,
    passphrase: guardianPasswords[index]
  }));
  const originalFetch = globalThis.fetch;
  let submitted;
  globalThis.fetch = async (url, options) => {
    assert.equal(new URL(url).pathname, "/v1/identity/recovery");
    submitted = JSON.parse(options.body);
    const recovered = submitted.document;
    assert.equal(recovered.one_id, doc.one_id);
    assert.equal(recovered.revision, 2);
    assert.equal(recovered.transition.type, "threshold_recovery");
    assert.equal(recovered.transition.approvals.length, 2);
    assert.equal(submitted.request_id, recovered.transition.nonce);

    const previousHash = encode(await webcrypto.subtle.digest(
      "SHA-256", new TextEncoder().encode(canonical(doc))));
    const statement = {
      one_id: doc.one_id,
      previous_revision: doc.revision,
      new_revision: doc.revision + 1,
      previous_document_hash: previousHash,
      new_controller_public_key: recovered.controller.public_key,
      nonce: recovered.transition.nonce,
      issued_at: recovered.transition.issued_at
    };
    const recoveryMessage = new TextEncoder().encode(
      "OCW-ONE-ID-RECOVERY-V1\n" + canonical(statement));
    for (const approval of recovered.transition.approvals) {
      const guardian = doc.recovery.guardians.find(item => item.guardian_id === approval.guardian_id);
      const key = await webcrypto.subtle.importKey(
        "raw", decode(guardian.public_key), {name: "Ed25519"}, false, ["verify"]);
      assert.equal(await webcrypto.subtle.verify(
        {name: "Ed25519"}, key, decode(approval.signature), recoveryMessage), true);
    }
    const controllerKey = await webcrypto.subtle.importKey(
      "raw", decode(recovered.controller.public_key), {name: "Ed25519"}, false, ["verify"]);
    const unsigned = {...recovered};
    delete unsigned.signature;
    assert.equal(await webcrypto.subtle.verify(
      {name: "Ed25519"}, controllerKey, decode(recovered.signature.value),
      new TextEncoder().encode("OCW-ONE-ID-DOC-V1\n" + canonical(unsigned))), true);
    return new Response(JSON.stringify({
      status: "finalized", one_id: doc.one_id, epoch: 1, height: 9
    }), {status: 201});
  };
  try {
    const result = await window.OCWIdentity.recoverIdentity(
      "https://node.example", doc, "new-controller-passphrase-strong", guardianFiles);
    assert.equal(result.document.revision, 2);
    assert.equal(result.result.status, "finalized");
    assert.equal(window.OCWIdentity.getActiveOneId(), null);
    const stored = identities.get(doc.one_id);
    assert.equal(stored.document.revision, 2);
    assert.ok(stored.encryptedControllerKey.ciphertext);
  } finally {
    globalThis.fetch = originalFetch;
  }
});
