const test = require("node:test");
const assert = require("node:assert/strict");
const {webcrypto} = require("node:crypto");

globalThis.crypto = webcrypto;
globalThis.window = {isSecureContext: true, crypto: webcrypto};

const identities = new Map();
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
            objectStore() {
              return {
                put(record) {
                  identities.set(record.oneId, structuredClone(record));
                  queueMicrotask(() => tx.oncomplete?.());
                },
                get(oneId) {
                  const result = {};
                  queueMicrotask(() => {
                    result.result = identities.get(oneId) || null;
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

test("browser ONE ID creation stores only encrypted controller material and exports three encrypted guardians", async () => {
  const created = await window.OCWIdentity.createIdentity({
    displayName: "Browser test",
    participantType: "human",
    controllerPassword: "controller-passphrase-strong",
    controllerConfirmation: "controller-passphrase-strong",
    guardianPasswords: [
      "guardian-one-passphrase",
      "guardian-two-passphrase",
      "guardian-three-passphrase"
    ]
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
  assert.equal(created.guardianFiles.length, 3);
  for (const file of created.guardianFiles) {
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
    const proof = await window.OCWIdentity.signedFetch(
      "https://node.example", "/v1/identity/request/verify",
      {method: "POST", body: {operation: "profile.read"}});
    assert.equal(proof.accepted, true);
    window.OCWIdentity.logout();
    assert.equal(window.OCWIdentity.getActiveOneId(), null);
  } finally {
    globalThis.fetch = originalFetch;
  }
});
