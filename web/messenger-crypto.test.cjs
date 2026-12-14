const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const ocw = require("./messenger-crypto.js");

const decode = ocw.b64d;
const encode = ocw.b64e;

test("libsodium X25519 agrees with Python cryptography test vector", async () => {
  const alicePrivate=decode("AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA");
  const bobPrivate=decode("ISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0-P0A");
  const alicePublic=decode("B6N8vBQgk8i3VdwbEOhstCY3StFqqFPtC9_AsrhtHHw");
  const bobPublic=decode("WGmv9FBUlzLLqu1eXfmzCm2jHLDldCutWtShp2jxpns");
  assert.equal(encode(await ocw.x25519(alicePrivate,bobPublic)),
    "qE3Hw8jwWLGy3EzR6bXcCnmH-ItqlWTN4zkfxCEVnnc");
  assert.equal(encode(await ocw.x25519(bobPrivate,alicePublic)),
    "qE3Hw8jwWLGy3EzR6bXcCnmH-ItqlWTN4zkfxCEVnnc");
});

test("X3DH HKDF root agrees with Python cryptography test vector", async () => {
  const parts=[
    decode("qE3Hw8jwWLGy3EzR6bXcCnmH-ItqlWTN4zkfxCEVnnc"),
    decode("QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8"),
    decode("YGFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6e3x9fn8"),
    decode("gIGCg4SFhoeIiYqLjI2Oj5CRkpOUlZaXmJmam5ydnp8")
  ];
  assert.equal(encode(await ocw.deriveX3dhRoot(parts,"vector-session","one:alice","one:bob")),
    "8uk3Q_wEpZKVV0eSO0Grf6gdUoHieUOA0FaKRrml3BA");
});

test("libsodium ChaCha20-Poly1305 IETF matches Python cryptography vector", async () => {
  const key=decode("oKGio6SlpqeoqaqrrK2ur7CxsrO0tba3uLm6u7y9vr8");
  const nonce=decode("AAECAwQFBgcICQoL");
  const aad=decode("eyJoZWFkZXIiOiJvY3ctdmVjdG9yLXYxIn0");
  const plaintext=decode("T05FIENPTU1PTiBXT1JMRCBicm93c2VyL1B5dGhvbiBjcnlwdG8gdmVjdG9y");
  const expected="oDLL0rKB6Zuu5_1lEYpDodrwa3_Mu5jcUCrlXFbLVIQ2TCKaKGX5oHvnqbwEONws76n_6btz1JMemkxWCA";
  const ciphertext=await ocw.aeadEncrypt(key,nonce,plaintext,aad);
  assert.equal(encode(ciphertext),expected);
  assert.deepEqual(await ocw.aeadDecrypt(key,nonce,ciphertext,aad),plaintext);
});

test("Double Ratchet initial root and chain steps match Python implementation", async () => {
  const root=decode("8uk3Q_wEpZKVV0eSO0Grf6gdUoHieUOA0FaKRrml3BA");
  const material=await ocw.initialRatchetMaterial(root,"vector-session");
  const expected=[
    "9Md6Lo-5y9edhxaWzl4TOrgj9styjycaQDmv5mvwjI8",
    "e_cam766IuNnUjxDU0Ap4yWnPalfSvC77ChB57zRPQI",
    "XJN1IoymHlwSY-_Dgdje_NfPSLiDtvBqs6OwPT-NCFg"
  ];
  assert.deepEqual([encode(material.slice(0,32)),encode(material.slice(32,64)),encode(material.slice(64,96))],expected);
  const step=await ocw.chainStep(material.slice(32,64));
  assert.equal(encode(step.messageKey),"ZcCrCLZVg9RxSp3Pzw-vC2Id9HzM8oqnMEhZAm4BX94");
  assert.equal(encode(step.nextChainKey),"IrKmVjoWdT3Rm7uFyYNaA5FpmDTZicxNmrxsZHNRDcw");
});
