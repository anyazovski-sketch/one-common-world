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

async function signingIdentity(oneId) {
  const pair=await crypto.webcrypto.subtle.generateKey(
    {name:"Ed25519"},true,["sign","verify"]);
  const publicKey=encode(new Uint8Array(await crypto.webcrypto.subtle.exportKey("raw",pair.publicKey)));
  const signController=async(domain,value)=>encode(new Uint8Array(
    await crypto.webcrypto.subtle.sign({name:"Ed25519"},pair.privateKey,
      new TextEncoder().encode(domain+ocw.canonical(value)))));
  const verifyPeer=async(domain,value,signature)=>crypto.webcrypto.subtle.verify(
    {name:"Ed25519"},pair.publicKey,decode(signature),
    new TextEncoder().encode(domain+ocw.canonical(value)));
  return {identity:{one_id:oneId,controller:{public_key:publicKey}},
    signController,verifyPeer};
}

test("browser X3DH bundle and initiator/responder handshake derive the same root", async () => {
  const alice=await signingIdentity("one:alice");
  const bob=await signingIdentity("one:bob");
  const bobBundle=await ocw.createPrekeyBundle(bob.identity,bob.signController,1,1);
  assert.equal(await ocw.verifyPrekeyBundle(bobBundle.bundle,bob.identity),true);
  const aliceIk=await ocw.generateX25519KeyPair();
  const opkId=bobBundle.bundle.one_time_prekeys[0].key_id;
  const initiated=await ocw.initiatePrekeyHandshake({
    localIdentity:alice.identity,localIdentityDhPrivate:aliceIk.privateKey,
    remoteIdentity:bob.identity,remoteBundle:bobBundle.bundle,
    sessionId:"browser-x3dh-session",signController:alice.signController,
    oneTimePrekeyId:opkId
  });
  const responded=await ocw.respondPrekeyHandshake({
    transcript:initiated.transcript,localIdentity:bob.identity,
    localSignedPrekeyPrivate:decode(bobBundle.privateKeys.signed_prekey_private_key),
    localIdentityDhPrivate:decode(bobBundle.privateKeys.identity_private_key),
    localOneTimePrekeys:bobBundle.privateKeys.one_time_prekeys,
    remoteIdentity:alice.identity,remoteBundle:bobBundle.bundle
  });
  assert.deepEqual(responded,initiated.rootSecret);
});

test("browser Double Ratchet exchanges messages in both directions and rotates DH", async () => {
  const alice=await signingIdentity("one:alice");
  const bob=await signingIdentity("one:bob");
  const root=decode("8uk3Q_wEpZKVV0eSO0Grf6gdUoHieUOA0FaKRrml3BA");
  const a=await ocw.DoubleRatchetSession.initialize({
    sharedSecret:root,sessionId:"browser-ratchet-session",
    localOneId:alice.identity.one_id,remoteOneId:bob.identity.one_id,
    localDeviceId:"alice-device",remoteDeviceId:"bob-device",role:"initiator",
    signLocal:alice.signController,verifyPeer:bob.verifyPeer
  });
  const b=await ocw.DoubleRatchetSession.initialize({
    sharedSecret:root,sessionId:"browser-ratchet-session",
    localOneId:bob.identity.one_id,remoteOneId:alice.identity.one_id,
    localDeviceId:"bob-device",remoteDeviceId:"alice-device",role:"responder",
    signLocal:bob.signController,verifyPeer:alice.verifyPeer
  });
  const first=await a.encrypt(new TextEncoder().encode("hello Bob"));
  assert.equal(new TextDecoder().decode(await b.decrypt(first)),"hello Bob");
  const reply=await b.encrypt(new TextEncoder().encode("hello Alice"));
  assert.equal(new TextDecoder().decode(await a.decrypt(reply)),"hello Alice");
  await a.rotateSendingKey();
  const rotated=await a.encrypt(new TextEncoder().encode("rotated Alice key"));
  assert.equal(new TextDecoder().decode(await b.decrypt(rotated)),"rotated Alice key");
});
