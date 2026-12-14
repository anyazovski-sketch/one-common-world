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

test("browser creates a Python-compatible signed idempotent BFT prekey claim", async () => {
  const alice=await signingIdentity("one:alice");
  const claim=await ocw.createPrekeyClaimRequest({
    requesterIdentity:alice.identity,targetOneId:"one:bob",revision:7,
    keyId:"opk-bob-7",claimId:"stable-claim-id-for-retry-001",
    signController:alice.signController
  });
  assert.equal(claim.one_id,"one:bob");
  assert.equal(claim.requester_one_id,"one:alice");
  assert.equal(claim.revision,7);
  const statement={one_id:claim.one_id,revision:claim.revision,key_id:claim.key_id,
    claim_id:claim.claim_id,requester_one_id:claim.requester_one_id};
  const publicKey=await crypto.webcrypto.subtle.importKey(
    "raw",decode(alice.identity.controller.public_key),{name:"Ed25519"},false,["verify"]);
  assert.equal(await crypto.webcrypto.subtle.verify(
    {name:"Ed25519"},publicKey,decode(claim.request_signature),
    new TextEncoder().encode("OCW-ONE-MESSENGER-PREKEY-CLAIM-V1\\n"+ocw.canonical(statement))),true);
});

test("Ratchet transition rolls back to prior state when encrypted vault commit fails", async () => {
  const alice=await signingIdentity("one:alice");
  const bob=await signingIdentity("one:bob");
  const root=decode("8uk3Q_wEpZKVV0eSO0Grf6gdUoHieUOA0FaKRrml3BA");
  const session=await ocw.DoubleRatchetSession.initialize({
    sharedSecret:root,sessionId:"durable-rollback-test",
    localOneId:"one:alice",remoteOneId:"one:bob",
    localDeviceId:"alice-device",remoteDeviceId:"bob-device",role:"initiator",
    signLocal:alice.signController,verifyPeer:bob.verifyPeer
  });
  const before=session.exportState();
  await assert.rejects(() => ocw.durableRatchetTransition(
    session, current=>current.encrypt(new TextEncoder().encode("must not escape")),
    async()=>{throw new Error("vault_write_failed");},
    {signLocal:alice.signController,verifyPeer:bob.verifyPeer}
  ), error => {
    assert.equal(error.message,"vault_write_failed");
    assert.ok(error.restoredSession);
    assert.deepEqual(error.restoredSession.exportState(),before);
    return true;
  });
});

test("two browser ONE IDs complete claimed X3DH, durable Ratchet exchange and restart recovery", async () => {
  const alice=await signingIdentity("one:alice");
  const bob=await signingIdentity("one:bob");
  const aliceBundle=await ocw.createPrekeyBundle(alice.identity,alice.signController,1,1);
  const bobBundle=await ocw.createPrekeyBundle(bob.identity,bob.signController,1,1);
  const opkId=bobBundle.bundle.one_time_prekeys[0].key_id;
  const claim=await ocw.createPrekeyClaimRequest({
    requesterIdentity:alice.identity,targetOneId:bob.identity.one_id,
    revision:bobBundle.bundle.revision,keyId:opkId,claimId:"stable-two-id-claim-000001",
    signController:alice.signController
  });
  const claimStatement={one_id:claim.one_id,revision:claim.revision,key_id:claim.key_id,
    claim_id:claim.claim_id,requester_one_id:alice.identity.one_id};
  const alicePublic=await crypto.webcrypto.subtle.importKey(
    "raw",decode(alice.identity.controller.public_key),{name:"Ed25519"},false,["verify"]);
  assert.equal(await crypto.webcrypto.subtle.verify(
    {name:"Ed25519"},alicePublic,decode(claim.request_signature),
    new TextEncoder().encode("OCW-ONE-MESSENGER-PREKEY-CLAIM-V1\\n"+ocw.canonical(claimStatement))),true);

  const sessionId="two-one-id-session";
  const initiated=await ocw.initiatePrekeyHandshake({
    localIdentity:alice.identity,
    localIdentityDhPrivate:decode(aliceBundle.privateKeys.identity_private_key),
    remoteIdentity:bob.identity,remoteBundle:bobBundle.bundle,
    sessionId,signController:alice.signController,oneTimePrekeyId:opkId
  });
  assert.equal(initiated.transcript.initiator_one_id,alice.identity.one_id);
  assert.equal(initiated.transcript.responder_one_id,bob.identity.one_id);
  assert.equal(initiated.transcript.responder_bundle_revision,bobBundle.bundle.revision);
  assert.equal(initiated.transcript.responder_signed_prekey_id,bobBundle.bundle.signed_prekey.key_id);
  assert.equal(await ocw.verifyPrekeyBundle(bobBundle.bundle,bob.identity),true);
  const bobOpks={...bobBundle.privateKeys.one_time_prekeys};
  const bobRoot=await ocw.respondPrekeyHandshake({
    transcript:initiated.transcript,localIdentity:bob.identity,
    localSignedPrekeyPrivate:decode(bobBundle.privateKeys.signed_prekey_private_key),
    localIdentityDhPrivate:decode(bobBundle.privateKeys.identity_private_key),
    localOneTimePrekeys:bobOpks,remoteIdentity:alice.identity,remoteBundle:bobBundle.bundle
  });
  assert.deepEqual(bobRoot,initiated.rootSecret);
  assert.equal(initiated.transcript.initiator_identity_key,aliceBundle.bundle.identity_key);
  assert.equal(Object.hasOwn(bobOpks,opkId),false);

  const aliceOptions={signLocal:alice.signController,verifyPeer:bob.verifyPeer};
  const bobOptions={signLocal:bob.signController,verifyPeer:alice.verifyPeer};
  let aliceSession=await ocw.DoubleRatchetSession.initialize({
    sharedSecret:initiated.rootSecret,sessionId,localOneId:alice.identity.one_id,
    remoteOneId:bob.identity.one_id,localDeviceId:"alice-device",remoteDeviceId:"bob-device",
    role:"initiator",...aliceOptions
  });
  let bobSession=await ocw.DoubleRatchetSession.initialize({
    sharedSecret:bobRoot,sessionId,localOneId:bob.identity.one_id,
    remoteOneId:alice.identity.one_id,localDeviceId:"bob-device",remoteDeviceId:"alice-device",
    role:"responder",...bobOptions
  });
  initiated.rootSecret.fill(0); bobRoot.fill(0);

  const aliceVault={}; const bobVault={}; const p2pQueue=[];
  let firstEnvelope;
  const sent=await ocw.durableRatchetTransition(
    aliceSession,
    async current=>{firstEnvelope=await current.encrypt(new TextEncoder().encode("Hello Bob"));return firstEnvelope;},
    async state=>{aliceVault.ratchet=state;aliceVault.pending=firstEnvelope;},
    aliceOptions
  );
  aliceSession=sent.session;
  assert.ok(aliceVault.ratchet && aliceVault.pending);
  p2pQueue.push(structuredClone(aliceVault.pending));
  delete aliceVault.pending;
  let receivedText;
  const received=await ocw.durableRatchetTransition(
    bobSession,current=>current.decrypt(p2pQueue[0]),
    async state=>{bobVault.ratchet=state;bobVault.processed=["stream:1"];},
    bobOptions
  );
  bobSession=received.session;
  receivedText=new TextDecoder().decode(received.result);
  assert.equal(receivedText,"Hello Bob");
  assert.deepEqual(bobVault.processed,["stream:1"]);

  aliceSession=ocw.DoubleRatchetSession.restoreState(aliceVault.ratchet,aliceOptions);
  bobSession=ocw.DoubleRatchetSession.restoreState(bobVault.ratchet,bobOptions);
  let replyEnvelope;
  const reply=await ocw.durableRatchetTransition(
    bobSession,
    async current=>{replyEnvelope=await current.encrypt(new TextEncoder().encode("Hello Alice"));return replyEnvelope;},
    async state=>{bobVault.ratchet=state;bobVault.pending=replyEnvelope;},
    bobOptions
  );
  bobSession=reply.session;
  const restoredAlice=await ocw.durableRatchetTransition(
    aliceSession,current=>current.decrypt(replyEnvelope),
    async state=>{aliceVault.ratchet=state;},
    aliceOptions
  );
  aliceSession=restoredAlice.session;
  assert.equal(new TextDecoder().decode(restoredAlice.result),"Hello Alice");
  assert.equal(Object.hasOwn(aliceVault,"pending"),false);
  assert.ok(bobVault.pending.signature);
  assert.equal(JSON.stringify(aliceVault).includes("Hello Bob"),false);
});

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
  const responderOneTimePrekeys={...bobBundle.privateKeys.one_time_prekeys};
  const responded=await ocw.respondPrekeyHandshake({
    transcript:initiated.transcript,localIdentity:bob.identity,
    localSignedPrekeyPrivate:decode(bobBundle.privateKeys.signed_prekey_private_key),
    localIdentityDhPrivate:decode(bobBundle.privateKeys.identity_private_key),
    localOneTimePrekeys:responderOneTimePrekeys,
    remoteIdentity:alice.identity,remoteBundle:bobBundle.bundle
  });
  assert.deepEqual(responded,initiated.rootSecret);
  assert.equal(Object.hasOwn(responderOneTimePrekeys,opkId),false);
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
  const backup=a.exportState();
  const restored=ocw.DoubleRatchetSession.restoreState(backup,{
    signLocal:alice.signController,verifyPeer:bob.verifyPeer
  });
  const reply=await b.encrypt(new TextEncoder().encode("hello Alice"));
  assert.equal(new TextDecoder().decode(await restored.decrypt(reply)),"hello Alice");
  await restored.rotateSendingKey();
  const rotated=await restored.encrypt(new TextEncoder().encode("rotated Alice key"));
  assert.equal(new TextDecoder().decode(await b.decrypt(rotated)),"rotated Alice key");
});

test("browser X3DH responder accepts Python-signed bundle and transcript", async () => {
  const alice={one_id:"one:alice",controller:{public_key:"ebVWLo_mVPlAeLES6KmLp5AfhTrmlb7X4OORC60ElmQ"}};
  const bob={one_id:"one:bob",controller:{public_key:"5_FioQvsVZr-oZXk3OhLaVaNXSywlj60RsBoXisX8vA"}};
  const bundle={
    protocol:"ocw-one-messenger-prekey-bundle",version:1,claim_protocol:"ocw-bft-prekey-claims-v1",
    one_id:"one:bob",revision:1,identity_key:"JE_juWPomd0pW6_84kjTUw86mnR5ugYwAmgOv-etrUk",
    signed_prekey:{one_id:"one:bob",revision:1,key_id:"spk-vector",
      public_key:"iDGGuAC0HVzwQpaV2ps8xPMo680YSm5IL6V4wQPwbHc",
      signature:"NeQ-k41EedOdmxWskT6pxhga7yE3uA2kGAj-ui1Km4xPlR5j8lco9VnfNviQYnDPK7GGJKQyBfdVHgRVbSODBQ"},
    one_time_prekeys:[{key_id:"opk-vector",public_key:"rUOL-uMfbAk9YdQzklXqeYCSyfrdB7l4J_Swrp3ufBw"}],
    bundle_signature:"DHM5nan3TdyO9KEOyC_vBnWU7b8KQ0w_p4QKFwnpO0sa2VAH2e_H27fof8jZePkKq_YqP8IilludY_E9Lw6-BQ"
  };
  const transcript={
    protocol:"ocw-one-messenger-x3dh-handshake",version:1,session_id:"python-x3dh-vector",
    initiator_one_id:"one:alice",responder_one_id:"one:bob",responder_bundle_revision:1,
    responder_signed_prekey_id:"spk-vector",responder_one_time_prekey_id:"opk-vector",
    initiator_ephemeral_key:"OlU9dHktcn76m5pM3j2hrZPxotDAnLY5saPA_aFMviQ",
    initiator_identity_key:"ZLEBsdC-WocEvQePmJUAH8A-jp-VIvGI3RKNmEbUhGY",
    initiator_signature:"Lplj048C3N1xiA5kHsU_sjBsNCWQ6jALeuxZth0FJ44x6e-bPJfUjNu-Pul5mgHRM-2l4SVPuxgxfuffDIyZBg"
  };
  assert.equal(await ocw.verifyPrekeyBundle(bundle,bob),true);
  const root=await ocw.respondPrekeyHandshake({
    transcript,localIdentity:bob,
    localSignedPrekeyPrivate:decode("gYKDhIWGh4iJiouMjY6PkJGSk5SVlpeYmZqbnJ2en6A"),
    localIdentityDhPrivate:decode("YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXp7fH1-f4A"),
    localOneTimePrekeys:{ "opk-vector":"oaKjpKWmp6ipqqusra6vsLGys7S1tre4ubq7vL2-v8A" },
    remoteIdentity:alice,remoteBundle:bundle
  });
  assert.equal(encode(root),"VFprUmQrjzFomaBjriRZP2MppzkOSh320VCzBqsdDxU");
});

test("browser Double Ratchet decrypts a Python-generated signed envelope", async () => {
  const alicePublic=decode("2inpWwLgD_oVZFd1-x0roiKhlDOV7qBrlOLAV7e-adA");
  const aliceVerifyKey=await crypto.webcrypto.subtle.importKey(
    "raw",alicePublic,{name:"Ed25519"},false,["verify"]);
  const verifyPeer=async(domain,value,signature)=>crypto.webcrypto.subtle.verify(
    {name:"Ed25519"},aliceVerifyKey,decode(signature),
    new TextEncoder().encode(domain+ocw.canonical(value)));
  const bob=await ocw.DoubleRatchetSession.initialize({
    sharedSecret:decode("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"),
    sessionId:"python-ratchet-vector",localOneId:"one:bob",remoteOneId:"one:alice",
    localDeviceId:"bob-device",remoteDeviceId:"alice-device",role:"responder",
    signLocal:async()=>"",verifyPeer
  });
  const envelope={
    protocol:"ocw-agent-double-ratchet",version:1,session_id:"python-ratchet-vector",
    sender_one_id:"one:alice",recipient_one_id:"one:bob",
    sender_device_id:"alice-device",recipient_device_id:"bob-device",
    dh:"B6N8vBQgk8i3VdwbEOhstCY3StFqqFPtC9_AsrhtHHw",pn:0,n:0,
    nonce:"AAECAwQFBgcICQoL",
    ciphertext:"Ui6SgF78ZuNrNaPqlVeAr1cEE2L9e5hEWJFAP8bRDNZHtTk5ctrSU6GMzXqzgEbA",
    signature:"KIYVkEbAxRKK6MRJatN31TMgqiKXrZrpKlEQD9COoCT6mAAKdyDxmEx4o3wyTXjn_MqCvc9H7u57DOIhSZkSAQ"
  };
  assert.equal(new TextDecoder().decode(await bob.decrypt(envelope)),"Python-originated ratchet vector");
});
