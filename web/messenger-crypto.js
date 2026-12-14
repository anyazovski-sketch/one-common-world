/* Browser/Python interoperable OCW X3DH + Double Ratchet primitives.
 * X25519, HMAC-SHA256 and ChaCha20-Poly1305 are provided by libsodium.js.
 * HKDF-SHA256 uses the platform WebCrypto implementation.
 * This is the OCW protocol profile, not Signal wire compatibility.
 */
"use strict";

const sodiumModule = require("libsodium-wrappers-sumo");
const encoder = new TextEncoder();
const X3DH_BUNDLE_DOMAIN = "OCW-ONE-MESSENGER-X3DH-BUNDLE-V1\\n";
const X3DH_SPK_DOMAIN = "OCW-ONE-MESSENGER-X3DH-SPK-V1\\n";
const X3DH_HANDSHAKE_DOMAIN = "OCW-ONE-MESSENGER-X3DH-HANDSHAKE-V1\\n";
const X3DH_KDF_DOMAIN = "OCW-ONE-MESSENGER-X3DH-ROOT-V1\\n";
const RATCHET_DOMAIN = "OCW-AGENT-DOUBLE-RATCHET-V1\n";

let sodiumPromise;
function sodiumReady() {
  if (!sodiumPromise) sodiumPromise = sodiumModule.ready.then(() => sodiumModule);
  return sodiumPromise;
}
function canonical(value) {
  if (value === null || typeof value === "string" || typeof value === "boolean") return JSON.stringify(value);
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new TypeError("non_finite_json_number");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  if (typeof value === "object") {
    return "{" + Object.keys(value).sort().map(k => JSON.stringify(k) + ":" + canonical(value[k])).join(",") + "}";
  }
  throw new TypeError("unsupported_json_value");
}
function b64e(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 0x8000) binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
function b64d(value) {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]*$/.test(value)) throw new TypeError("invalid_base64url");
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const bytes = Uint8Array.from(atob(normalized + "=".repeat((4 - normalized.length % 4) % 4)), c => c.charCodeAt(0));
  if (b64e(bytes) !== value) throw new TypeError("noncanonical_base64url");
  return bytes;
}
function concat(...parts) {
  const size = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(size);
  let offset = 0;
  for (const part of parts) { out.set(part, offset); offset += part.length; }
  return out;
}
function subtle() {
  if (!globalThis.crypto?.subtle) throw new Error("webcrypto_unavailable");
  return globalThis.crypto.subtle;
}
async function sha256(data) {
  return new Uint8Array(await subtle().digest("SHA-256", data));
}
async function hkdfSha256(ikm, salt, info, length) {
  const key = await subtle().importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await subtle().deriveBits(
    {name: "HKDF", hash: "SHA-256", salt, info}, key, length * 8));
}
async function generateX25519KeyPair() {
  const sodium = await sodiumReady();
  const privateKey = sodium.randombytes_buf(32);
  return {privateKey, publicKey: sodium.crypto_scalarmult_base(privateKey)};
}
async function x25519(privateKey, publicKey) {
  const sodium = await sodiumReady();
  if (privateKey.length !== 32 || publicKey.length !== 32) throw new TypeError("x25519_keys_must_be_32_bytes");
  return sodium.crypto_scalarmult(privateKey, publicKey);
}
async function deriveX3dhRoot(parts, sessionId, initiatorOneId, responderOneId) {
  if (!Array.isArray(parts) || !parts.length || parts.some(p => p.length !== 32)) {
    throw new TypeError("x3dh_requires_32_byte_dh_outputs");
  }
  if (typeof sessionId !== "string" || !sessionId || sessionId.length > 256) throw new TypeError("invalid_session_id");
  const ikm = concat(...parts);
  const context = encoder.encode(canonical({
    session_id: sessionId, initiator: initiatorOneId, responder: responderOneId, version: 1
  }));
  const salt = await sha256(context);
  const info = concat(encoder.encode(X3DH_KDF_DOMAIN), ikm);
  try { return await hkdfSha256(ikm, salt, info, 32); }
  finally { ikm.fill(0); }
}
async function verifyEd25519(publicKeyText, message, signatureText) {
  const key = await subtle().importKey("raw", b64d(publicKeyText), {name: "Ed25519"}, false, ["verify"]);
  return subtle().verify({name: "Ed25519"}, key, b64d(signatureText), message);
}
async function verifyPrekeyBundle(bundle, identity) {
  const required = ["protocol","version","one_id","revision","identity_key","signed_prekey","one_time_prekeys","bundle_signature"];
  if (!bundle || required.some(k => !(k in bundle)) ||
      Object.keys(bundle).some(k => !required.includes(k) && k !== "claim_protocol")) return false;
  if (bundle.claim_protocol !== undefined && bundle.claim_protocol !== "ocw-bft-prekey-claims-v1") return false;
  if (!identity || bundle.one_id !== identity.one_id ||
      bundle.protocol !== "ocw-one-messenger-prekey-bundle" || bundle.version !== 1 ||
      !Number.isSafeInteger(bundle.revision) || bundle.revision < 1) return false;
  try {
    if (b64d(bundle.identity_key).length !== 32 || !Array.isArray(bundle.one_time_prekeys) ||
        bundle.one_time_prekeys.length > 100) return false;
    const spk = bundle.signed_prekey;
    if (!spk || Object.keys(spk).sort().join(",") !==
        ["key_id","one_id","public_key","revision","signature"].sort().join(",") ||
        spk.one_id !== bundle.one_id || spk.revision !== bundle.revision ||
        !spk.key_id || b64d(spk.public_key).length !== 32) return false;
    const spkUnsigned = {...spk}; delete spkUnsigned.signature;
    if (!await verifyEd25519(identity.controller.public_key,
      concat(encoder.encode(X3DH_SPK_DOMAIN), encoder.encode(canonical(spkUnsigned))), spk.signature)) return false;
    const seen = new Set();
    for (const item of bundle.one_time_prekeys) {
      if (!item || Object.keys(item).sort().join(",") !== "key_id,public_key" ||
          !item.key_id || seen.has(item.key_id) || b64d(item.public_key).length !== 32) return false;
      seen.add(item.key_id);
    }
    const unsigned = {...bundle}; delete unsigned.bundle_signature;
    return await verifyEd25519(identity.controller.public_key,
      concat(encoder.encode(X3DH_BUNDLE_DOMAIN), encoder.encode(canonical(unsigned))), bundle.bundle_signature);
  } catch (_) { return false; }
}
async function createPrekeyBundle(identity, signController, revision = 1, oneTimeCount = 20) {
  if (!identity?.one_id || typeof signController !== "function" ||
      !Number.isSafeInteger(revision) || revision < 1 ||
      !Number.isSafeInteger(oneTimeCount) || oneTimeCount < 0 || oneTimeCount > 100) {
    throw new TypeError("invalid_prekey_bundle_options");
  }
  const identityDh = await generateX25519KeyPair();
  const signedPrekey = await generateX25519KeyPair();
  const unsignedSpk = {one_id: identity.one_id, revision,
    key_id: "spk-" + b64e((await sodiumReady()).randombytes_buf(12)),
    public_key: b64e(signedPrekey.publicKey)};
  const spkSignature = await signController(X3DH_SPK_DOMAIN, unsignedSpk);
  const opks = [];
  const privateOneTimePrekeys = {};
  for (let i = 0; i < oneTimeCount; i++) {
    const pair = await generateX25519KeyPair();
    const keyId = "opk-" + b64e((await sodiumReady()).randombytes_buf(12));
    opks.push({key_id: keyId, public_key: b64e(pair.publicKey)});
    privateOneTimePrekeys[keyId] = b64e(pair.privateKey);
  }
  const unsigned = {protocol:"ocw-one-messenger-prekey-bundle",version:1,
    claim_protocol:"ocw-bft-prekey-claims-v1",one_id:identity.one_id,revision,
    identity_key:b64e(identityDh.publicKey),
    signed_prekey:{...unsignedSpk,signature:spkSignature},
    one_time_prekeys:opks};
  const bundle = {...unsigned,bundle_signature:await signController(X3DH_BUNDLE_DOMAIN,unsigned)};
  return {bundle, privateKeys:{
    identity_private_key:b64e(identityDh.privateKey),
    signed_prekey_private_key:b64e(signedPrekey.privateKey),
    one_time_prekeys:privateOneTimePrekeys
  }};
}
const PREKEY_CLAIM_DOMAIN = "OCW-ONE-MESSENGER-PREKEY-CLAIM-V1\\n";
async function createPrekeyClaimRequest({requesterIdentity, targetOneId, revision,
  keyId, claimId = null, signController}) {
  if (!requesterIdentity?.one_id || typeof targetOneId !== "string" ||
      !Number.isSafeInteger(revision) || revision < 1 ||
      typeof keyId !== "string" || !keyId || typeof signController !== "function") {
    throw new TypeError("invalid_prekey_claim_options");
  }
  const sodium = await sodiumReady();
  const stableClaimId = claimId || b64e(sodium.randombytes_buf(24));
  if (stableClaimId.length < 16 || stableClaimId.length > 128) {
    throw new TypeError("invalid_prekey_claim_id");
  }
  const statement = {one_id:targetOneId,revision,key_id:keyId,
    claim_id:stableClaimId,requester_one_id:requesterIdentity.one_id};
  const requestSignature = await signController(PREKEY_CLAIM_DOMAIN,statement);
  return {...statement,requester_identity:requesterIdentity,
    request_signature:requestSignature};
}
async function initiatePrekeyHandshake({localIdentity, localIdentityDhPrivate, remoteIdentity,
  remoteBundle, sessionId, signController, oneTimePrekeyId = null}) {
  if (!await verifyPrekeyBundle(remoteBundle, remoteIdentity)) throw new Error("invalid_remote_prekey_bundle");
  const opks = new Map(remoteBundle.one_time_prekeys.map(item => [item.key_id, item.public_key]));
  const selected = oneTimePrekeyId ?? (opks.size ? [...opks.keys()].sort()[0] : null);
  if (selected !== null && !opks.has(selected)) throw new Error("one_time_prekey_unavailable");
  const ephemeral = await generateX25519KeyPair();
  const remoteIk = b64d(remoteBundle.identity_key);
  const remoteSpk = b64d(remoteBundle.signed_prekey.public_key);
  const parts = [
    await x25519(localIdentityDhPrivate, remoteSpk),
    await x25519(ephemeral.privateKey, remoteIk),
    await x25519(ephemeral.privateKey, remoteSpk)
  ];
  if (selected !== null) parts.push(await x25519(ephemeral.privateKey, b64d(opks.get(selected))));
  const rootSecret = await deriveX3dhRoot(parts, sessionId, localIdentity.one_id, remoteIdentity.one_id);
  const transcript = {
    protocol:"ocw-one-messenger-x3dh-handshake",version:1,session_id:sessionId,
    initiator_one_id:localIdentity.one_id,responder_one_id:remoteIdentity.one_id,
    responder_bundle_revision:remoteBundle.revision,
    responder_signed_prekey_id:remoteBundle.signed_prekey.key_id,
    responder_one_time_prekey_id:selected,
    initiator_ephemeral_key:b64e(ephemeral.publicKey),
    initiator_identity_key:b64e((await sodiumReady()).crypto_scalarmult_base(localIdentityDhPrivate))
  };
  transcript.initiator_signature = await signController(X3DH_HANDSHAKE_DOMAIN, transcript);
  for (const part of parts) part.fill(0);
  ephemeral.privateKey.fill(0);
  return {transcript, rootSecret};
}
async function respondPrekeyHandshake({transcript, localIdentity, localSignedPrekeyPrivate,
  localIdentityDhPrivate, localOneTimePrekeys, remoteIdentity, remoteBundle}) {
  const required = ["protocol","version","session_id","initiator_one_id","responder_one_id",
    "responder_bundle_revision","responder_signed_prekey_id","responder_one_time_prekey_id",
    "initiator_ephemeral_key","initiator_identity_key","initiator_signature"].sort();
  if (!transcript || Object.keys(transcript).sort().join(",") !== required.join(",")) throw new Error("malformed_x3dh_transcript");
  if (transcript.protocol !== "ocw-one-messenger-x3dh-handshake" || transcript.version !== 1 ||
      transcript.initiator_one_id !== remoteIdentity.one_id || transcript.responder_one_id !== localIdentity.one_id ||
      transcript.responder_bundle_revision !== remoteBundle.revision ||
      transcript.responder_signed_prekey_id !== remoteBundle.signed_prekey.key_id ||
      !await verifyPrekeyBundle(remoteBundle, localIdentity)) throw new Error("x3dh_identity_or_bundle_mismatch");
  const unsigned = {...transcript}; delete unsigned.initiator_signature;
  if (!await verifyEd25519(remoteIdentity.controller.public_key,
      concat(encoder.encode(X3DH_HANDSHAKE_DOMAIN), encoder.encode(canonical(unsigned))),
      transcript.initiator_signature)) throw new Error("x3dh_initiator_signature_invalid");
  const selected = transcript.responder_one_time_prekey_id;
  if (selected !== null && (!localOneTimePrekeys || !localOneTimePrekeys[selected])) throw new Error("one_time_prekey_missing_or_consumed");
  const ephemeral = b64d(transcript.initiator_ephemeral_key);
  const initiatorIk = b64d(transcript.initiator_identity_key);
  const parts = [
    await x25519(localSignedPrekeyPrivate, initiatorIk),
    await x25519(localIdentityDhPrivate, ephemeral),
    await x25519(localSignedPrekeyPrivate, ephemeral)
  ];
  if (selected !== null) parts.push(await x25519(b64d(localOneTimePrekeys[selected]), ephemeral));
  const rootSecret = await deriveX3dhRoot(parts, transcript.session_id, remoteIdentity.one_id, localIdentity.one_id);
  for (const part of parts) part.fill(0);
  if (selected !== null) delete localOneTimePrekeys[selected];
  return rootSecret;
}

async function initialRatchetMaterial(sharedSecret, sessionId) {
  if (sharedSecret.length !== 32) throw new TypeError("x3dh_root_must_be_32_bytes");
  const salt = await sha256(encoder.encode(sessionId));
  return hkdfSha256(sharedSecret, salt, encoder.encode(RATCHET_DOMAIN + "INITIAL"), 96);
}
async function chainStep(chainKey) {
  const sodium = await sodiumReady();
  return {
    messageKey: sodium.crypto_auth_hmacsha256(Uint8Array.of(1), chainKey),
    nextChainKey: sodium.crypto_auth_hmacsha256(Uint8Array.of(2), chainKey)
  };
}
async function rootStep(rootKey, dhOutput) {
  const material = await hkdfSha256(dhOutput, rootKey, encoder.encode(RATCHET_DOMAIN + "ROOT-STEP"), 64);
  return {rootKey:material.slice(0,32),chainKey:material.slice(32,64)};
}
async function aeadEncrypt(key, nonce, plaintext, aad) {
  const sodium = await sodiumReady();
  if (key.length !== 32 || nonce.length !== 12) throw new TypeError("invalid_chacha20poly1305_parameters");
  return sodium.crypto_aead_chacha20poly1305_ietf_encrypt(plaintext, aad, null, nonce, key);
}
async function aeadDecrypt(key, nonce, ciphertext, aad) {
  const sodium = await sodiumReady();
  if (key.length !== 32 || nonce.length !== 12) throw new TypeError("invalid_chacha20poly1305_parameters");
  return sodium.crypto_aead_chacha20poly1305_ietf_decrypt(null, ciphertext, aad, nonce, key);
}

class DoubleRatchetSession {
  constructor({sessionId,localOneId,remoteOneId,localDeviceId,remoteDeviceId,
    rootKey,sendChain,recvChain,localDhPrivate,remoteDhPublic=null,
    signLocal,verifyPeer,maxSkip=256,ns=0,nr=0,pn=0,skipped={}}) {
    if (!sessionId || !localOneId || !remoteOneId || !localDeviceId || !remoteDeviceId) throw new Error("ratchet_identity_required");
    for (const key of [rootKey,sendChain,recvChain,localDhPrivate]) if (key.length !== 32) throw new Error("invalid_ratchet_key_length");
    if (!Number.isSafeInteger(maxSkip) || maxSkip < 1 || maxSkip > 4096) throw new Error("invalid_max_skip");
    this.sessionId=sessionId; this.localOneId=localOneId; this.remoteOneId=remoteOneId;
    this.localDeviceId=localDeviceId; this.remoteDeviceId=remoteDeviceId;
    this.rootKey=rootKey; this.sendChain=sendChain; this.recvChain=recvChain;
    this.localDhPrivate=localDhPrivate; this.remoteDhPublic=remoteDhPublic;
    this.signLocal=signLocal; this.verifyPeer=verifyPeer; this.maxSkip=maxSkip;
    this.ns=ns; this.nr=nr; this.pn=pn; this.skipped={...skipped};
  }
  static async initialize({sharedSecret,sessionId,localOneId,remoteOneId,
    localDeviceId,remoteDeviceId,role,signLocal,verifyPeer,maxSkip=256}) {
    if (!["initiator","responder"].includes(role)) throw new Error("invalid_ratchet_role");
    const material=await initialRatchetMaterial(sharedSecret,sessionId);
    const localDh=await generateX25519KeyPair();
    const initiatorSend=material.slice(32,64), responderSend=material.slice(64,96);
    return new DoubleRatchetSession({
      sessionId,localOneId,remoteOneId,localDeviceId,remoteDeviceId,
      rootKey:material.slice(0,32),
      sendChain:role==="initiator"?initiatorSend:responderSend,
      recvChain:role==="initiator"?responderSend:initiatorSend,
      localDhPrivate:localDh.privateKey,signLocal,verifyPeer,maxSkip
    });
  }
  async _skipUntil(until,remoteKey) {
    if (until < this.nr || until-this.nr > this.maxSkip) throw new Error("ratchet_skip_limit_exceeded");
    const tag=b64e(remoteKey);
    while(this.nr<until) {
      const step=await chainStep(this.recvChain);
      this.recvChain=step.nextChainKey;
      this.skipped[tag+":"+this.nr]=b64e(step.messageKey);
      this.nr++;
    }
  }
  async _dhRatchet(remoteKey) {
    this.pn=this.ns; this.ns=0; this.nr=0; this.remoteDhPublic=remoteKey;
    let step=await rootStep(this.rootKey,await x25519(this.localDhPrivate,remoteKey));
    this.rootKey=step.rootKey; this.recvChain=step.chainKey;
    const local=await generateX25519KeyPair(); this.localDhPrivate=local.privateKey;
    step=await rootStep(this.rootKey,await x25519(this.localDhPrivate,remoteKey));
    this.rootKey=step.rootKey; this.sendChain=step.chainKey;
  }
  async rotateSendingKey() {
    if(!this.remoteDhPublic) throw new Error("ratchet_peer_key_not_received");
    this.pn=this.ns; this.ns=0;
    const local=await generateX25519KeyPair(); this.localDhPrivate=local.privateKey;
    const step=await rootStep(this.rootKey,await x25519(this.localDhPrivate,this.remoteDhPublic));
    this.rootKey=step.rootKey; this.sendChain=step.chainKey;
  }
  async encrypt(plaintext) {
    const sodium=await sodiumReady();
    const step=await chainStep(this.sendChain);
    const nonce=sodium.randombytes_buf(12);
    const header={
      protocol:"ocw-agent-double-ratchet",version:1,session_id:this.sessionId,
      sender_one_id:this.localOneId,recipient_one_id:this.remoteOneId,
      sender_device_id:this.localDeviceId,recipient_device_id:this.remoteDeviceId,
      dh:b64e(sodium.crypto_scalarmult_base(this.localDhPrivate)),
      pn:this.pn,n:this.ns,nonce:b64e(nonce)
    };
    const aad=encoder.encode(canonical(header));
    const ciphertext=await aeadEncrypt(step.messageKey,nonce,plaintext,aad);
    const unsigned={...header,ciphertext:b64e(ciphertext)};
    const signature=await this.signLocal(RATCHET_DOMAIN,unsigned);
    this.sendChain=step.nextChainKey; this.ns++;
    sodium.memzero(step.messageKey);
    return {...unsigned,signature};
  }
  async decrypt(envelope) {
    const required=["protocol","version","session_id","sender_one_id","recipient_one_id",
      "sender_device_id","recipient_device_id","dh","pn","n","nonce","ciphertext","signature"].sort();
    if(!envelope || Object.keys(envelope).sort().join(",")!==required.join(",")) throw new Error("malformed_ratchet_envelope");
    if(envelope.protocol!=="ocw-agent-double-ratchet"||envelope.version!==1||
      envelope.session_id!==this.sessionId||envelope.sender_one_id!==this.remoteOneId||
      envelope.recipient_one_id!==this.localOneId||envelope.sender_device_id!==this.remoteDeviceId||
      envelope.recipient_device_id!==this.localDeviceId) throw new Error("ratchet_identity_mismatch");
    const unsigned={...envelope}; delete unsigned.signature;
    if(!await this.verifyPeer(RATCHET_DOMAIN,unsigned,envelope.signature)) throw new Error("ratchet_signature_invalid");
    const remoteKey=b64d(envelope.dh);
    if(remoteKey.length!==32||![envelope.n,envelope.pn].every(v=>Number.isSafeInteger(v)&&v>=0)) throw new Error("invalid_ratchet_header");
    const skippedId=b64e(remoteKey)+":"+envelope.n;
    let messageKey;
    if(Object.hasOwn(this.skipped,skippedId)) {
      messageKey=b64d(this.skipped[skippedId]); delete this.skipped[skippedId];
    } else {
      if(!this.remoteDhPublic) this.remoteDhPublic=remoteKey;
      else if(b64e(remoteKey)!==b64e(this.remoteDhPublic)) {
        await this._skipUntil(envelope.pn,this.remoteDhPublic);
        await this._dhRatchet(remoteKey);
      }
      await this._skipUntil(envelope.n,remoteKey);
      const step=await chainStep(this.recvChain);
      messageKey=step.messageKey; this.recvChain=step.nextChainKey; this.nr++;
    }
    const header={};
    for(const key of ["protocol","version","session_id","sender_one_id","recipient_one_id",
      "sender_device_id","recipient_device_id","dh","pn","n","nonce"]) header[key]=envelope[key];
    try {
      const plaintext=await aeadDecrypt(messageKey,b64d(envelope.nonce),b64d(envelope.ciphertext),encoder.encode(canonical(header)));
      return plaintext;
    } finally { (await sodiumReady()).memzero(messageKey); }
  }
  static restoreState(state,{signLocal,verifyPeer,maxSkip=256}) {
    if (!state || state.protocol !== "ocw-browser-ratchet-state" || state.version !== 1 ||
        !state.session_id || !state.local_one_id || !state.remote_one_id ||
        !state.local_device_id || !state.remote_device_id ||
        !Number.isSafeInteger(state.ns) || state.ns < 0 ||
        !Number.isSafeInteger(state.nr) || state.nr < 0 ||
        !Number.isSafeInteger(state.pn) || state.pn < 0 ||
        !state.skipped || typeof state.skipped !== "object" || Array.isArray(state.skipped)) {
      throw new Error("invalid_browser_ratchet_state");
    }
    return new DoubleRatchetSession({
      sessionId:state.session_id,localOneId:state.local_one_id,remoteOneId:state.remote_one_id,
      localDeviceId:state.local_device_id,remoteDeviceId:state.remote_device_id,
      rootKey:b64d(state.root_key),sendChain:b64d(state.send_chain),recvChain:b64d(state.recv_chain),
      localDhPrivate:b64d(state.local_dh_private),
      remoteDhPublic:state.remote_dh_public ? b64d(state.remote_dh_public) : null,
      ns:state.ns,nr:state.nr,pn:state.pn,skipped:state.skipped,
      signLocal,verifyPeer,maxSkip
    });
  }
  exportState() {
    return {protocol:"ocw-browser-ratchet-state",version:1,session_id:this.sessionId,
      local_one_id:this.localOneId,remote_one_id:this.remoteOneId,
      local_device_id:this.localDeviceId,remote_device_id:this.remoteDeviceId,
      root_key:b64e(this.rootKey),send_chain:b64e(this.sendChain),recv_chain:b64e(this.recvChain),
      local_dh_private:b64e(this.localDhPrivate),remote_dh_public:this.remoteDhPublic?b64e(this.remoteDhPublic):null,
      ns:this.ns,nr:this.nr,pn:this.pn,skipped:this.skipped};
  }
}

async function durableRatchetTransition(session, operation, persist, restoreOptions) {
  if (!(session instanceof DoubleRatchetSession) || typeof operation !== "function" ||
      typeof persist !== "function") throw new TypeError("invalid_durable_ratchet_transition");
  const before = session.exportState();
  try {
    const result = await operation(session);
    const state = session.exportState();
    await persist(state);
    return {session, result, state};
  } catch (error) {
    try { error.restoredSession = DoubleRatchetSession.restoreState(before, restoreOptions); }
    catch (_) { /* Preserve the original persistence/crypto failure. */ }
    throw error;
  }
}

module.exports = {
  sodiumReady,canonical,b64e,b64d,concat,hkdfSha256,generateX25519KeyPair,x25519,
  deriveX3dhRoot,verifyPrekeyBundle,createPrekeyBundle,createPrekeyClaimRequest,initiatePrekeyHandshake,
  respondPrekeyHandshake,initialRatchetMaterial,chainStep,rootStep,aeadEncrypt,aeadDecrypt,
  DoubleRatchetSession,durableRatchetTransition,RATCHET_DOMAIN
};
