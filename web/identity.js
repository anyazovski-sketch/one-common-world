/* ONE ID browser custody and signing.
 * Private Ed25519 material is encrypted before persistence or export.
 * Controller key plaintext is imported as a non-extractable CryptoKey only
 * for the active session; it is never sent to the API.
 */
(() => {
  "use strict";

  const DB_NAME = "ocw-one-id";
  const DB_VERSION = 3;
  const MESSENGER_STORE = "messengerSecrets";
  const MESSENGER_VAULT_DOMAIN = "OCW-ONE-MESSENGER-LOCAL-VAULT-V1\\n";
  const DEVICE_STORE = "devices";
  const DEVICE_DOMAIN = "OCW-ONE-ID-DEVICE-CREDENTIAL-V1\n";
  const RATCHET_DOMAIN = "OCW-AGENT-DOUBLE-RATCHET-V1\n";
  const STORE = "identities";
  const KDF_ITERATIONS = 310000;
  const DOC_DOMAIN = "OCW-ONE-ID-DOC-V1\n";
  const LOGIN_DOMAIN = "OCW-ONE-ID-LOGIN-V1\n";
  const REQUEST_DOMAIN = "OCW-ONE-ID-REQUEST-V1\n";
  const REVOKE_DOMAIN = "OCW-ONE-ID-SESSION-REVOKE-V1\n";
  const encoder = new TextEncoder();
  let activeSession = null;

  function requireCrypto() {
    if (!window.isSecureContext || !window.crypto || !window.crypto.subtle) {
      throw new Error("secure_context_required");
    }
  }

  function canonical(value) {
    if (value === null || typeof value === "string" || typeof value === "boolean") {
      return JSON.stringify(value);
    }
    if (typeof value === "number") {
      if (!Number.isFinite(value)) throw new TypeError("Non-finite JSON number");
      return JSON.stringify(value);
    }
    if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
    if (typeof value === "object") {
      const keys = Object.keys(value).sort();
      return "{" + keys.map(key => JSON.stringify(key) + ":" + canonical(value[key])).join(",") + "}";
    }
    throw new TypeError("Unsupported canonical JSON value");
  }

  function b64url(bytes) {
    let binary = "";
    for (let i = 0; i < bytes.length; i += 0x8000) {
      binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    }
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }

  function fromB64url(value) {
    const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
    const binary = atob(normalized + "=".repeat((4 - normalized.length % 4) % 4));
    return Uint8Array.from(binary, char => char.charCodeAt(0));
  }

  function randomBytes(length) {
    return crypto.getRandomValues(new Uint8Array(length));
  }

  function base32(bytes) {
    const alphabet = "abcdefghijklmnopqrstuvwxyz234567";
    let output = "";
    let buffer = 0;
    let bits = 0;
    for (const byte of bytes) {
      buffer = (buffer << 8) | byte;
      bits += 8;
      while (bits >= 5) {
        bits -= 5;
        output += alphabet[(buffer >> bits) & 31];
        buffer &= (1 << bits) - 1;
      }
    }
    if (bits > 0) output += alphabet[(buffer << (5 - bits)) & 31];
    return output;
  }

  function nowIso() {
    return new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
  }

  function openDatabase() {
    return new Promise((resolve, reject) => {
      const request = indexedDB.open(DB_NAME, DB_VERSION);
      request.onupgradeneeded = () => {
        const db = request.result;
        if (!db.objectStoreNames.contains(STORE)) db.createObjectStore(STORE, {keyPath: "oneId"});
        if (!db.objectStoreNames.contains(DEVICE_STORE)) db.createObjectStore(DEVICE_STORE, {keyPath: "recordId"});
        if (!db.objectStoreNames.contains(MESSENGER_STORE)) db.createObjectStore(MESSENGER_STORE, {keyPath: "recordId"});
      };
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error || new Error("indexeddb_open_failed"));
      request.onblocked = () => reject(new Error("indexeddb_blocked"));
    });
  }

  async function dbPut(record) {
    const db = await openDatabase();
    try {
      await new Promise((resolve, reject) => {
        const tx = db.transaction(STORE, "readwrite");
        tx.objectStore(STORE).put(record);
        tx.oncomplete = resolve;
        tx.onerror = () => reject(tx.error || new Error("indexeddb_write_failed"));
        tx.onabort = () => reject(tx.error || new Error("indexeddb_write_aborted"));
      });
    } finally {
      db.close();
    }
  }

  async function dbGet(oneId) {
    const db = await openDatabase();
    try {
      return await new Promise((resolve, reject) => {
        const request = db.transaction(STORE, "readonly").objectStore(STORE).get(oneId);
        request.onsuccess = () => resolve(request.result || null);
        request.onerror = () => reject(request.error || new Error("indexeddb_read_failed"));
      });
    } finally {
      db.close();
    }
  }

  async function dbPutDevice(record) {
    const db = await openDatabase();
    try {
      await new Promise((resolve, reject) => {
        const tx = db.transaction(DEVICE_STORE, "readwrite");
        tx.objectStore(DEVICE_STORE).put(record);
        tx.oncomplete = resolve;
        tx.onerror = () => reject(tx.error || new Error("device_vault_write_failed"));
        tx.onabort = () => reject(tx.error || new Error("device_vault_write_aborted"));
      });
    } finally { db.close(); }
  }

  async function dbGetDevice(recordId) {
    const db = await openDatabase();
    try {
      return await new Promise((resolve, reject) => {
        const request = db.transaction(DEVICE_STORE, "readonly").objectStore(DEVICE_STORE).get(recordId);
        request.onsuccess = () => resolve(request.result || null);
        request.onerror = () => reject(request.error || new Error("device_vault_read_failed"));
      });
    } finally { db.close(); }
  }

  async function dbListDevices(oneId) {
    const db = await openDatabase();
    try {
      return await new Promise((resolve, reject) => {
        const request = db.transaction(DEVICE_STORE, "readonly").objectStore(DEVICE_STORE).getAll();
        request.onsuccess = () => resolve((request.result || []).filter(item => item.oneId === oneId));
        request.onerror = () => reject(request.error || new Error("device_vault_read_failed"));
      });
    } finally { db.close(); }
  }

  async function encryptWithDeviceKey(value, key, context) {
    const iv = randomBytes(12);
    const plaintext = value instanceof Uint8Array ? value : encoder.encode(JSON.stringify(value));
    const ciphertext = await crypto.subtle.encrypt(
      {name:"AES-GCM",iv,additionalData:encoder.encode("OCW-DEVICE-VAULT-V1\\n"+context)},
      key, plaintext);
    if (!(value instanceof Uint8Array)) plaintext.fill(0);
    return {format:"ocw-device-key-vault",version:1,cipher:"AES-256-GCM",
      context,iv:b64url(iv),ciphertext:b64url(new Uint8Array(ciphertext))};
  }

  async function decryptWithDeviceKey(record, key, context, asBytes=false) {
    if (!record || record.format !== "ocw-device-key-vault" || record.version !== 1 ||
        record.cipher !== "AES-256-GCM" || record.context !== context) {
      throw new Error("device_key_vault_invalid");
    }
    const plaintext = new Uint8Array(await crypto.subtle.decrypt(
      {name:"AES-GCM",iv:fromB64url(record.iv),
       additionalData:encoder.encode("OCW-DEVICE-VAULT-V1\\n"+context)},
      key,fromB64url(record.ciphertext)));
    if (asBytes) return plaintext;
    try { return JSON.parse(new TextDecoder().decode(plaintext)); }
    finally { plaintext.fill(0); }
  }

  async function dbPutMessengerSecret(record) {
    const db = await openDatabase();
    try {
      await new Promise((resolve, reject) => {
        const tx = db.transaction(MESSENGER_STORE, "readwrite");
        tx.objectStore(MESSENGER_STORE).put(record);
        tx.oncomplete = resolve;
        tx.onerror = () => reject(tx.error || new Error("messenger_vault_write_failed"));
        tx.onabort = () => reject(tx.error || new Error("messenger_vault_write_aborted"));
      });
    } finally { db.close(); }
  }

  async function dbGetMessengerSecret(recordId) {
    const db = await openDatabase();
    try {
      return await new Promise((resolve, reject) => {
        const request = db.transaction(MESSENGER_STORE, "readonly").objectStore(MESSENGER_STORE).get(recordId);
        request.onsuccess = () => resolve(request.result || null);
        request.onerror = () => reject(request.error || new Error("messenger_vault_read_failed"));
      });
    } finally { db.close(); }
  }

  async function encryptMessengerSecret(value, password, context) {
    const salt = randomBytes(16);
    const iv = randomBytes(12);
    const key = await deriveAesKey(password, salt);
    const additionalData = encoder.encode(MESSENGER_VAULT_DOMAIN + context);
    const plaintext = encoder.encode(JSON.stringify(value));
    const ciphertext = await crypto.subtle.encrypt({name:"AES-GCM",iv,additionalData},key,plaintext);
    plaintext.fill(0);
    return {protocol:"ocw-encrypted-messenger-vault",version:1,
      kdf:"PBKDF2-SHA-256",iterations:KDF_ITERATIONS,cipher:"AES-256-GCM",
      context,salt:b64url(salt),iv:b64url(iv),ciphertext:b64url(new Uint8Array(ciphertext))};
  }

  async function decryptMessengerSecret(record, password, context) {
    const encrypted = record?.encrypted;
    if (!encrypted || encrypted.protocol !== "ocw-encrypted-messenger-vault" ||
        encrypted.version !== 1 || encrypted.kdf !== "PBKDF2-SHA-256" ||
        encrypted.iterations !== KDF_ITERATIONS || encrypted.cipher !== "AES-256-GCM" ||
        encrypted.context !== context) throw new Error("messenger_vault_format_invalid");
    const key = await deriveAesKey(password,fromB64url(encrypted.salt));
    const additionalData = encoder.encode(MESSENGER_VAULT_DOMAIN + context);
    const plaintext = new Uint8Array(await crypto.subtle.decrypt(
      {name:"AES-GCM",iv:fromB64url(encrypted.iv),additionalData},
      key,fromB64url(encrypted.ciphertext)));
    try { return JSON.parse(new TextDecoder().decode(plaintext)); }
    finally { plaintext.fill(0); }
  }

  async function saveMessengerSecrets(deviceId, password, secrets) {
    if (!activeSession) throw new Error("login_required");
    if (typeof password !== "string" || password.length < 14) throw new Error("device_password_too_short");
    const recordId = activeSession.oneId + ":" + deviceId;
    const device = await dbGetDevice(recordId);
    if (!device || !device.enrolledAtBft) throw new Error("device_not_enrolled");
    const context = "messenger:" + recordId;
    const encrypted = await encryptMessengerSecret(secrets,password,context);
    await dbPutMessengerSecret({recordId,oneId:activeSession.oneId,deviceId,
      encrypted,updatedAt:Date.now(),vaultVersion:1});
    return {deviceId,encrypted:true};
  }

  async function loadMessengerSecrets(deviceId, password) {
    if (!activeSession) throw new Error("login_required");
    const recordId = activeSession.oneId + ":" + deviceId;
    const record = await dbGetMessengerSecret(recordId);
    if (!record) throw new Error("messenger_keys_not_found");
    return decryptMessengerSecret(record,password,"messenger:"+recordId);
  }

  async function signProtocol(domain, value) {
    if (!activeSession || typeof domain !== "string" || !domain ||
        !value || typeof value !== "object" || Object.prototype.hasOwnProperty.call(value,"signature") ||
        Object.prototype.hasOwnProperty.call(value,"bundle_signature") ||
        Object.prototype.hasOwnProperty.call(value,"initiator_signature")) {
      throw new Error("protocol_signing_context_invalid");
    }
    const signature = new Uint8Array(await crypto.subtle.sign(
      {name:"Ed25519"},activeSession.controllerKey,
      encoder.encode(domain+canonical(value))));
    return b64url(signature);
  }

  function getActiveIdentityDocument() {
    return activeSession?.document ? structuredClone(activeSession.document) : null;
  }

  async function createDeviceCredential(label, devicePassword) {
    requireCrypto();
    if (!activeSession) throw new Error("login_required");
    if (typeof label !== "string" || !label.trim() || label.trim().length > 128) {
      throw new Error("invalid_device_label");
    }
    if (typeof devicePassword !== "string" || devicePassword.length < 14) {
      throw new Error("device_password_too_short");
    }
    const oneId = activeSession.oneId;
    const pair = await crypto.subtle.generateKey({name: "Ed25519"}, true, ["sign", "verify"]);
    const publicText = await publicKeyText(pair.publicKey);
    const deviceId = "device-" + base32(randomBytes(16));
    const unsigned = {
      protocol: "ocw-one-id-device",
      version: 1,
      one_id: oneId,
      device_id: deviceId,
      label: label.trim(),
      device_signing_public_key: publicText,
      created_at: Math.floor(Date.now() / 1000)
    };
    const signature = new Uint8Array(await crypto.subtle.sign(
      {name: "Ed25519"}, activeSession.controllerKey,
      encoder.encode(DEVICE_DOMAIN + canonical(unsigned))));
    const credential = {...unsigned, controller_signature: b64url(signature)};
    const privatePkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey));
    let encryptedPrivateKey;
    try {
      encryptedPrivateKey = await encryptPkcs8(
        privatePkcs8, devicePassword, "device:" + oneId + ":" + deviceId);
    } finally {
      privatePkcs8.fill(0);
    }
    await dbPutDevice({
      recordId: oneId + ":" + deviceId,
      oneId,
      deviceId,
      credential,
      encryptedPrivateKey,
      enrolledAtBft: null,
      vaultVersion: 1
    });
    return {credential, deviceId, storedLocally: true, enrolled: false};
  }


  async function createAutomaticDeviceCredential(label) {
    requireCrypto();
    if (!activeSession) throw new Error("login_required");
    const safeLabel = (label || "ONE Messenger browser").trim().slice(0,128);
    const oneId = activeSession.oneId;
    const pair = await crypto.subtle.generateKey({name:"Ed25519"},true,["sign","verify"]);
    const vaultKey = await crypto.subtle.generateKey({name:"AES-GCM",length:256},false,["encrypt","decrypt"]);
    const publicText = await publicKeyText(pair.publicKey);
    const deviceId = "device-" + base32(randomBytes(16));
    const unsigned = {protocol:"ocw-one-id-device",version:1,one_id:oneId,device_id:deviceId,
      label:safeLabel,device_signing_public_key:publicText,created_at:Math.floor(Date.now()/1000)};
    const signature = new Uint8Array(await crypto.subtle.sign(
      {name:"Ed25519"},activeSession.controllerKey,
      encoder.encode(DEVICE_DOMAIN+canonical(unsigned))));
    const credential = {...unsigned,controller_signature:b64url(signature)};
    const privatePkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8",pair.privateKey));
    let encryptedPrivateKey;
    try { encryptedPrivateKey = await encryptWithDeviceKey(
      privatePkcs8,vaultKey,"device:"+oneId+":"+deviceId); }
    finally { privatePkcs8.fill(0); }
    await dbPutDevice({recordId:oneId+":"+deviceId,oneId,deviceId,credential,
      encryptedPrivateKey,vaultKey,enrolledAtBft:null,vaultVersion:2});
    return {credential,deviceId,storedLocally:true,enrolled:false};
  }

  async function unlockAutomaticDevice(deviceId) {
    requireCrypto();
    if (!activeSession) throw new Error("login_required");
    const record = await dbGetDevice(activeSession.oneId+":"+deviceId);
    if (!record || !record.enrolledAtBft || !record.vaultKey) throw new Error("device_not_enrolled");
    const pkcs8 = await decryptWithDeviceKey(record.encryptedPrivateKey,record.vaultKey,
      "device:"+activeSession.oneId+":"+deviceId,true);
    try {
      const signingKey = await crypto.subtle.importKey("pkcs8",pkcs8,{name:"Ed25519"},false,["sign"]);
      activeSession.deviceSigningKeys.set(deviceId,signingKey);
    } finally { pkcs8.fill(0); }
    return {deviceId,oneId:activeSession.oneId,unlocked:true,credential:record.credential};
  }

  async function saveMessengerSecretsAutomatic(deviceId, secrets) {
    if (!activeSession) throw new Error("login_required");
    const recordId = activeSession.oneId+":"+deviceId;
    const device = await dbGetDevice(recordId);
    if (!device?.enrolledAtBft || !device.vaultKey) throw new Error("device_not_enrolled");
    const context = "messenger:"+recordId;
    const encrypted = await encryptWithDeviceKey(secrets,device.vaultKey,context);
    await dbPutMessengerSecret({recordId,oneId:activeSession.oneId,deviceId,
      encrypted,updatedAt:Date.now(),vaultVersion:2});
    return {deviceId,encrypted:true};
  }

  async function loadMessengerSecretsAutomatic(deviceId) {
    if (!activeSession) throw new Error("login_required");
    const recordId = activeSession.oneId+":"+deviceId;
    const device = await dbGetDevice(recordId);
    const stored = await dbGetMessengerSecret(recordId);
    if (!device?.vaultKey || !stored) throw new Error("messenger_keys_not_found");
    return decryptWithDeviceKey(stored.encrypted,device.vaultKey,"messenger:"+recordId);
  }

  async function listLocalDevices() {
    if (!activeSession) throw new Error("login_required");
    return (await dbListDevices(activeSession.oneId)).map(item => ({
      deviceId:item.deviceId,enrolled:Boolean(item.enrolledAtBft),
      automatic:Boolean(item.vaultKey),credential:item.credential
    }));
  }

  async function unlockDevice(deviceId, devicePassword) {
    requireCrypto();
    if (!activeSession) throw new Error("login_required");
    if (typeof devicePassword !== "string" || !devicePassword) {
      throw new Error("device_password_required");
    }
    const record = await dbGetDevice(activeSession.oneId + ":" + deviceId);
    if (!record || !record.enrolledAtBft) throw new Error("device_not_enrolled");
    const pkcs8 = await decryptPkcs8(
      record.encryptedPrivateKey, devicePassword,
      "device:" + activeSession.oneId + ":" + deviceId);
    try {
      const signingKey = await crypto.subtle.importKey(
        "pkcs8", pkcs8, {name: "Ed25519"}, false, ["sign"]);
      activeSession.deviceSigningKeys.set(deviceId, signingKey);
    } finally { pkcs8.fill(0); }
    return {deviceId, oneId: activeSession.oneId, unlocked: true,
      credential: record.credential};
  }

  async function signRatchetEnvelope(deviceId, unsignedEnvelope) {
    if (!activeSession || !activeSession.deviceSigningKeys) throw new Error("login_required");
    const key = activeSession.deviceSigningKeys.get(deviceId);
    if (!key) throw new Error("device_key_locked");
    if (!unsignedEnvelope || typeof unsignedEnvelope !== "object" ||
        unsignedEnvelope.protocol !== "ocw-agent-double-ratchet" ||
        unsignedEnvelope.sender_one_id !== activeSession.oneId ||
        unsignedEnvelope.sender_device_id !== deviceId ||
        Object.prototype.hasOwnProperty.call(unsignedEnvelope, "signature")) {
      throw new Error("ratchet_envelope_identity_invalid");
    }
    const signature = new Uint8Array(await crypto.subtle.sign(
      {name: "Ed25519"}, key,
      encoder.encode(RATCHET_DOMAIN + canonical(unsignedEnvelope))));
    return {...unsignedEnvelope, signature: b64url(signature)};
  }

  async function verifyRatchetEnvelope(envelope, deviceCredential) {
    if (!envelope || !deviceCredential ||
        envelope.protocol !== "ocw-agent-double-ratchet" ||
        envelope.sender_one_id !== deviceCredential.one_id ||
        envelope.sender_device_id !== deviceCredential.device_id) return false;
    try {
      const publicKey = await crypto.subtle.importKey(
        "raw", fromB64url(deviceCredential.device_signing_public_key),
        {name: "Ed25519"}, false, ["verify"]);
      const unsigned = {};
      for (const [key, value] of Object.entries(envelope)) {
        if (key !== "signature") unsigned[key] = value;
      }
      return crypto.subtle.verify(
        {name: "Ed25519"}, publicKey, fromB64url(envelope.signature),
        encoder.encode(RATCHET_DOMAIN + canonical(unsigned)));
    } catch (_) { return false; }
  }

  async function markDeviceEnrolled(deviceId, bftResult) {
    if (!activeSession) throw new Error("login_required");
    if (!bftResult || !["finalized", "already_finalized"].includes(bftResult.status)) {
      throw new Error("device_enrollment_not_finalized");
    }
    const recordId = activeSession.oneId + ":" + deviceId;
    const record = await dbGetDevice(recordId);
    if (!record) throw new Error("device_vault_record_missing");
    await dbPutDevice({...record, enrolledAtBft: Date.now(), bftResult});
    return {deviceId, enrolled: true};
  }

  async function getEnrolledDeviceCredential(deviceId) {
    if (!activeSession) throw new Error("login_required");
    const record = await dbGetDevice(activeSession.oneId + ":" + deviceId);
    if (!record || !record.enrolledAtBft) throw new Error("device_not_enrolled");
    return record.credential;
  }

  async function deriveAesKey(password, salt) {
    const material = await crypto.subtle.importKey(
      "raw", encoder.encode(password), "PBKDF2", false, ["deriveKey"]);
    return crypto.subtle.deriveKey(
      {name: "PBKDF2", hash: "SHA-256", salt, iterations: KDF_ITERATIONS},
      material, {name: "AES-GCM", length: 256}, false, ["encrypt", "decrypt"]);
  }

  async function encryptPkcs8(pkcs8, password, context) {
    const salt = randomBytes(16);
    const iv = randomBytes(12);
    const key = await deriveAesKey(password, salt);
    const additionalData = encoder.encode("OCW-ONE-ID-KEY-V1\\n" + context);
    const ciphertext = await crypto.subtle.encrypt({name: "AES-GCM", iv, additionalData}, key, pkcs8);
    return {
      format: "ocw-encrypted-ed25519-pkcs8",
      version: 1,
      kdf: "PBKDF2-SHA-256",
      iterations: KDF_ITERATIONS,
      cipher: "AES-256-GCM",
      context,
      salt: b64url(salt),
      iv: b64url(iv),
      ciphertext: b64url(new Uint8Array(ciphertext))
    };
  }

  async function decryptPkcs8(encrypted, password, expectedContext) {
    if (!encrypted || encrypted.format !== "ocw-encrypted-ed25519-pkcs8" ||
        encrypted.version !== 1 || encrypted.kdf !== "PBKDF2-SHA-256" ||
        encrypted.cipher !== "AES-256-GCM" || encrypted.iterations !== KDF_ITERATIONS ||
        encrypted.context !== expectedContext) {
      throw new Error("unsupported_local_key_vault");
    }
    const key = await deriveAesKey(password, fromB64url(encrypted.salt));
    const additionalData = encoder.encode("OCW-ONE-ID-KEY-V1\\n" + expectedContext);
    return new Uint8Array(await crypto.subtle.decrypt(
      {name: "AES-GCM", iv: fromB64url(encrypted.iv), additionalData},
      key, fromB64url(encrypted.ciphertext)));
  }

  async function publicKeyText(publicKey) {
    return b64url(new Uint8Array(await crypto.subtle.exportKey("raw", publicKey)));
  }

  function makeDownload(filename, value) {
    const blob = new Blob([JSON.stringify(value, null, 2) + "\n"], {type: "application/json"});
    return {filename, url: URL.createObjectURL(blob), payload: value};
  }

  async function createIdentity(options) {
    requireCrypto();
    if (!["human", "ai_agent"].includes(options.participantType)) throw new Error("invalid_participant_type");
    if (!options.displayName || options.displayName.trim().length < 1 ||
        options.displayName.trim().length > 128) throw new Error("invalid_display_name");
    if (options.controllerPassword.length < 14) throw new Error("controller_password_too_short");
    if (options.controllerPassword !== options.controllerConfirmation) throw new Error("controller_password_mismatch");
    const guardianPasswords = options.guardianPasswords;
    if (guardianPasswords !== undefined &&
        (!Array.isArray(guardianPasswords) || guardianPasswords.length !== 3 ||
         guardianPasswords.some(password => typeof password !== "string" || password.length < 14))) {
      throw new Error("guardian_password_too_short");
    }
    if (guardianPasswords && new Set(guardianPasswords).size !== 3) {
      throw new Error("guardian_passwords_must_differ");
    }

    const controllerPair = await crypto.subtle.generateKey({name: "Ed25519"}, true, ["sign", "verify"]);
    const oneId = "one:" + base32(randomBytes(32));
    const controllerPkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", controllerPair.privateKey));
    const controllerEncrypted = await encryptPkcs8(controllerPkcs8, options.controllerPassword, "controller:" + oneId);
    const controllerSigningKey = await crypto.subtle.importKey(
      "pkcs8", controllerPkcs8, {name: "Ed25519"}, false, ["sign"]);
    controllerPkcs8.fill(0);
    const controllerPublic = await publicKeyText(controllerPair.publicKey);

    const guardianRecords = [];
    const guardianDownloads = [];
    const encryptedGuardianKeys = [];
    for (let index = 0; index < 3; index += 1) {
      const pair = await crypto.subtle.generateKey({name: "Ed25519"}, true, ["sign", "verify"]);
      const guardianId = "guardian-" + (index + 1);
      const publicText = await publicKeyText(pair.publicKey);
      const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey));
      const encryptedForLocalVault = await encryptPkcs8(
        pkcs8, options.controllerPassword, "guardian-vault:" + oneId + ":" + guardianId);
      encryptedGuardianKeys.push({guardian_id: guardianId, encrypted_private_key: encryptedForLocalVault});
      const encryptedKey = guardianPasswords
        ? await encryptPkcs8(pkcs8, guardianPasswords[index], "guardian:" + oneId + ":" + guardianId)
        : null;
      pkcs8.fill(0);
      guardianRecords.push({guardian_id: guardianId, public_key: publicText});
      if (encryptedKey) guardianDownloads.push({
        filename: "one-id-" + guardianId + ".guardian.json",
        payload: {
          format: "ocw-one-id-guardian-custody",
          version: 1,
          one_id: oneId,
          guardian_id: guardianId,
          public_key: publicText,
          encrypted_private_key: encryptedKey,
          notice: "Give this encrypted file and its passphrase only to the named independent recovery guardian. Do not keep all guardian files and passphrases together."
        }
      });
    }

    const timestamp = nowIso();
    const document = {
      protocol: "ocw",
      protocol_version: "0.1.0",
      one_id: oneId,
      revision: 1,
      participant_type: options.participantType,
      created_at: timestamp,
      updated_at: timestamp,
      controller: {
        key_id: "controller-1",
        algorithm: "Ed25519",
        encoding: "base64url-nopad",
        public_key: controllerPublic
      },
      recovery: {threshold: 2, guardians: guardianRecords},
      display_name: options.displayName.trim()
    };
    const signature = new Uint8Array(await crypto.subtle.sign(
      {name: "Ed25519"}, controllerSigningKey,
      encoder.encode(DOC_DOMAIN + canonical(document))));
    document.signature = {
      algorithm: "Ed25519",
      encoding: "base64url-nopad",
      value: b64url(signature)
    };

    await dbPut({
      oneId: document.one_id,
      document,
      encryptedControllerKey: controllerEncrypted,
      encryptedGuardianKeys,
      createdAt: Date.now(),
      vaultVersion: 1
    });

    const downloadLinks = guardianDownloads.map(item => makeDownload(item.filename, item.payload));
    return {document, guardianFiles: downloadLinks, recoverySetupAvailable: true};
  }

  async function exportRecoveryGuardianFiles(oneId, controllerPassword, guardianPasswords) {
    requireCrypto();
    if (!Array.isArray(guardianPasswords) || guardianPasswords.length !== 3 ||
        guardianPasswords.some(password => typeof password !== "string" || password.length < 14)) {
      throw new Error("guardian_password_too_short");
    }
    if (new Set(guardianPasswords).size !== 3) throw new Error("guardian_passwords_must_differ");
    const record = await dbGet(oneId);
    if (!record || !Array.isArray(record.encryptedGuardianKeys) || record.encryptedGuardianKeys.length !== 3) {
      throw new Error("recovery_material_not_found");
    }
    const files = [];
    for (let index = 0; index < 3; index += 1) {
      const item = record.encryptedGuardianKeys[index];
      const pkcs8 = await decryptPkcs8(item.encrypted_private_key, controllerPassword,
        "guardian-vault:" + oneId + ":" + item.guardian_id);
      try {
        const encrypted = await encryptPkcs8(pkcs8, guardianPasswords[index],
          "guardian:" + oneId + ":" + item.guardian_id);
        const guardian = record.document.recovery.guardians.find(entry => entry.guardian_id === item.guardian_id);
        if (!guardian) throw new Error("recovery_policy_invalid");
        files.push(makeDownload("one-id-" + item.guardian_id + ".guardian.json", {
          format: "ocw-one-id-guardian-custody", version: 1, one_id: oneId,
          guardian_id: item.guardian_id, public_key: guardian.public_key,
          encrypted_private_key: encrypted,
          notice: "Give this encrypted file and its passphrase only to the named independent recovery guardian. Do not keep all guardian files and passphrases together."
        }));
      } finally { pkcs8.fill(0); }
    }
    return files;
  }


  async function exportRecoveryGuardianFilesForEmail(oneId, controllerPassword) {
    requireCrypto();
    const record = await dbGet(oneId);
    if (!record || !Array.isArray(record.encryptedGuardianKeys) || record.encryptedGuardianKeys.length !== 3) {
      throw new Error("recovery_material_not_found");
    }
    const files = [];
    for (const item of record.encryptedGuardianKeys) {
      const pkcs8 = await decryptPkcs8(item.encrypted_private_key, controllerPassword,
        "guardian-vault:" + oneId + ":" + item.guardian_id);
      try {
        const encrypted = await encryptPkcs8(pkcs8, controllerPassword,
          "guardian-email:" + oneId + ":" + item.guardian_id);
        const guardian = record.document.recovery.guardians.find(entry => entry.guardian_id === item.guardian_id);
        if (!guardian) throw new Error("recovery_policy_invalid");
        files.push(makeDownload("one-id-" + item.guardian_id + ".guardian.json", {
          format: "ocw-one-id-guardian-custody", version: 1, one_id: oneId,
          guardian_id: item.guardian_id, public_key: guardian.public_key,
          encrypted_private_key: encrypted,
          notice: "Encrypted in browser with the ONE ID local-vault password. Keep this passphrase separately and distribute the three files to independent recovery guardians."
        }));
      } finally { pkcs8.fill(0); }
    }
    return files;
  }

  async function getLocalIdentity(oneId) {
    const record = await dbGet(oneId);
    return record ? record.document : null;
  }

  async function registerIdentity(apiBase, document) {
    const response = await fetch(apiBase + "/v1/identity/register", {
      method: "POST",
      headers: {"Accept": "application/json", "Content-Type": "application/json"},
      body: JSON.stringify({document}),
      cache: "no-store",
      credentials: "omit",
      signal: AbortSignal.timeout(45000)
    });
    const result = await response.json();
    if (!response.ok || !["finalized", "already_finalized"].includes(result.status)) {
      throw new Error(result.error || "registration_not_finalized");
    }
    return result;
  }

  async function signedFetch(apiBase, path, options = {}) {
    if (!activeSession) throw new Error("login_required");
    const method = (options.method || "POST").toUpperCase();
    const body = options.body === undefined ? {} : options.body;
    const timestamp = Math.floor(Date.now() / 1000);
    const nonce = b64url(randomBytes(24));
    const bodyHash = b64url(new Uint8Array(await crypto.subtle.digest(
      "SHA-256", encoder.encode(canonical(body)))));
    const signed = {
      one_id: activeSession.oneId,
      method,
      path,
      body_sha256: bodyHash,
      timestamp,
      nonce
    };
    const signature = new Uint8Array(await crypto.subtle.sign(
      {name: "Ed25519"}, activeSession.controllerKey,
      encoder.encode(REQUEST_DOMAIN + canonical(signed))));
    const headers = new Headers(options.headers || {});
    headers.set("Accept", "application/json");
    headers.set("Content-Type", "application/json");
    headers.set("Authorization", "Bearer " + activeSession.accessToken);
    headers.set("X-OCW-Request-Method", method);
    headers.set("X-OCW-Request-Path", path);
    headers.set("X-OCW-Request-Timestamp", String(timestamp));
    headers.set("X-OCW-Request-Nonce", nonce);
    headers.set("X-OCW-Request-Signature", b64url(signature));
    const response = await fetch(apiBase + path, {
      method, headers, body: JSON.stringify(body), cache: "no-store",
      credentials: "omit", signal: AbortSignal.timeout(15000)
    });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || "signed_request_rejected");
    return result;
  }

  async function login(apiBase, oneId, password) {
    requireCrypto();
    const record = await dbGet(oneId);
    if (!record || !record.document || !record.encryptedControllerKey) {
      throw new Error("local_identity_not_found");
    }
    const pkcs8 = await decryptPkcs8(record.encryptedControllerKey, password, "controller:" + oneId);
    let controllerKey;
    try {
      controllerKey = await crypto.subtle.importKey(
        "pkcs8", pkcs8, {name: "Ed25519"}, false, ["sign"]);
    } finally {
      pkcs8.fill(0);
    }

    const challengeResponse = await fetch(apiBase + "/v1/identity/login/challenge", {
      method: "POST",
      headers: {"Accept": "application/json", "Content-Type": "application/json"},
      body: JSON.stringify({one_id: oneId}),
      cache: "no-store", credentials: "omit",
      signal: AbortSignal.timeout(10000)
    });
    const challengeResult = await challengeResponse.json();
    if (!challengeResponse.ok) throw new Error(challengeResult.error || "challenge_rejected");
    const challengeSignature = new Uint8Array(await crypto.subtle.sign(
      {name: "Ed25519"}, controllerKey,
      encoder.encode(LOGIN_DOMAIN + canonical(challengeResult.challenge))));
    const verifyResponse = await fetch(apiBase + "/v1/identity/login/verify", {
      method: "POST",
      headers: {"Accept": "application/json", "Content-Type": "application/json"},
      body: JSON.stringify({
        challenge_id: challengeResult.challenge_id,
        signature: b64url(challengeSignature)
      }),
      cache: "no-store", credentials: "omit",
      signal: AbortSignal.timeout(10000)
    });
    const session = await verifyResponse.json();
    if (!verifyResponse.ok || session.authenticated !== true || session.one_id !== oneId) {
      throw new Error(session.error || "login_rejected");
    }
    activeSession = {
      oneId,
      document: record.document,
      controllerKey,
      accessToken: session.access_token,
      expiresAt: session.expires_at,
      deviceSigningKeys: new Map()
    };
    try {
      const proof = await signedFetch(apiBase, "/v1/identity/request/verify", {
        method: "POST", body: {operation: "session.proof"}
      });
      if (typeof window.dispatchEvent === "function" && typeof CustomEvent === "function") {
        window.dispatchEvent(new CustomEvent("ocw:identity-session-ready", {detail: {oneId}}));
      }
      return {oneId, expiresAt: session.expires_at, signedRequestVerified: proof.accepted === true};
    } catch (error) {
      activeSession = null;
      throw error;
    }
  }

  async function recoverIdentity(apiBase, previousDocument, newControllerPassword, guardianCustodyFiles) {
    requireCrypto();
    if (typeof apiBase !== "string" || !apiBase.trim()) throw new Error("api_endpoint_required");
    if (!previousDocument || typeof previousDocument.one_id !== "string" ||
        !previousDocument.recovery || !Array.isArray(previousDocument.recovery.guardians)) {
      throw new Error("previous_identity_document_invalid");
    }
    if (typeof newControllerPassword !== "string" || newControllerPassword.length < 14) {
      throw new Error("controller_password_too_short");
    }
    const policy = previousDocument.recovery;
    const threshold = policy.threshold;
    if (!Number.isInteger(threshold) || threshold < 1 || threshold > policy.guardians.length) {
      throw new Error("recovery_policy_invalid");
    }
    if (!Array.isArray(guardianCustodyFiles)) throw new Error("guardian_files_required");

    const controllerPair = await crypto.subtle.generateKey(
      {name: "Ed25519"}, true, ["sign", "verify"]);
    const controllerPublic = await publicKeyText(controllerPair.publicKey);
    const timestamp = nowIso();
    const nonce = b64url(randomBytes(32));
    const previousHash = b64url(new Uint8Array(await crypto.subtle.digest(
      "SHA-256", encoder.encode(canonical(previousDocument)))));
    const statement = {
      one_id: previousDocument.one_id,
      previous_revision: previousDocument.revision,
      new_revision: previousDocument.revision + 1,
      previous_document_hash: previousHash,
      new_controller_public_key: controllerPublic,
      nonce,
      issued_at: timestamp
    };
    const recoveryMessage = encoder.encode(
      "OCW-ONE-ID-RECOVERY-V1\n" + canonical(statement));
    const allowed = new Map(policy.guardians.map(item => [item.guardian_id, item.public_key]));
    const seen = new Set();
    const approvals = [];

    for (const entry of guardianCustodyFiles) {
      const payload = entry && entry.payload;
      const password = entry && entry.passphrase;
      if (!payload || payload.format !== "ocw-one-id-guardian-custody" ||
          payload.version !== 1 || payload.one_id !== previousDocument.one_id ||
          typeof payload.guardian_id !== "string" || typeof password !== "string") {
        throw new Error("guardian_file_invalid");
      }
      const guardianId = payload.guardian_id;
      if (seen.has(guardianId) || allowed.get(guardianId) !== payload.public_key) {
        throw new Error("guardian_file_not_in_identity_policy");
      }
      const pkcs8 = await decryptPkcs8(
        payload.encrypted_private_key, password,
        "guardian:" + previousDocument.one_id + ":" + guardianId);
      let guardianKey;
      try {
        guardianKey = await crypto.subtle.importKey(
          "pkcs8", pkcs8, {name: "Ed25519"}, false, ["sign"]);
      } finally {
        pkcs8.fill(0);
      }
      const signature = new Uint8Array(await crypto.subtle.sign(
        {name: "Ed25519"}, guardianKey, recoveryMessage));
      approvals.push({guardian_id: guardianId, signature: b64url(signature)});
      seen.add(guardianId);
    }
    if (approvals.length < threshold) throw new Error("recovery_threshold_not_met");

    const unsigned = {};
    for (const [key, value] of Object.entries(previousDocument)) {
      if (key !== "signature") unsigned[key] = value;
    }
    unsigned.revision = previousDocument.revision + 1;
    unsigned.updated_at = timestamp;
    unsigned.controller = {
      key_id: "controller-" + unsigned.revision,
      algorithm: "Ed25519",
      encoding: "base64url-nopad",
      public_key: controllerPublic
    };
    unsigned.transition = {
      type: "threshold_recovery",
      previous_document_hash: previousHash,
      nonce,
      issued_at: timestamp,
      approvals
    };
    const controllerPkcs8 = new Uint8Array(
      await crypto.subtle.exportKey("pkcs8", controllerPair.privateKey));
    const encryptedControllerKey = await encryptPkcs8(
      controllerPkcs8, newControllerPassword, "controller:" + previousDocument.one_id);
    const signingKey = await crypto.subtle.importKey(
      "pkcs8", controllerPkcs8, {name: "Ed25519"}, false, ["sign"]);
    controllerPkcs8.fill(0);
    const docSignature = new Uint8Array(await crypto.subtle.sign(
      {name: "Ed25519"}, signingKey,
      encoder.encode(DOC_DOMAIN + canonical(unsigned))));
    const recoveredDocument = {
      ...unsigned,
      signature: {
        algorithm: "Ed25519",
        encoding: "base64url-nopad",
        value: b64url(docSignature)
      }
    };

    const response = await fetch(apiBase.replace(/\/+$/, "") + "/v1/identity/recovery", {
      method: "POST",
      headers: {"Accept": "application/json", "Content-Type": "application/json"},
      body: JSON.stringify({document: recoveredDocument, request_id: nonce}),
      cache: "no-store",
      credentials: "omit",
      signal: AbortSignal.timeout(45000)
    });
    const result = await response.json();
    if (!response.ok || !["finalized", "already_finalized"].includes(result.status)) {
      throw new Error(result.error || "recovery_not_finalized");
    }
    await dbPut({
      oneId: previousDocument.one_id,
      document: recoveredDocument,
      encryptedControllerKey,
      createdAt: Date.now(),
      vaultVersion: 1
    });
    activeSession = null;
    return {document: recoveredDocument, result};
  }

  async function logout(apiBase) {
    const session = activeSession;
    if (!session) return;
    try {
      if (typeof apiBase === "string" && apiBase.trim()) {
        const timestamp = Math.floor(Date.now() / 1000);
        const nonce = b64url(randomBytes(24));
        const tokenDigest = new Uint8Array(await crypto.subtle.digest(
          "SHA-256", encoder.encode(session.accessToken)));
        const tokenHash = Array.from(tokenDigest)
          .map(value => value.toString(16).padStart(2, "0")).join("");
        const statement = {
          one_id: session.oneId,
          token_hash: tokenHash,
          timestamp,
          nonce
        };
        const signature = new Uint8Array(await crypto.subtle.sign(
          {name: "Ed25519"}, session.controllerKey,
          encoder.encode(REVOKE_DOMAIN + canonical(statement))));
        const response = await fetch(apiBase.replace(/\/+$/, "") + "/v1/identity/logout", {
          method: "POST",
          headers: {
            "Accept": "application/json",
            "Content-Type": "application/json",
            "Authorization": "Bearer " + session.accessToken
          },
          body: JSON.stringify({statement, signature: b64url(signature)}),
          cache: "no-store",
          credentials: "omit",
          signal: AbortSignal.timeout(45000)
        });
        const result = await response.json();
        if (!response.ok || result.revoked !== true) {
          throw new Error(result.error || "session_revocation_failed");
        }
      }
    } finally {
      activeSession = null;
    }
  }

  window.OCWIdentity = Object.freeze({
    createIdentity,
    exportRecoveryGuardianFiles,
    exportRecoveryGuardianFilesForEmail,
    registerIdentity,
    getLocalIdentity,
    login,
    recoverIdentity,
    logout,
    signedFetch,
    createDeviceCredential,
    createAutomaticDeviceCredential,
    unlockAutomaticDevice,
    saveMessengerSecretsAutomatic,
    loadMessengerSecretsAutomatic,
    listLocalDevices,
    saveMessengerSecrets,
    loadMessengerSecrets,
    signProtocol,
    getActiveIdentityDocument,
    unlockDevice,
    signRatchetEnvelope,
    verifyRatchetEnvelope,
    markDeviceEnrolled,
    getEnrolledDeviceCredential,
    getActiveOneId: () => activeSession ? activeSession.oneId : null
  });
})();
