/* ONE Messenger browser-facing discovery and conversation shell.
 * This module never handles plaintext or private messaging keys. */
(() => {
  "use strict";

  const byId = id => document.getElementById(id);
  const searchForm = byId("messenger-search-form");
  if (!searchForm) return;

  const searchInput = byId("messenger-search-one-id");
  const searchStatus = byId("messenger-search-status");
  const results = byId("messenger-search-results");
  const conversationList = byId("messenger-conversation-list");
  const conversationPanel = byId("messenger-active-conversation");
  const welcome = byId("messenger-welcome");
  const securityStatus = byId("messenger-security-status");
  const messengerLayout = byId("messenger-layout");
  const backToList = byId("messenger-back-to-list");
  const composerInput = byId("messenger-message-input");
  const composerButton = searchForm.closest(".view").querySelector("#messenger-compose-form button");
  const conversations = new Map();
  let activeConversationId = null;
  let activeDeviceId = null;
  let activeDeviceCredential = null;
  let messengerVaultPassword = null;
  let automaticDeviceMode = false;
  let automaticSetupPromise = null;
  let messengerSecrets = null;
  const ratchetSessions = new Map();
  const renderedMessages = new Set();

  function randomSessionId() {
    return "s-" + window.OCWMessengerCrypto.b64e(crypto.getRandomValues(new Uint8Array(16)));
  }
  function ratchetOptions(peerCredential) {
    return {
      signLocal: async (domain, unsigned) => {
        const signed = await window.OCWIdentity.signRatchetEnvelope(activeDeviceId, unsigned);
        return signed.signature;
      },
      verifyPeer: (domain, unsigned, signature) =>
        window.OCWIdentity.verifyRatchetEnvelope({...unsigned, signature}, peerCredential)
    };
  }
  async function commitMessengerVault(nextSecrets) {
    if (!activeDeviceId) throw new Error("messenger_vault_locked");
    if (automaticDeviceMode) {
      await window.OCWIdentity.saveMessengerSecretsAutomatic(activeDeviceId, nextSecrets);
    } else {
      if (!messengerVaultPassword) throw new Error("messenger_vault_locked");
      await window.OCWIdentity.saveMessengerSecrets(activeDeviceId, messengerVaultPassword, nextSecrets);
    }
    messengerSecrets = nextSecrets;
  }
  async function saveMessengerVault() {
    if (!messengerSecrets) throw new Error("messenger_vault_locked");
    await commitMessengerVault(structuredClone(messengerSecrets));
  }
  function restoreRatchetSessions() {
    ratchetSessions.clear();
    for (const [sessionId, state] of Object.entries(messengerSecrets?.ratchet_sessions || {})) {
      const peer = messengerSecrets.peer_device_credentials?.[sessionId];
      if (peer) ratchetSessions.set(sessionId,
        window.OCWMessengerCrypto.DoubleRatchetSession.restoreState(state, ratchetOptions(peer)));
    }
  }
  async function startSecureConversation(conversation) {
    if (!activeDeviceId || !activeDeviceCredential || !messengerSecrets || (!messengerVaultPassword && !automaticDeviceMode))
      throw new Error("Сначала разблокируйте устройство.");
    if (!conversation.devices.length) throw new Error("У собеседника нет активного BFT-устройства.");
    const priorPending = Object.entries(messengerSecrets.pending_handshakes || {})
      .find(([, item]) => item.conversation_id === conversation.conversation_id);
    if (priorPending) {
      const [priorSessionId, pending] = priorPending;
      const retry = await signed("/v1/messaging/handshakes/send", {
        transcript: pending.transcript, claim_request: pending.claim_request,
        sender_device_credential: pending.sender_device_credential,
        recipient_device_credential: pending.recipient_device_credential
      });
      if (!retry?.accepted || !retry.bft_claim?.claimed) throw new Error("Повтор X3DH пока не подтверждён BFT/P2P.");
      const next = structuredClone(messengerSecrets);
      delete next.pending_handshakes[priorSessionId];
      await commitMessengerVault(next);
      conversation.sessionId = priorSessionId;
      activateConversation(conversation.conversation_id);
      return;
    }
    const peerCredential = conversation.devices[0];
    const opks = conversation.bundle.one_time_prekeys || [];
    if (!opks.length) throw new Error("В BFT-пакете собеседника закончились одноразовые prekey.");
    const localIdentity = window.OCWIdentity.getActiveIdentityDocument();
    const privateKeys = messengerSecrets.prekey_private_keys;
    if (!localIdentity || !privateKeys?.identity_private_key) throw new Error("Локальные X3DH-ключи не разблокированы.");
    const sessionId = randomSessionId();
    const opkId = opks[0].key_id;
    const signController = (domain, unsigned) => window.OCWIdentity.signProtocol(domain, unsigned);
    const initiated = await window.OCWMessengerCrypto.initiatePrekeyHandshake({
      localIdentity, localIdentityDhPrivate: window.OCWMessengerCrypto.b64d(privateKeys.identity_private_key),
      remoteIdentity: conversation.identity, remoteBundle: conversation.bundle,
      sessionId, signController, oneTimePrekeyId: opkId
    });
    const claimRequest = await window.OCWMessengerCrypto.createPrekeyClaimRequest({
      requesterIdentity: localIdentity, targetOneId: conversation.oneId,
      revision: conversation.bundle.revision, keyId: opkId, signController
    });
    const session = await window.OCWMessengerCrypto.DoubleRatchetSession.initialize({
      sharedSecret: initiated.rootSecret, sessionId, localOneId: localIdentity.one_id,
      remoteOneId: conversation.oneId, localDeviceId: activeDeviceId,
      remoteDeviceId: peerCredential.device_id, role: "initiator", ...ratchetOptions(peerCredential)
    });
    initiated.rootSecret.fill(0);
    const next = structuredClone(messengerSecrets);
    next.ratchet_sessions ||= {};
    next.peer_device_credentials ||= {};
    next.conversation_sessions ||= {};
    next.pending_handshakes ||= {};
    next.ratchet_sessions[sessionId] = session.exportState();
    next.peer_device_credentials[sessionId] = peerCredential;
    next.conversation_sessions[conversation.conversation_id] = sessionId;
    next.pending_handshakes[sessionId] = {
      conversation_id: conversation.conversation_id,
      transcript: initiated.transcript, claim_request: claimRequest,
      sender_device_credential: activeDeviceCredential, recipient_device_credential: peerCredential
    };
    await commitMessengerVault(next);
    ratchetSessions.set(sessionId, session);
    const result = await signed("/v1/messaging/handshakes/send", {
      transcript: initiated.transcript, claim_request: claimRequest,
      sender_device_credential: activeDeviceCredential, recipient_device_credential: peerCredential
    });
    if (!result?.accepted || !result.bft_claim?.claimed) throw new Error("BFT claim или P2P-доставка X3DH не подтверждены.");
    const completed = structuredClone(messengerSecrets);
    delete completed.pending_handshakes[sessionId];
    await commitMessengerVault(completed);
    conversation.sessionId = sessionId;
    activateConversation(conversation.conversation_id);
    securityStatus.textContent = "X3DH подтверждён BFT, рукопожатие сохранено в P2P-кворуме. Ratchet-состояние зашифровано локально.";
  }
  function appendMessage(conversationId, messageId, messageText, outgoing) {
    if (renderedMessages.has(messageId)) return;
    renderedMessages.add(messageId);
    if (activeConversationId !== conversationId) return;
    const log = conversationPanel.querySelector(".messenger-message-log");
    if (!log) return;
    const item = document.createElement("p");
    item.className = "messenger-message" + (outgoing ? " outgoing" : "");
    item.textContent = messageText;
    log.append(item);
  }
  async function sendPendingEnvelope(sessionId, pending) {
    const result = await signed("/v1/messaging/messages/send", {
      envelope: pending.envelope, sender_device_credential: pending.sender_device_credential,
      recipient_device_credential: pending.recipient_device_credential
    });
    if (!result?.accepted) throw new Error("P2P-доставка сообщения не подтверждена.");
    const completed = structuredClone(messengerSecrets);
    delete completed.pending_outbox[sessionId];
    await commitMessengerVault(completed);
    return result;
  }
  async function retryPendingEnvelope(conversation) {
    const sessionId = conversation?.sessionId;
    const pending = sessionId && messengerSecrets?.pending_outbox?.[sessionId];
    if (!pending) throw new Error("Нет сохранённого конверта для повтора.");
    await sendPendingEnvelope(sessionId, pending);
    securityStatus.textContent = "Ранее сохранённый зашифрованный конверт передан в P2P-очередь.";
  }
  async function sendMessage(messageText) {
    const conversation = conversations.get(activeConversationId);
    if (!conversation?.sessionId) throw new Error("Сначала установите защищённую сессию X3DH.");
    const sessionId = conversation.sessionId;
    if (Object.values(messengerSecrets.pending_handshakes || {})
        .some(item => item.conversation_id === conversation.conversation_id))
      throw new Error("Сначала завершите повторную доставку X3DH-рукопожатия.");
    let session = ratchetSessions.get(sessionId);
    if (!session) throw new Error("Ratchet-сессия не восстановлена; разблокируйте устройство.");
    messengerSecrets.pending_outbox ||= {};
    let pending = messengerSecrets.pending_outbox[sessionId];
    if (pending) throw new Error("Есть сохранённый недоставленный конверт. Используйте «Повторить отправку».");
    if (!pending) {
      const peerCredential = messengerSecrets.peer_device_credentials[sessionId];
      let envelope = null;
      try {
        const transition = await window.OCWMessengerCrypto.durableRatchetTransition(
          session, async current => {
            envelope = await current.encrypt(new TextEncoder().encode(messageText));
            return envelope;
          },
          async state => {
            const next = structuredClone(messengerSecrets);
            next.ratchet_sessions[sessionId] = state;
            next.pending_outbox ||= {};
            next.pending_outbox[sessionId] = {
              envelope, sender_device_credential: activeDeviceCredential,
              recipient_device_credential: peerCredential
            };
            await commitMessengerVault(next);
          }, ratchetOptions(peerCredential));
        envelope = transition.result;
        pending = messengerSecrets.pending_outbox[sessionId];
        ratchetSessions.set(sessionId, transition.session);
      } catch (error) {
        if (error.restoredSession) ratchetSessions.set(sessionId, error.restoredSession);
        throw error;
      }
    }
    const delivery = await sendPendingEnvelope(sessionId, pending);
    appendMessage(conversation.conversation_id, "out:" + sessionId + ":" + pending.envelope.n, messageText, true);
    return delivery;
  }
  async function acknowledgeInbox(stream, message) {
    return signed("/v1/messaging/messages/ack", {
      sender_one_id: stream.sender_one_id, session_id: stream.session_id,
      origin_node_id: stream.origin_node_id, sequence: message.sequence, payload_hash: message.payload_hash
    });
  }
  async function syncConversationMessages(conversation) {
    if (!activeDeviceId || !messengerSecrets) throw new Error("Сначала разблокируйте локальный сейф устройства.");
    const inbox = await signed("/v1/messaging/messages/inbox", {});
    let handled = 0;
    for (const stream of (inbox.streams || []).filter(item => item.sender_one_id === conversation.oneId)) {
      const synced = await signed("/v1/messaging/messages/sync", {
        sender_one_id: stream.sender_one_id, session_id: stream.session_id,
        origin_node_id: stream.origin_node_id, after_sequence: 0, limit: 100
      });
      for (const message of synced.messages || []) {
        const marker = stream.stream_id + ":" + message.sequence;
        messengerSecrets.processed_inbox ||= {};
        if (messengerSecrets.processed_inbox[marker]) {
          await acknowledgeInbox(stream, message);
          continue;
        }
        const payload = message.payload;
        if (payload?.kind === "x3dh_handshake") {
          if (ratchetSessions.has(stream.session_id)) {
            const duplicateState = structuredClone(messengerSecrets);
            duplicateState.processed_inbox ||= {};
            duplicateState.processed_inbox[marker] = true;
            await commitMessengerVault(duplicateState);
            await acknowledgeInbox(stream, message);
            continue;
          }
          const claim = payload.bft_prekey_claim;
          if (!claim || claim.one_id !== window.OCWIdentity.getActiveOneId() ||
              claim.requester_one_id !== stream.sender_one_id ||
              claim.revision !== payload.transcript?.responder_bundle_revision ||
              claim.key_id !== payload.transcript?.responder_one_time_prekey_id ||
              payload.sender_identity?.one_id !== stream.sender_one_id ||
              payload.sender_device_credential?.one_id !== stream.sender_one_id)
            throw new Error("Входящее X3DH не связано с текущими ONE ID и BFT claim.");
          if (payload.recipient_device_credential?.device_id !== activeDeviceId ||
              payload.recipient_device_credential?.one_id !== window.OCWIdentity.getActiveOneId() ||
              payload.recipient_device_credential?.device_signing_public_key !== activeDeviceCredential?.device_signing_public_key)
            throw new Error("X3DH-рукопожатие адресовано другому или неактивному устройству.");
          const localIdentity = window.OCWIdentity.getActiveIdentityDocument();
          const privateKeys = messengerSecrets.prekey_private_keys;
          const localOneTimePrekeys = {...(privateKeys.one_time_prekeys || {})};
          const rootSecret = await window.OCWMessengerCrypto.respondPrekeyHandshake({
            transcript: payload.transcript, localIdentity,
            localSignedPrekeyPrivate: window.OCWMessengerCrypto.b64d(privateKeys.signed_prekey_private_key),
            localIdentityDhPrivate: window.OCWMessengerCrypto.b64d(privateKeys.identity_private_key),
            localOneTimePrekeys, remoteIdentity: payload.sender_identity,
            remoteBundle: messengerSecrets.prekey_bundle
          });
          const peerCredential = payload.sender_device_credential;
          const session = await window.OCWMessengerCrypto.DoubleRatchetSession.initialize({
            sharedSecret: rootSecret, sessionId: stream.session_id,
            localOneId: localIdentity.one_id, remoteOneId: stream.sender_one_id,
            localDeviceId: activeDeviceId, remoteDeviceId: peerCredential.device_id,
            role: "responder", ...ratchetOptions(peerCredential)
          });
          rootSecret.fill(0);
          const next = structuredClone(messengerSecrets);
          next.prekey_private_keys.one_time_prekeys = localOneTimePrekeys;
          next.ratchet_sessions ||= {};
          next.peer_device_credentials ||= {};
          next.conversation_sessions ||= {};
          next.ratchet_sessions[stream.session_id] = session.exportState();
          next.peer_device_credentials[stream.session_id] = peerCredential;
          next.conversation_sessions[conversation.conversation_id] = stream.session_id;
          next.processed_inbox ||= {};
          next.processed_inbox[marker] = true;
          await commitMessengerVault(next);
          ratchetSessions.set(stream.session_id, session);
          conversation.sessionId = stream.session_id;
        } else if (payload?.protocol === "ocw-agent-double-ratchet") {
          let session = ratchetSessions.get(stream.session_id);
          if (!session) throw new Error("Нет сохранённой Ratchet-сессии для входящего сообщения.");
          const peerCredential = messengerSecrets.peer_device_credentials[stream.session_id];
          try {
            const transition = await window.OCWMessengerCrypto.durableRatchetTransition(
              session, current => current.decrypt(payload),
              async state => {
                const next = structuredClone(messengerSecrets);
                next.ratchet_sessions[stream.session_id] = state;
                next.processed_inbox ||= {};
                next.processed_inbox[marker] = true;
                await commitMessengerVault(next);
              }, ratchetOptions(peerCredential));
            session = transition.session;
            ratchetSessions.set(stream.session_id, session);
            appendMessage(conversation.conversation_id, "in:" + stream.session_id + ":" + message.sequence,
              new TextDecoder().decode(transition.result), false);
          } catch (error) {
            if (error.restoredSession) ratchetSessions.set(stream.session_id, error.restoredSession);
            throw error;
          }
        } else {
          throw new Error("Неизвестный тип зашифрованного сообщения.");
        }
        await acknowledgeInbox(stream, message);
        handled++;
      }
    }
    if (handled) securityStatus.textContent = "Получено сообщений: " + handled +
      ". Ratchet-состояние сохранено до подтверждения доставки.";
    return handled;
  }


  function apiBase() {
    const config = window.OCW_CONFIG || {};
    const base = typeof config.apiBaseUrl === "string"
      ? config.apiBaseUrl.trim().replace(/\/+$/, "") : "";
    if (!base) throw new Error("api_not_configured");
    const parsed = new URL(base);
    if (parsed.protocol !== "https:" &&
        parsed.hostname !== "localhost" && parsed.hostname !== "127.0.0.1") {
      throw new Error("https_required");
    }
    return base;
  }

  function signed(path, body) {
    const oneId = window.OCWIdentity?.getActiveOneId();
    if (!oneId) throw new Error("login_required");
    return window.OCWIdentity.signedFetch(apiBase(), path, {method: "POST", body});
  }

  async function initializeAutomaticDevice() {
    if (automaticSetupPromise) return automaticSetupPromise;
    automaticSetupPromise = (async () => {
      if (!window.OCWIdentity?.getActiveOneId()) return;
      securityStatus.textContent = "Подготавливаем защищённое устройство и проверяем BFT…";
      try {
        const devices = await window.OCWIdentity.listLocalDevices();
        let device = devices.find(item => item.automatic);
        if (!device) {
          const created = await window.OCWIdentity.createAutomaticDeviceCredential("ONE Messenger browser");
          const enrolled = await signed("/v1/messaging/devices/enroll", {credential:created.credential});
          if (!enrolled || !["finalized","already_finalized"].includes(enrolled.status)) {
            throw new Error("device_enrollment_not_finalized");
          }
          await window.OCWIdentity.markDeviceEnrolled(created.deviceId,enrolled);
          device = {deviceId:created.deviceId,credential:created.credential,enrolled:true,automatic:true};
        } else if (!device.enrolled) {
          const enrolled = await signed("/v1/messaging/devices/enroll", {credential:device.credential});
          if (!enrolled || !["finalized","already_finalized"].includes(enrolled.status))
            throw new Error("device_enrollment_not_finalized");
          await window.OCWIdentity.markDeviceEnrolled(device.deviceId,enrolled);
        }
        await window.OCWIdentity.unlockAutomaticDevice(device.deviceId);
        activeDeviceId = device.deviceId;
        activeDeviceCredential = await window.OCWIdentity.getEnrolledDeviceCredential(device.deviceId);
        automaticDeviceMode = true;
        messengerVaultPassword = null;
        try {
          messengerSecrets = await window.OCWIdentity.loadMessengerSecretsAutomatic(device.deviceId);
          restoreRatchetSessions();
        } catch (error) {
          if (error.message !== "messenger_keys_not_found") throw error;
          const identityDocument = window.OCWIdentity.getActiveIdentityDocument();
          if (!identityDocument || !window.OCWMessengerCrypto) throw new Error("messenger_crypto_bundle_missing");
          const generated = await window.OCWMessengerCrypto.createPrekeyBundle(
            identityDocument,(domain,unsigned) => window.OCWIdentity.signProtocol(domain,unsigned),1,20);
          messengerSecrets = {prekey_private_keys:generated.privateKeys,prekey_bundle:generated.bundle,
            ratchet_sessions:{},peer_device_credentials:{},conversation_sessions:{},
            pending_handshakes:{},pending_outbox:{},processed_inbox:{}};
          await window.OCWIdentity.saveMessengerSecretsAutomatic(device.deviceId,messengerSecrets);
          const published = await signed("/v1/messaging/keys/publish",{bundle:generated.bundle});
          if (!published?.published) throw new Error("bft_prekey_publication_not_confirmed");
        }
        for (const conversation of conversations.values()) {
          const savedSession = messengerSecrets.conversation_sessions?.[conversation.conversation_id];
          if (savedSession && ratchetSessions.has(savedSession)) conversation.sessionId = savedSession;
        }
        securityStatus.textContent = "Защищённое устройство готово. Ключ подтверждён BFT, E2EE подготовлено автоматически. Восстановлено Ratchet-сессий: " + ratchetSessions.size + ".";
        deviceStatus.textContent = "Устройство подготовлено автоматически.";
        unlockStatus.textContent = "Повторная разблокировка после входа выполняется автоматически.";
        if (activeConversationId) activateConversation(activeConversationId);
      } catch (error) {
        automaticDeviceMode = false;
        securityStatus.textContent = "Не удалось автоматически подготовить защищённое устройство: " + error.message;
      } finally {
        automaticSetupPromise = null;
      }
    })();
    return automaticSetupPromise;
  }


  function setStatus(message, kind = "info") {
    searchStatus.textContent = message;
    searchStatus.dataset.state = kind;
  }

  function makeButton(label, className, handler) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = className;
    button.textContent = label;
    button.addEventListener("click", handler);
    return button;
  }

  function showSearchResult(participant) {
    results.replaceChildren();
    const card = document.createElement("article");
    card.className = "messenger-result-card";
    const title = document.createElement("strong");
    title.textContent = participant.display_name || "Участник ONE COMMON WORLD";
    const id = document.createElement("code");
    id.textContent = participant.one_id;
    const type = document.createElement("span");
    type.className = "kind-tag";
    type.textContent = participant.participant_type === "ai_agent" ? "ИИ-АГЕНТ" : "ЧЕЛОВЕК";
    const open = makeButton("Открыть диалог", "outline-button", () => openConversation(participant.one_id));
    card.append(title, type, id, open);
    results.append(card);
  }

  function renderConversationList() {
    conversationList.replaceChildren();
    if (!conversations.size) {
      const empty = document.createElement("div");
      empty.className = "messenger-list-empty";
      empty.textContent = "Пока нет открытых диалогов.";
      conversationList.append(empty);
      return;
    }
    for (const conversation of conversations.values()) {
      const button = makeButton(
        conversation.identity.display_name || conversation.oneId,
        "messenger-conversation-item" + (conversation.conversation_id === activeConversationId ? " active" : ""),
        () => activateConversation(conversation.conversation_id));
      const id = document.createElement("small");
      id.textContent = conversation.oneId;
      button.append(id);
      conversationList.append(button);
    }
  }

  function activateConversation(conversationId) {
    const conversation = conversations.get(conversationId);
    if (!conversation) return;
    activeConversationId = conversationId;
    messengerLayout?.classList.add("has-active-conversation");
    welcome.hidden = true;
    conversationPanel.hidden = false;
    conversationPanel.replaceChildren();
    const heading = document.createElement("h2");
    heading.textContent = conversation.identity.display_name || "Участник";
    const id = document.createElement("code");
    id.textContent = conversation.oneId;
    const keyState = document.createElement("p");
    keyState.textContent = "Подписанный prekey bundle получен из BFT-реестра.";
    const deviceState = document.createElement("p");
    deviceState.textContent = "Активных устройств в BFT-реестре: " + conversation.devices.length + ".";
    const cryptoState = document.createElement("p");
    cryptoState.className = "notice-box";
    cryptoState.textContent = conversation.sessionId
      ? "Защищённая X3DH/Double Ratchet-сессия активна. Состояние хранится в зашифрованном локальном сейфе."
      : "Для начала переписки разблокируйте устройство и выполните X3DH-рукопожатие.";
    const controls = document.createElement("div");
    controls.className = "messenger-conversation-controls";
    const startButton = makeButton("Начать защищённый диалог", "outline-button", async () => {
      try { await startSecureConversation(conversation); }
      catch (error) { securityStatus.textContent = "Не удалось установить X3DH: " + error.message; }
    });
    const pendingHandshake = Object.values(messengerSecrets?.pending_handshakes || {})
      .some(item => item.conversation_id === conversationId);
    startButton.disabled = !activeDeviceId ||
      Boolean(conversation.sessionId && ratchetSessions.has(conversation.sessionId) && !pendingHandshake);
    const refreshButton = makeButton("Обновить сообщения", "outline-button", async () => {
      try { await syncConversationMessages(conversation); }
      catch (error) { securityStatus.textContent = "Не удалось получить сообщения: " + error.message; }
      activateConversation(conversationId);
    });
    refreshButton.disabled = !activeDeviceId;
    controls.append(
      startButton,
      refreshButton,
      makeButton("Повторить сохранённую отправку", "outline-button", async () => {
        try { await retryPendingEnvelope(conversation); }
        catch (error) { securityStatus.textContent = "Повтор не выполнен: " + error.message; }
      })
    );
    const log = document.createElement("div");
    log.className = "messenger-message-log";
    conversationPanel.append(heading, id, keyState, deviceState, cryptoState, controls, log);
    renderConversationList();
    const hasPendingHandshake = Object.values(messengerSecrets?.pending_handshakes || {})
      .some(item => item.conversation_id === conversationId);
    const ready = Boolean(conversation.sessionId && ratchetSessions.has(conversation.sessionId) && !hasPendingHandshake);
    composerInput.disabled = !ready;
    composerButton.disabled = !ready;
    composerInput.placeholder = ready ? "Зашифрованное сообщение…" : "Сначала установите защищённую сессию";
    securityStatus.textContent = ready
      ? "X3DH/Double Ratchet активен; состояние защищено локальным шифрованным сейфом."
      : "ONE ID и ключи собеседника проверены через BFT. Отправка откроется после X3DH и сохранения Ratchet.";
  }

  async function openConversation(oneId) {
    try {
      setStatus("Проверяем ONE ID, prekey bundle и активные устройства через BFT…");
      const response = await signed("/v1/messaging/conversations/open", {recipient_one_id: oneId});
      if (!response || !response.conversation_id || !response.recipient_identity ||
          !response.recipient_prekey_bundle || !Array.isArray(response.recipient_devices)) {
        throw new Error("conversation_response_invalid");
      }
      const conversation = {
        conversation_id: response.conversation_id,
        oneId,
        identity: response.recipient_identity,
        bundle: response.recipient_prekey_bundle,
        devices: response.recipient_devices
      };
      const storedSessionId = messengerSecrets?.conversation_sessions?.[response.conversation_id];
      if (storedSessionId && ratchetSessions.has(storedSessionId)) conversation.sessionId = storedSessionId;
      conversations.set(response.conversation_id, conversation);
      activateConversation(response.conversation_id);
      setStatus("Собеседник подтверждён BFT. Диалог подготовлен; шифрование браузера ещё не активировано.", "success");
    } catch (error) {
      setStatus(error.message === "login_required"
        ? "Для поиска и открытия диалогов сначала войдите через ONE ID."
        : error.message === "api_not_configured"
          ? "Адрес API узла не настроен. Поиск доступен после подключения узла."
          : error.message === "participant_not_found" || error.message === "identity_or_challenge_not_available"
            ? "ONE ID не найден или не подтверждён текущим BFT-реестром."
            : error.message === "identity_proof_rejected"
              ? "Подпись запроса отклонена. Выполните вход с ONE ID заново."
              : error.message === "private_messaging_unavailable"
                ? "Сервис личных сообщений на узле пока недоступен."
                : error.message === "not_found"
                  ? "Участник не опубликовал ключи для защищённой переписки."
                  : "Не удалось открыть диалог: " + error.message, "error");
    }
  }

  const deviceForm = byId("messenger-device-enroll-form");
  const deviceLabel = byId("messenger-device-label");
  const devicePassword = byId("messenger-device-password");
  const deviceStatus = byId("messenger-device-status");

  deviceForm.addEventListener("submit", async event => {
    event.preventDefault();
    const activeOneId = window.OCWIdentity?.getActiveOneId();
    if (!activeOneId) {
      deviceStatus.textContent = "Сначала войдите через ONE ID.";
      deviceStatus.dataset.state = "error";
      return;
    }
    const submit = deviceForm.querySelector('button[type="submit"]');
    submit.disabled = true;
    deviceStatus.textContent = "Создаём ключ устройства и подписываем сертификат вашим ONE ID…";
    deviceStatus.dataset.state = "info";
    try {
      const created = await window.OCWIdentity.createDeviceCredential(
        deviceLabel.value, devicePassword.value);
      const result = await signed("/v1/messaging/devices/enroll", {credential: created.credential});
      if (!result || !["finalized", "already_finalized"].includes(result.status)) {
        throw new Error("device_enrollment_not_finalized");
      }
      await window.OCWIdentity.markDeviceEnrolled(created.deviceId, result);
      await window.OCWIdentity.unlockDevice(created.deviceId, devicePassword.value);
      const identityDocument = window.OCWIdentity.getActiveIdentityDocument();
      if (!identityDocument) throw new Error("active_identity_document_missing");
      if (!window.OCWMessengerCrypto) throw new Error("messenger_crypto_bundle_missing");
      const generated = await window.OCWMessengerCrypto.createPrekeyBundle(
        identityDocument,
        (domain, unsigned) => window.OCWIdentity.signProtocol(domain, unsigned),
        1, 20
      );
      messengerSecrets = {
        prekey_private_keys: generated.privateKeys, prekey_bundle: generated.bundle,
        ratchet_sessions: {}, peer_device_credentials: {}, conversation_sessions: {},
        pending_handshakes: {}, pending_outbox: {}, processed_inbox: {}
      };
      activeDeviceId = created.deviceId;
      activeDeviceCredential = created.credential;
      messengerVaultPassword = devicePassword.value;
      await window.OCWIdentity.saveMessengerSecrets(created.deviceId, devicePassword.value, messengerSecrets);
      const publication = await signed("/v1/messaging/keys/publish", {bundle: generated.bundle});
      if (!publication || publication.published !== true) {
        throw new Error("bft_prekey_publication_not_confirmed");
      }
      devicePassword.value = "";
      deviceStatus.textContent = "Устройство подтверждено BFT, а подписанный X3DH-пакет опубликован в BFT-реестре. ID: " +
        created.deviceId + ". Приватные X25519-ключи зашифрованы локально.";
      deviceStatus.dataset.state = "success";
    } catch (error) {
      deviceStatus.textContent = error.message === "api_not_configured"
        ? "Адрес API узла не настроен."
        : error.message === "login_required"
          ? "Сначала войдите через ONE ID."
          : error.message === "device_password_too_short"
            ? "Пароль локального хранилища должен содержать не менее 14 символов."
            : error.message === "identity_proof_rejected"
              ? "Подпись запроса отклонена. Повторите вход через ONE ID."
              : "Не удалось зарегистрировать устройство: " + error.message;
      deviceStatus.dataset.state = "error";
    } finally {
      submit.disabled = false;
    }
  });


  const unlockForm = byId("messenger-device-unlock-form");
  const unlockStatus = byId("messenger-unlock-status");
  unlockForm.addEventListener("submit", async event => {
    event.preventDefault();
    const deviceId = byId("messenger-unlock-device-id").value.trim();
    const password = byId("messenger-unlock-device-password").value;
    try {
      await window.OCWIdentity.unlockDevice(deviceId, password);
      activeDeviceId = deviceId;
      activeDeviceCredential = await window.OCWIdentity.getEnrolledDeviceCredential(deviceId);
      messengerSecrets = await window.OCWIdentity.loadMessengerSecrets(deviceId, password);
      messengerVaultPassword = password;
      restoreRatchetSessions();
      for (const conversation of conversations.values()) {
        const savedSession = messengerSecrets.conversation_sessions?.[conversation.conversation_id];
        if (savedSession && ratchetSessions.has(savedSession)) conversation.sessionId = savedSession;
      }
      byId("messenger-unlock-device-password").value = "";
      unlockStatus.textContent = "Устройство разблокировано; восстановлено Ratchet-сессий: " +
        ratchetSessions.size + ". Пароль остаётся только в памяти вкладки.";
      unlockStatus.dataset.state = "success";
      if (activeConversationId) activateConversation(activeConversationId);
    } catch (error) {
      unlockStatus.textContent = "Не удалось разблокировать устройство: " + error.message;
      unlockStatus.dataset.state = "error";
    }
  });

  const composerForm = byId("messenger-compose-form");
  composerForm.addEventListener("submit", async event => {
    event.preventDefault();
    const value = composerInput.value;
    if (!value.trim()) return;
    composerButton.disabled = true;
    try {
      await sendMessage(value);
      composerInput.value = "";
    } catch (error) {
      securityStatus.textContent = "Сообщение не подтверждено; если оно уже зашифровано, конверт сохранён локально: " + error.message;
    } finally {
      const conversation = conversations.get(activeConversationId);
      const ready = Boolean(conversation?.sessionId && ratchetSessions.has(conversation.sessionId));
      composerButton.disabled = !ready;
    }
  });

  backToList?.addEventListener("click", () => {
    messengerLayout?.classList.remove("has-active-conversation");
  });

  searchForm.addEventListener("submit", async event => {
    event.preventDefault();
    const query = searchInput.value.trim();
    if (!/^one:[a-z2-7]{20,80}$/i.test(query)) {
      setStatus("Введите полный ONE ID в формате one:…", "error");
      return;
    }
    try {
      results.replaceChildren();
      setStatus("Ищем точный ONE ID в актуальном BFT-реестре…");
      const response = await signed("/v1/messaging/participants/search", {query});
      if (!response.participant) throw new Error("participant_not_found");
      showSearchResult(response.participant);
      setStatus("ONE ID найден и проверен по подписи и текущему BFT-реестру.", "success");
    } catch (error) {
      setStatus(error.message === "login_required"
        ? "Сначала войдите через ONE ID."
        : error.message === "api_not_configured"
          ? "Адрес API узла не настроен."
          : error.message === "participant_not_found"
            ? "Участник с таким ONE ID не найден в текущем BFT-реестре."
            : "Поиск не выполнен: " + error.message, "error");
    }
  });

  window.addEventListener("ocw:identity-session", () => {
    setStatus("Вы вошли через ONE ID. Подготавливаем защищённое устройство…");
    initializeAutomaticDevice();
  });
  window.addEventListener("ocw:identity-session-ready", () => {
    initializeAutomaticDevice();
  });
  window.addEventListener("ocw:identity-logout", () => {
    conversations.clear();
    activeConversationId = null;
    activeDeviceId = null;
    activeDeviceCredential = null;
    messengerVaultPassword = null;
    automaticDeviceMode = false;
    automaticSetupPromise = null;
    messengerSecrets = null;
    ratchetSessions.clear();
    renderConversationList();
    results.replaceChildren();
    conversationPanel.hidden = true;
    welcome.hidden = false;
    composerInput.disabled = true;
    composerButton.disabled = true;
    setStatus("Войдите через ONE ID, чтобы пользоваться поиском участников.");
    securityStatus.textContent = "Сеанс завершён. Доступ к личным диалогам закрыт.";
    deviceStatus.textContent = "Сеанс завершён. Войдите через ONE ID для регистрации устройства.";
    unlockStatus.textContent = "Сеанс завершён. Повторно войдите в ONE ID и разблокируйте устройство.";
  });

  renderConversationList();
  setStatus(window.OCWIdentity?.getActiveOneId()
    ? "ONE ID активен. Подготавливаем защищённое устройство…"
    : "Войдите через ONE ID, чтобы искать собеседников.");
  if (window.OCWIdentity?.getActiveOneId()) initializeAutomaticDevice();
})();
