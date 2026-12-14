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
  const composerInput = byId("messenger-message-input");
  const composerButton = searchForm.closest(".view").querySelector("#messenger-compose-form button");
  const conversations = new Map();
  let activeConversationId = null;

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
    cryptoState.textContent = "Защищённая доставка подготовлена на серверной стороне. Браузерный X3DH/Double Ratchet и локальное хранилище ключей ещё не подключены. Отправка остаётся заблокированной.";
    conversationPanel.append(heading, id, keyState, deviceState, cryptoState);
    renderConversationList();
    composerInput.disabled = true;
    composerButton.disabled = true;
    composerInput.placeholder = "Ожидается подключение браузерного E2EE";
    securityStatus.textContent = "ONE ID подтверждён; ключи собеседника и список устройств получены из BFT. Передача сообщений пока выключена до завершения совместимого браузерного E2EE.";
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
      await window.OCWIdentity.saveMessengerSecrets(
        created.deviceId, devicePassword.value,
        {prekey_private_keys: generated.privateKeys, prekey_bundle: generated.bundle}
      );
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
    setStatus("Вы вошли через ONE ID. Можно искать собеседника по точному ONE ID.");
  });
  window.addEventListener("ocw:identity-logout", () => {
    conversations.clear();
    activeConversationId = null;
    renderConversationList();
    results.replaceChildren();
    conversationPanel.hidden = true;
    welcome.hidden = false;
    composerInput.disabled = true;
    composerButton.disabled = true;
    setStatus("Войдите через ONE ID, чтобы пользоваться поиском участников.");
    securityStatus.textContent = "Сеанс завершён. Доступ к личным диалогам закрыт.";
    deviceStatus.textContent = "Сеанс завершён. Войдите через ONE ID для регистрации устройства.";
  });

  renderConversationList();
  setStatus(window.OCWIdentity?.getActiveOneId()
    ? "ONE ID активен. Можно искать собеседника."
    : "Войдите через ONE ID, чтобы искать собеседников.");
})();
