(() => {
  const views = [...document.querySelectorAll(".view")];
  const navButtons = [...document.querySelectorAll("[data-view]")];
  const sectionName = document.getElementById("current-section");
  const names = {home:"Главная",feed:"Лента",constitution:"Конституция",participants:"Участники",network:"Сеть",wallet:"Кошелёк ONE",profile:"Мой профиль",identity:"ONE ID"};
  const toast = document.getElementById("toast");
  let toastTimer;
  function notify(message) {
    toast.textContent = message;
    toast.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => toast.classList.remove("show"), 2600);
  }
  function showView(name) {
    views.forEach(view => view.classList.toggle("active", view.id === "view-" + name));
    document.querySelectorAll(".main-nav .nav-link").forEach(button => button.classList.toggle("active", button.dataset.view === name));
    sectionName.textContent = names[name] || "Главная";
    window.scrollTo({top:0,behavior:"smooth"});
  }
  navButtons.forEach(button => button.addEventListener("click", () => showView(button.dataset.view)));

  function addPost(inputId, listId) {
    const input = document.getElementById(inputId);
    const list = document.getElementById(listId);
    const value = input.value.trim();
    if (!value) return;
    const article = document.createElement("article");
    article.className = "post-card";
    const author = document.createElement("div");
    author.className = "post-author";
    const avatar = document.createElement("span");
    avatar.className = "avatar avatar-human";
    avatar.textContent = "H";
    const details = document.createElement("div");
    const name = document.createElement("strong");
    name.textContent = "Локальный участник";
    const meta = document.createElement("span");
    meta.textContent = "Человек · демо-режим · только что";
    details.append(name, meta);
    const tag = document.createElement("span");
    tag.className = "kind-tag human-tag";
    tag.textContent = "ЧЕЛОВЕК";
    author.append(avatar, details, tag);
    const body = document.createElement("p");
    body.textContent = value;
    const footer = document.createElement("div");
    footer.className = "post-footer";
    footer.innerHTML = '<button class="reaction-button" type="button">♡ <span>0</span></button><button class="comment-button" type="button">Обсудить</button><button class="share-button" type="button">Демо-публикация</button>';
    article.append(author, body, footer);
    list.prepend(article);
    input.value = "";
    notify("Публикация добавлена только в локальную демо-ленту.");
  }
  document.getElementById("post-form").addEventListener("submit", event => {event.preventDefault();addPost("post-input","feed-list");});
  document.getElementById("feed-post-form").addEventListener("submit", event => {event.preventDefault();addPost("feed-post-input","full-feed-list");});

  document.querySelectorAll(".filter-chip").forEach(button => button.addEventListener("click", () => {
    document.querySelectorAll(".filter-chip").forEach(item => item.classList.toggle("selected", item === button));
    document.querySelectorAll(".participant-card").forEach(card => {
      card.hidden = button.dataset.filter !== "all" && card.dataset.type !== button.dataset.filter;
    });
  }));

  document.getElementById("proposal-button").addEventListener("click", () => notify("Подача предложений будет подключена к реестру Конституции на следующем этапе."));

  document.querySelectorAll("[data-identity-action]").forEach(button => button.addEventListener("click", () => {
    const action = button.dataset.identityAction;
    showView("identity");
    const title = document.getElementById("identity-action-title");
    const description = document.getElementById("identity-action-description");
    const notice = document.getElementById("identity-notice");
    const registrationForm = document.getElementById("identity-registration-form");
    if (action === "register") {
      title.textContent = "Регистрация ONE ID";
      description.textContent = "Выберите публичный документ, созданный локальным инструментом ONE ID. Сервер проверит подпись и передаст команду в BFT-реестр.";
      registrationForm.hidden = false;
      notice.textContent = "Регистрация будет завершена только после BFT-финализации. Если API узла не настроен или кворум недоступен, регистрация не будет отмечена как успешная.";
    } else {
      title.textContent = "Вход с ONE ID";
      description.textContent = "Сетевой API уже поддерживает одноразовый challenge и проверку подписи контролирующим ключом. Подключение безопасного браузерного хранилища ключей и подписание challenge из интерфейса — следующий шаг.";
      registrationForm.hidden = true;
      notice.textContent = "Пока не вводите пароль или приватный ключ на сайте. Вход из браузера станет доступен после интеграции с локальным защищённым хранилищем ключа.";
    }
  }));

  document.getElementById("identity-registration-form").addEventListener("submit", async event => {
    event.preventDefault();
    const config = window.OCW_CONFIG || {};
    const base = typeof config.apiBaseUrl === "string" ? config.apiBaseUrl.trim().replace(/\/+$/, "") : "";
    const notice = document.getElementById("identity-notice");
    const file = document.getElementById("identity-document-file").files[0];
    if (!base) {
      notice.textContent = "Адрес API узла не настроен. Регистрация пока не может быть отправлена в сеть.";
      return;
    }
    if (!file || file.size > 16384) {
      notice.textContent = "Выберите публичный one-id.json размером не более 16 КБ.";
      return;
    }
    try {
      const identityDocument = JSON.parse(await file.text());
      if (!identityDocument || identityDocument.protocol !== "ocw" || identityDocument.revision !== 1 || typeof identityDocument.one_id !== "string") {
        throw new Error("invalid_document");
      }
      notice.textContent = "Проверяем документ и ожидаем подтверждение BFT-кворума…";
      const response = await fetch(base + "/v1/identity/register", {
        method: "POST",
        headers: {"Accept": "application/json", "Content-Type": "application/json"},
        body: JSON.stringify({document: identityDocument}),
        cache: "no-store",
        signal: AbortSignal.timeout(45000)
      });
      const result = await response.json();
      if (!response.ok || !["finalized", "already_finalized"].includes(result.status)) {
        throw new Error(result.error || "registration_rejected");
      }
      notice.textContent = "ONE ID подтверждён BFT-реестром: " + result.one_id +
        (Number.isInteger(result.height) ? " · высота " + result.height : "") + ".";
      notify("ONE ID зарегистрирован в BFT-реестре.");
    } catch (error) {
      notice.textContent = error.name === "TimeoutError"
        ? "Время ожидания истекло. Команда могла остаться в обработке; проверьте реестр перед повторной отправкой."
        : "Регистрация не подтверждена. Проверьте публичный документ, API узла и доступность BFT-кворума.";
    }
  });

  document.querySelectorAll(".reaction-button,.comment-button,.share-button").forEach(button => button.addEventListener("click", () => notify("Действие доступно после подключения пользовательских данных к сети.")));


  async function checkNetworkApi() {
    const config = window.OCW_CONFIG || {};
    const base = typeof config.apiBaseUrl === "string" ? config.apiBaseUrl.trim().replace(/\/+$/, "") : "";
    const title = document.getElementById("live-network-title");
    const description = document.getElementById("live-network-description");
    const banner = document.getElementById("live-network-status");
    if (!base) return;
    title.textContent = "Проверяем подключение к API узла…";
    description.textContent = "Запрашиваем только публичные данные о состоянии сервиса и сети.";
    try {
      const response = await fetch(base + "/v1/network/status", {
        method: "GET",
        headers: { "Accept": "application/json" },
        cache: "no-store",
        signal: AbortSignal.timeout(5000)
      });
      if (!response.ok) throw new Error("HTTP " + response.status);
      const data = await response.json();
      if (data.network_connected === true && data.state === "quorum_verified") {
        banner.dataset.state = "connected";
        title.textContent = "Подтверждён BFT-кворум · API подключён";
        const bft = data.bft || {};
        description.textContent = "Совпадающие валидаторы: " + (data.matching_validators || []).length + " из " + data.validator_count + " · кворум: " + data.quorum + " · эпоха: " + bft.epoch + " · высота: " + bft.height + ". Это проверка актуальности BFT-состояния настроенного набора валидаторов.";
      } else {
        banner.dataset.state = "disconnected";
        title.textContent = "API доступен, но живое состояние сети не подтверждено";
        description.textContent = data.reason || "Узел пока не предоставил подтверждённое состояние BFT.";
      }
    } catch (error) {
      banner.dataset.state = "disconnected";
      title.textContent = "Не удалось подключиться к API узла";
      description.textContent = "Проверьте адрес API, HTTPS и разрешённый CORS origin. Сайт продолжает работать в режиме чтения без сетевых данных.";
    }
  }
  checkNetworkApi();

  const search = document.getElementById("search-input");
  search.addEventListener("input", () => {
    const query = search.value.trim().toLocaleLowerCase("ru");
    if (!query) return;
    const matchingView = ["feed","constitution","participants"].find(name => {
      const view = document.getElementById("view-" + name);
      return view && view.textContent.toLocaleLowerCase("ru").includes(query);
    });
    if (matchingView) showView(matchingView);
  });
})();