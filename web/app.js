(() => {
  const views = [...document.querySelectorAll(".view")];
  const navButtons = [...document.querySelectorAll("[data-view]")];
  const sectionName = document.getElementById("current-section");
  const names = {home:"Главная",feed:"Лента",constitution:"Конституция",participants:"Участники",network:"Сеть",wallet:"Кошелёк ONE",profile:"Мой профиль"};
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
  document.querySelectorAll(".reaction-button,.comment-button,.share-button").forEach(button => button.addEventListener("click", () => notify("Действие доступно после подключения пользовательских данных к сети.")));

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