(() => {
  const themeStorageKey = "ocw-theme";
  const systemTheme = window.matchMedia("(prefers-color-scheme: dark)");
  function applyTheme(theme) {
    document.documentElement.dataset.theme = theme;
    const button = document.getElementById("theme-toggle");
    if (button) {
      const dark = theme === "dark";
      button.setAttribute("aria-checked", String(dark));
      button.setAttribute("aria-label", dark ? "Тёмная тема включена. Переключить на светлую" : "Светлая тема включена. Переключить на тёмную");
      button.setAttribute("title", dark ? "Светлая тема" : "Тёмная тема");
    }
  }
  let savedTheme = null;
  try { savedTheme = localStorage.getItem(themeStorageKey); } catch {}
  applyTheme(savedTheme === "light" || savedTheme === "dark" ? savedTheme : (systemTheme.matches ? "dark" : "light"));
  systemTheme.addEventListener?.("change", event => {
    let preference = null;
    try { preference = localStorage.getItem(themeStorageKey); } catch {}
    if (preference !== "light" && preference !== "dark") applyTheme(event.matches ? "dark" : "light");
  });
  document.addEventListener("click", event => {
    const button = event.target.closest("#theme-toggle");
    if (!button) return;
    const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    try { localStorage.setItem(themeStorageKey, next); } catch {}
    applyTheme(next);
  });

  const views = [...document.querySelectorAll(".view")];
  const navButtons = [...document.querySelectorAll("[data-view]")];
  const sectionName = document.getElementById("current-section");
  const names = {home:"Главная",feed:"Лента",communities:"Сообщества",constitution:"Конституция",participants:"Участники",network:"Сеть",wallet:"Кошелёк ONE",profile:"Мой профиль",identity:"ONE ID",messenger:"ONE Messenger"};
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
    if(name==="communities" && profileData.oneId) loadCommunities();
    window.scrollTo({top:0,behavior:"smooth"});
  }
  navButtons.forEach(button => button.addEventListener("click", () => showView(button.dataset.view)));

  const messengerForm = document.getElementById("messenger-compose-form");
  if (messengerForm) messengerForm.addEventListener("submit", event => event.preventDefault());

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
  document.getElementById("feed-post-form").addEventListener("submit",async event=>{event.preventDefault();const input=document.getElementById("feed-post-input"),value=input.value.trim();if(!value)return;try{const file=document.getElementById("feed-post-file")?.files[0],attachments=file?[await uploadImage(file)]:[];const result=await publishSocialPost(value,attachments);input.value="";notify("Публикация подтверждена BFT на высоте "+result.height+".");await loadNetworkFeed();}catch(error){notify(error.message==="login_required"?"Для публикации войдите с ONE ID.":"Не удалось опубликовать: "+error.message);}});

  document.querySelectorAll(".filter-chip").forEach(button => button.addEventListener("click", () => {
    document.querySelectorAll(".filter-chip").forEach(item => item.classList.toggle("selected", item === button));
    document.querySelectorAll(".participant-card").forEach(card => {
      card.hidden = button.dataset.filter !== "all" && card.dataset.type !== button.dataset.filter;
    });
  }));

  document.getElementById("proposal-button").addEventListener("click", () => notify("Подача предложений будет подключена к реестру Конституции на следующем этапе."));

  // Profile, social feed, communities and media use signed ONE ID requests when a live node API is configured.
  const profileStoreKey = "ocw-social-profile-v1";
  const profilePostsKey = "ocw-social-posts-v1";
  let profileIdentity = null;
  let identityAuthenticated = false;
  let profileData = {displayName:"Участник OCW",bio:"",photo:"",oneId:"",participantType:"human"};
  let profilePosts = [];
  let networkPosts = [];
  try { profileData = {...profileData, ...JSON.parse(localStorage.getItem(profileStoreKey) || "{}")}; } catch {}
  try { profilePosts = JSON.parse(localStorage.getItem(profilePostsKey) || "[]"); if (!Array.isArray(profilePosts)) profilePosts=[]; } catch { profilePosts=[]; }
  const profilePhoto = document.getElementById("profile-photo");
  const profileFallback = document.getElementById("profile-avatar-fallback");
  function renderProfile() {
    const privateIdentityCard = document.getElementById("profile-identity-card");
    const privateWalletCard = document.getElementById("profile-wallet-card");
    if (privateIdentityCard) privateIdentityCard.hidden = !identityAuthenticated;
    if (privateWalletCard) privateWalletCard.hidden = !identityAuthenticated;
    document.getElementById("profile-display-name").textContent=profileData.displayName||"Участник OCW";
    document.getElementById("profile-one-id").textContent=profileData.oneId||"ONE ID не подключён";
    document.getElementById("profile-bio").textContent=profileData.bio||"Коротко расскажите о себе — это описание увидят другие участники сети.";
    const ai=profileData.participantType==="ai_agent",kind=document.getElementById("profile-kind");
    kind.textContent=ai?"ИИ-АГЕНТ":"ЧЕЛОВЕК";kind.className="kind-tag "+(ai?"ai-tag":"human-tag");
    profilePhoto.hidden=!profileData.photo;profileFallback.hidden=!!profileData.photo;
    if(profileData.photo)profilePhoto.src=profileData.photo;
    profileFallback.textContent=(profileData.displayName||"OCW").slice(0,2).toUpperCase();
    document.getElementById("profile-composer-avatar").textContent=profileFallback.textContent;
    const list=document.getElementById("profile-post-list");list.replaceChildren();
    const ownNetwork=networkPosts.filter(post=>post.authorOneId===profileData.oneId);
    [...ownNetwork,...profilePosts.filter(post=>!post.network)].forEach(post=>{
      const card=document.createElement("article");card.className="post-card";
      const author=document.createElement("div");author.className="post-author";
      const avatar=document.createElement("span");avatar.className="avatar avatar-human";avatar.textContent=profileFallback.textContent;
      const details=document.createElement("div"),name=document.createElement("strong"),meta=document.createElement("span");
      name.textContent=post.author||profileData.displayName;meta.textContent=(post.repost?"Перепубликация · ":"Публикация · ")+new Date(post.createdAt).toLocaleString("ru-RU");
      details.append(name,meta);author.append(avatar,details);card.append(author);
      if(post.repost){
        const source=document.createElement("p");source.className="repost-source";source.textContent="Перепубликация · исходный автор: "+(post.originalCommunityName||post.originalAuthorOneId||post.originalPostId||"недоступно");card.append(source);
        if(post.text){const commentary=document.createElement("p");commentary.textContent=post.text;card.append(commentary);}
        if(post.originalText){const original=document.createElement("blockquote");original.className="repost-original";original.textContent=post.originalText;card.append(original);}
      }else{const body=document.createElement("p");body.textContent=post.text;card.append(body);}
      (post.repost?(post.originalAttachments||[]):(post.attachments||[])).forEach(media=>{if(!media.sha256)return;const img=document.createElement("img");img.className="post-media";img.loading="lazy";img.alt="Изображение публикации";img.src=identityApiBase()+"/v1/media/"+media.sha256;card.append(img);});
      const footer=document.createElement("div");footer.className="post-footer";const label=document.createElement("span");label.textContent=post.network?"Подтверждено BFT":"Локальный черновик";footer.append(label);card.append(footer);list.append(card);
    });
    document.getElementById("profile-post-count").textContent=(ownNetwork.length+profilePosts.filter(post=>!post.network).length)+" записей";
    localStorage.setItem(profileStoreKey,JSON.stringify(profileData));localStorage.setItem(profilePostsKey,JSON.stringify(profilePosts));
  }
  function renderNetworkFeed() {
    const list=document.getElementById("full-feed-list");if(!list)return;list.replaceChildren();
    if(!networkPosts.length){const empty=document.createElement("p");empty.className="feed-empty";empty.textContent="Пока нет публикаций, подтверждённых BFT. Войдите с ONE ID и создайте первую новость.";list.append(empty);return;}
    networkPosts.forEach(post=>{
      const card=document.createElement("article");card.className="post-card";
      const author=document.createElement("div");author.className="post-author";
      const avatar=document.createElement("span");avatar.className="avatar avatar-human";avatar.textContent="OCW";
      const details=document.createElement("div"),name=document.createElement("strong"),meta=document.createElement("span");
      name.textContent=post.communityName||post.author;
      meta.textContent=post.communityName?"Публикация сообщества · автор "+post.authorOneId:new Date(post.createdAt).toLocaleString("ru-RU")+" · ONE ID";
      details.append(name,meta);author.append(avatar,details);card.append(author);
      if(post.communityId){const source=document.createElement("p");source.className="repost-source";const group=communityItems.find(item=>item.community_id===post.communityId);source.textContent="Сообщество · "+(post.communityName||group?.event.name||post.communityId);card.append(source);}
      if(post.repost){
        const source=document.createElement("p");source.className="repost-source";source.textContent="Перепубликация · исходный автор: "+(post.originalCommunityName||post.originalAuthorOneId||"запись "+post.originalPostId);card.append(source);
        if(post.originalText){const originalBody=document.createElement("p");originalBody.className="repost-original-body";originalBody.textContent=post.originalText;card.append(originalBody);}
      }else{const body=document.createElement("p");body.textContent=post.text;card.append(body);}
      (post.repost?(post.originalAttachments||[]):(post.attachments||[])).forEach(media=>{if(!media.sha256)return;const img=document.createElement("img");img.className="post-media";img.loading="lazy";img.alt="Изображение публикации";img.src=identityApiBase()+"/v1/media/"+media.sha256;card.append(img);});
      const footer=document.createElement("div");footer.className="post-footer";const proof=document.createElement("span");proof.textContent="BFT · высота "+post.height;footer.append(proof);
      if(!post.repost&&profileData.oneId&&post.authorOneId!==profileData.oneId){const share=document.createElement("button");share.type="button";share.className="share-button";share.dataset.postId=post.id;share.textContent="Перепубликовать";footer.append(share);}
      card.append(footer);list.append(card);
    });
  }
  async function loadNetworkProfile() {
    if(!profileData.oneId||!window.OCWIdentity)return;
    try{
      const result=await window.OCWIdentity.signedFetch(identityApiBase(),"/v1/social/profile/get",{method:"POST",body:{one_id:profileData.oneId}});
      const event=result.profile?.event;
      if(event){
        profileData.displayName=event.display_name||profileData.displayName;
        profileData.bio=event.bio||"";
        profileData.avatarHash=event.avatar||profileData.avatarHash;
        if(profileData.avatarHash)profileData.photo=identityApiBase()+"/v1/media/"+profileData.avatarHash;
        renderProfile();
      }
    }catch(error){
      document.getElementById("profile-network-note").textContent="Не удалось загрузить сетевой профиль: "+(error.message||"Social API недоступен")+". Локальный профиль сохранён.";
    }
  }
  async function loadNetworkFeed() {
    const status=document.getElementById("social-feed-status");
    try{
      const result=await window.OCWIdentity.signedFetch(identityApiBase(),"/v1/social/feed",{method:"POST",body:{limit:50}});
      const items=result.items||[];
      const originals=new Map(items.filter(item=>item.event.kind==="post"||item.event.kind==="community_post").map(item=>[item.event.post_id,{event:item.event,commit:item.commit}]));
      networkPosts=items.map(item=>{
        const event=item.event,original=event.kind==="repost"?(item.original||originals.get(event.original_post_id)):null;
        return {id:event.post_id||event.repost_id,authorOneId:event.author_one_id,author:event.author_one_id,
          text:event.kind==="repost"?(event.commentary||"Поделился публикацией."):(event.body||""),
          createdAt:new Date(event.created_at*1000).toISOString(),repost:event.kind==="repost",
          originalPostId:event.original_post_id||"",originalAuthorOneId:original?.event.author_one_id||"",
          originalText:original?.event.body||"",originalAttachments:original?.event.attachments||[],originalCommunityId:original?.event.community_id||"",
          originalCommunityName:original?.community?.name||"",communityId:event.community_id||"",
          communityName:item.community?.name||"",attachments:event.attachments||[],height:item.commit?.height,network:true};
      });
      renderProfile();renderNetworkFeed();
      if(status)status.textContent="Показаны публикации из BFT-подтверждённой социальной ленты.";
      document.getElementById("profile-network-note").textContent="Лента загружена из BFT-подтверждённых публикаций OCW.";
    }catch(error){
      if(status)status.textContent="Общая лента недоступна: "+(error.message||"нет связи с BFT Social API")+".";
      document.getElementById("profile-network-note").textContent="Social API пока недоступен. Локальные данные остаются на этом устройстве.";
      renderNetworkFeed();
    }
  }
  async function uploadImage(file){
    if(!file||!["image/jpeg","image/png","image/webp"].includes(file.type)||file.size>512*1024)
      throw new Error("Для сетевого фото нужны JPG, PNG или WebP до 512 КБ.");
    const buffer=await file.arrayBuffer();let binary="";
    for(const byte of new Uint8Array(buffer))binary+=String.fromCharCode(byte);
    const data=btoa(binary).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
    const result=await window.OCWIdentity.signedFetch(identityApiBase(),"/v1/media/upload",
      {method:"POST",body:{data,mime:file.type}});
    if(!result.sha256||result.replicas<2)throw new Error("Не подтверждена репликация изображения на нескольких узлах.");
    return result;
  }
  async function publishSocialPost(value,attachments=[]){
    if(!profileData.oneId||!window.OCWIdentity)throw new Error("login_required");
    const unsigned={protocol:"ocw-social-event",version:1,kind:"post",post_id:crypto.randomUUID().replace(/-/g,"_"),author_one_id:profileData.oneId,created_at:Math.floor(Date.now()/1000),body:value,attachments,visibility:"public"};
    const signature=await window.OCWIdentity.signProtocol("OCW-SOCIAL-POST-V1\n",unsigned);
    return window.OCWIdentity.signedFetch(identityApiBase(),"/v1/social/events/publish",{method:"POST",body:{event:{...unsigned,signature}}});
  }
  let communityItems=[];
  let selectedCommunity=null;
  async function publishCommunityEvent(event,domain){
    if(!profileData.oneId||!window.OCWIdentity)throw new Error("login_required");
    const signature=await window.OCWIdentity.signProtocol(domain,event);
    return window.OCWIdentity.signedFetch(identityApiBase(),"/v1/social/events/publish",{method:"POST",body:{event:{...event,signature}}});
  }
  async function loadCommunities(){
    const list=document.getElementById("community-list");
    try{
      const result=await window.OCWIdentity.signedFetch(identityApiBase(),"/v1/communities/list",{method:"POST",body:{limit:100}});
      communityItems=result.items||[];list.replaceChildren();
      if(!communityItems.length){const empty=document.createElement("p");empty.className="feed-empty";empty.textContent="Пока нет доступных сообществ. Создайте первое.";list.append(empty);}
      communityItems.forEach(item=>{
        const card=document.createElement("article");card.className="post-card community-card"+(selectedCommunity?.community_id===item.community_id?" is-selected":"");
        const top=document.createElement("div");top.className="community-card-top";
        const emblem=document.createElement("span");emblem.className="community-card-emblem";emblem.textContent=(item.event.name||"О").trim().charAt(0).toUpperCase();
        const tags=document.createElement("div");tags.className="community-card-tags";
        const visibility=document.createElement("span");visibility.className="community-tag";visibility.textContent=item.event.rules.visibility==="private"?"Закрытое":"Публичное";
        const governance=document.createElement("span");governance.className="community-tag community-tag-muted";governance.textContent="BFT · "+item.height;
        tags.append(visibility,governance);top.append(emblem,tags);
        const title=document.createElement("h3");title.textContent=item.event.name;
        const desc=document.createElement("p");desc.className="community-card-description";desc.textContent=item.event.description||"Это сообщество пока не добавило описание.";
        const footer=document.createElement("div");footer.className="community-card-footer";
        const members=document.createElement("span");members.className="community-member-count";members.textContent="♧ "+item.members+" "+(item.members===1?"участник":"участников");
        const open=document.createElement("button");open.type="button";open.className="community-open-button";open.textContent=selectedCommunity?.community_id===item.community_id?"Выбрано":"Посмотреть →";open.setAttribute("aria-label","Открыть сообщество "+item.event.name);open.addEventListener("click",()=>selectCommunity(item));
        footer.append(members,open);card.append(top,title,desc,footer);list.append(card);
      });
      if(selectedCommunity){const current=communityItems.find(x=>x.community_id===selectedCommunity.community_id);if(current)await selectCommunity(current);}
    }catch(error){list.textContent="Не удалось загрузить сообщества: "+(error.message||"Social API недоступен");}
  }
  async function selectCommunity(item){
    selectedCommunity=item;
    document.getElementById("community-directory").hidden=true;
    document.getElementById("community-space").hidden=false;
    document.getElementById("community-space-title").textContent=item.event.name;
    document.getElementById("community-space-avatar").textContent=(item.event.name||"О").trim().charAt(0).toUpperCase();
    document.getElementById("community-space-subtitle").textContent=item.event.description||"Место для общения, идей и совместных инициатив.";
    document.getElementById("community-title").textContent=item.event.name;
    document.getElementById("community-description-view").textContent=item.event.description||"Это сообщество пока не добавило описание.";
    const visibilityLabel=item.event.rules.visibility==="private"?"Закрытое сообщество":"Публичное сообщество";
    const joinLabels={open:"Свободное вступление",approval:"Вступление по заявке",invite:"По приглашению"};
    document.getElementById("community-rules-view").textContent=visibilityLabel+" · "+(joinLabels[item.event.rules.join_policy]||"Правила вступления заданы сообществом")+" · Управление: администраторы";
    document.getElementById("community-id-view").textContent=item.community_id;
    document.getElementById("community-space-visibility").textContent=visibilityLabel;
    document.getElementById("community-space-proof").textContent="BFT · высота "+item.height;
    document.getElementById("community-space-members").textContent=item.members+" "+(item.members===1?"участник":"участников");
    document.querySelectorAll(".community-card").forEach(card=>card.classList.remove("is-selected"));
    const selectedCard=[...document.querySelectorAll(".community-card")].find(card=>card.querySelector("h3")?.textContent===item.event.name);
    if(selectedCard){selectedCard.classList.add("is-selected");const action=selectedCard.querySelector(".community-open-button");if(action)action.textContent="Выбрано";}
    const join=document.getElementById("community-join");join.disabled=false;
    const [membersResult,feedResult]=await Promise.all([
      window.OCWIdentity.signedFetch(identityApiBase(),"/v1/communities/members",{method:"POST",body:{community_id:item.community_id}}),
      window.OCWIdentity.signedFetch(identityApiBase(),"/v1/communities/feed",{method:"POST",body:{community_id:item.community_id,limit:50}})
    ]);
    selectedCommunity.members=membersResult.items||[];
    const mine=selectedCommunity.members.find(x=>x.member_one_id===profileData.oneId);
    join.hidden=(!!mine&&mine.status==="active")||item.event.rules.join_policy==="invite";join.textContent=mine?.status==="pending"?"Заявка отправлена": "Вступить в сообщество";
    join.disabled=mine?.status==="pending";
    document.getElementById("community-post-form").hidden=!(mine&&mine.status==="active");
    document.getElementById("community-space-members").textContent=(membersResult.items||[]).filter(member=>member.status==="active").length+" участников";
    const posts=document.getElementById("community-post-list");posts.replaceChildren();
    (feedResult.items||[]).forEach(item=>{
      const card=document.createElement("article");card.className="post-card community-feed-card";
      const header=document.createElement("div");header.className="community-feed-author";
      const avatar=document.createElement("span");avatar.className="community-feed-avatar";avatar.textContent=(item.event.author_one_id||"У").charAt(0).toUpperCase();
      const authorWrap=document.createElement("div");const author=document.createElement("strong");author.textContent=item.event.author_one_id;
      const authorMeta=document.createElement("small");authorMeta.textContent="Участник сообщества";authorWrap.append(author,authorMeta);header.append(avatar,authorWrap);
      const body=document.createElement("p");body.className="community-feed-body";body.textContent=item.event.body;
      card.append(header,body);
      (item.event.attachments||[]).forEach(media=>{if(!media.sha256)return;const img=document.createElement("img");img.className="post-media";img.loading="lazy";img.alt="Изображение публикации";img.src=identityApiBase()+"/v1/media/"+media.sha256;card.append(img);});
      const proof=document.createElement("small");proof.textContent="BFT · высота "+item.commit.height;
      card.append(proof);posts.append(card);
    });
    const memberList=document.getElementById("community-member-list");memberList.replaceChildren();
    const canManage=!!mine&&mine.status==="active"&&mine.role==="admin";document.getElementById("community-invite-panel").hidden=!canManage;const canApprove=!!mine&&mine.status==="active"&&(mine.role==="admin"||mine.role==="moderator");
    (membersResult.items||[]).forEach(member=>{
      const row=document.createElement("div");row.className="community-member-row";
      const identity=document.createElement("span");identity.className="community-member-avatar";identity.textContent=(member.member_one_id||"У").charAt(0).toUpperCase();
      const info=document.createElement("span");info.className="community-member-info";
      const label=document.createElement("strong");label.textContent=member.member_one_id;
      const meta=document.createElement("small");const roles={admin:"Администратор",moderator:"Модератор",member:"Участник"};const statuses={active:"В сообществе",pending:"Ожидает одобрения",invited:"Приглашён",removed:"Исключён"};meta.textContent=(roles[member.role]||member.role)+" · "+(statuses[member.status]||member.status);
      info.append(label,meta);row.append(identity,info);
      if(member.status==="removed")return;
      if(canApprove&&member.status==="pending"){
        const approve=document.createElement("button");approve.type="button";approve.className="outline-button";approve.textContent="Одобрить";
        approve.addEventListener("click",()=>submitMembershipAction(member.member_one_id,"approve","member",(member.revision||1)+1));row.append(approve);
      }
      if(canManage&&member.member_one_id!==selectedCommunity.creator_one_id&&member.status==="active"){
        const roleButton=document.createElement("button");roleButton.type="button";roleButton.className="outline-button";
        roleButton.textContent=member.role==="moderator"?"Снять модератора":"Назначить модератор";
        roleButton.addEventListener("click",()=>submitMembershipAction(member.member_one_id,member.role==="moderator"?"demote":"promote",member.role==="moderator"?"member":"moderator",(member.revision||1)+1));row.append(roleButton);
        const remove=document.createElement("button");remove.type="button";remove.className="outline-button";remove.textContent="Исключить";
        remove.addEventListener("click",()=>submitMembershipAction(member.member_one_id,"remove","member",(member.revision||1)+1));row.append(remove);
      }
      memberList.append(row);
    });
  }
  document.getElementById("community-invite-button").addEventListener("click",async()=>{
    if(!selectedCommunity)return;
    const target=document.getElementById("community-invite-one-id").value.trim();
    if(target.length<4||target.length>128){notify("Укажите корректный ONE ID.");return;}
    const current=(await window.OCWIdentity.signedFetch(identityApiBase(),"/v1/communities/members",{method:"POST",body:{community_id:selectedCommunity.community_id}})).items||[];
    const existing=current.find(item=>item.member_one_id===target);
    await submitMembershipAction(target,"invite","member",(existing?.revision||0)+1);
    document.getElementById("community-invite-one-id").value="";
  });
  async function submitMembershipAction(target,action,role,revision){
    if(!selectedCommunity)return;
    const unsigned={protocol:"ocw-social-event",version:1,kind:"community_member",
      membership_id:crypto.randomUUID().replace(/-/g,"_"),community_id:selectedCommunity.community_id,
      author_one_id:profileData.oneId,target_one_id:target,action,role,
      revision:revision||1,
      created_at:Math.floor(Date.now()/1000)};
    try{const result=await publishCommunityEvent(unsigned,"OCW-COMMUNITY-MEMBER-V1\n");notify("Изменение членства подтверждено BFT на высоте "+result.height+".");await selectCommunity(selectedCommunity);await loadCommunities();}
    catch(error){notify("Изменение членства отклонено: "+error.message);}
  }
  document.getElementById("community-back").addEventListener("click",()=>{
    document.getElementById("community-space").hidden=true;
    document.getElementById("community-directory").hidden=false;
    selectedCommunity=null;
    loadCommunities();
  });
  document.querySelectorAll("[data-community-tab]").forEach(button=>button.addEventListener("click",()=>{
    const tab=button.dataset.communityTab;
    document.querySelectorAll("[data-community-tab]").forEach(item=>item.classList.toggle("is-active",item===button));
    document.querySelectorAll("[data-community-panel]").forEach(panel=>{
      const active=panel.dataset.communityPanel===tab;
      panel.hidden=!active;panel.classList.toggle("is-active",active);
    });
  }));
  document.getElementById("community-refresh").addEventListener("click",loadCommunities);
  document.getElementById("community-create-form").addEventListener("submit",async event=>{
    event.preventDefault();
    const unsigned={protocol:"ocw-social-event",version:1,kind:"community_create",
      community_id:crypto.randomUUID().replace(/-/g,"_"),author_one_id:profileData.oneId,
      created_at:Math.floor(Date.now()/1000),name:document.getElementById("community-name").value.trim(),
      description:document.getElementById("community-description").value.trim(),
      rules:{visibility:document.getElementById("community-visibility").value,
        join_policy:document.getElementById("community-join-policy").value,governance:"creator_admin"}};
    try{const result=await publishCommunityEvent(unsigned,"OCW-COMMUNITY-CREATE-V1\n");notify("Сообщество создано и подтверждено BFT на высоте "+result.height+".");event.target.reset();await loadCommunities();}
    catch(error){notify("Не удалось создать сообщество: "+error.message);}
  });
  document.getElementById("community-join").addEventListener("click",async()=>{
    if(!selectedCommunity)return;
    const unsigned={protocol:"ocw-social-event",version:1,kind:"community_member",
      membership_id:crypto.randomUUID().replace(/-/g,"_"),community_id:selectedCommunity.community_id,
      author_one_id:profileData.oneId,target_one_id:profileData.oneId,action:"join",role:"member",
      revision:((selectedCommunity.members||[]).find(member=>member.member_one_id===profileData.oneId)?.revision||0)+1,
      created_at:Math.floor(Date.now()/1000)};
    try{const result=await publishCommunityEvent(unsigned,"OCW-COMMUNITY-MEMBER-V1\n");notify("Заявка на вступление записана в BFT на высоте "+result.height+".");await selectCommunity(selectedCommunity);}
    catch(error){notify("Не удалось вступить: "+error.message);}
  });
  document.getElementById("community-post-form").addEventListener("submit",async event=>{
    event.preventDefault();if(!selectedCommunity)return;
    const input=document.getElementById("community-post-input"),body=input.value.trim();if(!body)return;
    const unsigned={protocol:"ocw-social-event",version:1,kind:"community_post",
      post_id:crypto.randomUUID().replace(/-/g,"_"),community_id:selectedCommunity.community_id,
      author_one_id:profileData.oneId,created_at:Math.floor(Date.now()/1000),body,attachments:[]};
    try{const file=document.getElementById("community-post-file")?.files[0];unsigned.attachments=file?[await uploadImage(file)]:[];const result=await publishCommunityEvent(unsigned,"OCW-COMMUNITY-POST-V1\n");input.value="";notify("Публикация сообщества подтверждена BFT на высоте "+result.height+".");await selectCommunity(selectedCommunity);await loadNetworkFeed();}
    catch(error){notify("Не удалось опубликовать: "+error.message);}
  });
  window.addEventListener("ocw:identity-session", event => {
    identityAuthenticated = true;
    profileIdentity = window.OCWIdentity?.getActiveIdentityDocument?.() || null;
    profileData.oneId = event.detail?.oneId || profileIdentity?.one_id || profileData.oneId;
    profileData.displayName = profileIdentity?.display_name || profileData.displayName;
    profileData.participantType = profileIdentity?.participant_type || profileData.participantType;
    renderProfile();
    loadNetworkProfile();
    loadNetworkFeed();
  });
  document.getElementById("profile-edit-toggle").addEventListener("click",()=>{
    document.getElementById("profile-name-input").value=profileData.displayName;
    document.getElementById("profile-bio-input").value=profileData.bio;
    document.getElementById("profile-edit-form").hidden=false;
  });
  document.getElementById("profile-edit-cancel").addEventListener("click",()=>{document.getElementById("profile-edit-form").hidden=true;});
  document.getElementById("profile-edit-form").addEventListener("submit",async event=>{
    event.preventDefault();
    const file=document.getElementById("profile-photo-input").files[0];
    if(file){try{const uploaded=await uploadImage(file);profileData.avatarHash=uploaded.sha256;profileData.photo=identityApiBase()+"/v1/media/"+uploaded.sha256;}
      catch(error){notify("Фотография не сохранена в сети: "+error.message);return;}}
    profileData.displayName=document.getElementById("profile-name-input").value.trim()||profileData.displayName;
    profileData.bio=document.getElementById("profile-bio-input").value.trim();
    if(profileData.oneId){
      const unsigned={protocol:"ocw-social-event",version:1,kind:"profile",author_one_id:profileData.oneId,revision:Date.now(),display_name:profileData.displayName,bio:profileData.bio,avatar:profileData.avatarHash||null,updated_at:Math.floor(Date.now()/1000)};
      try{
        const signature=await window.OCWIdentity.signProtocol("OCW-SOCIAL-PROFILE-V1\n",unsigned);
        const result=await window.OCWIdentity.signedFetch(identityApiBase(),"/v1/social/events/publish",{method:"POST",body:{event:{...unsigned,signature}}});
        notify("Профиль и ссылка на распределённую фотографию подтверждены BFT на высоте "+result.height+".");
      }catch(error){notify("Изменения профиля сохранены локально; сетевое подтверждение не получено: "+error.message);}
    }
    document.getElementById("profile-edit-form").hidden=true;renderProfile();
  });
  document.getElementById("profile-post-form").addEventListener("submit",async event=>{
    event.preventDefault();const input=document.getElementById("profile-post-input"),value=input.value.trim();if(!value)return;
    try{const file=document.getElementById("profile-post-file")?.files[0],attachments=file?[await uploadImage(file)]:[];const result=await publishSocialPost(value,attachments);input.value="";notify("Публикация подтверждена BFT на высоте "+result.height+".");await loadNetworkFeed();}
    catch(error){notify(error.message==="login_required"?"Сначала войдите с ONE ID.":"Не удалось опубликовать: "+error.message);}
  });
  document.addEventListener("click",async event=>{
    const button=event.target.closest(".share-button");if(!button)return;
    const postId=button.dataset.postId;if(!postId || !profileData.oneId)return;
    const unsigned={protocol:"ocw-social-event",version:1,kind:"repost",repost_id:crypto.randomUUID().replace(/-/g,"_"),author_one_id:profileData.oneId,original_post_id:postId,created_at:Math.floor(Date.now()/1000),commentary:""};
    try{
      const signature=await window.OCWIdentity.signProtocol("OCW-SOCIAL-REPOST-V1\n",unsigned);
      const result=await window.OCWIdentity.signedFetch(identityApiBase(),"/v1/social/events/publish",{method:"POST",body:{event:{...unsigned,signature}}});
      notify("Перепубликация подтверждена BFT на высоте "+result.height+".");loadNetworkFeed();
    }catch(error){notify("Не удалось перепубликовать: "+error.message);}
  });
  renderProfile();renderNetworkFeed();


  function identityApiBase() {
    const config = window.OCW_CONFIG || {};
    const base = typeof config.apiBaseUrl === "string" ? config.apiBaseUrl.trim().replace(/\/+$/, "") : "";
    if (!base) throw new Error("api_not_configured");
    const parsed = new URL(base);
    if (parsed.protocol !== "https:" && parsed.hostname !== "localhost" && parsed.hostname !== "127.0.0.1") {
      throw new Error("https_required");
    }
    return base;
  }

  function identityMessage(error) {
    const messages = {
      api_not_configured: "Адрес API узла ещё не настроен. ONE ID создан локально, но не зарегистрирован в сети.",
      https_required: "Для сетевого входа требуется HTTPS. Исключение — локальный тестовый узел.",
      secure_context_required: "Для защищённого хранилища откройте сайт через HTTPS.",
      local_identity_not_found: "В этом браузере нет локального зашифрованного хранилища для указанного ONE ID.",
      controller_password_too_short: "Пароль хранилища должен содержать не менее 14 символов.",
      controller_password_mismatch: "Пароли локального хранилища не совпадают.",
      guardian_password_too_short: "Каждый пароль хранителя должен содержать не менее 14 символов.",
      guardian_passwords_must_differ: "Для трёх хранителей нужны три разных пароля.",
      registration_not_finalized: "Узел не подтвердил BFT-финализацию. ONE ID не считается зарегистрированным.",
      login_required: "Сначала войдите с ONE ID."
    };
    return messages[error.message] || "Операция не выполнена. Проверьте пароль, API узла и доступность BFT-кворума.";
  }

  const createForm = document.getElementById("identity-create-form");
  const loginForm = document.getElementById("identity-login-form");
  const sessionPanel = document.getElementById("identity-session-panel");
  const identityNotice = document.getElementById("identity-notice");
  let pendingIdentityId = null;
  const pendingRegistrationButton = document.getElementById("identity-register-pending");

  pendingRegistrationButton.addEventListener("click", async () => {
    try {
      const base = identityApiBase();
      const oneId = pendingIdentityId || document.getElementById("identity-login-one-id").value.trim();
      const identityDocument = await window.OCWIdentity.getLocalIdentity(oneId);
      if (!identityDocument) throw new Error("local_identity_not_found");
      identityNotice.textContent = "Отправляем публичный документ и ожидаем BFT-финализацию…";
      const result = await window.OCWIdentity.registerIdentity(base, identityDocument);
      pendingRegistrationButton.hidden = true;
      identityNotice.textContent = "ONE ID подтверждён BFT-реестром: " + result.one_id + ".";
      notify("ONE ID зарегистрирован в BFT-реестре.");
    } catch (error) {
      identityNotice.textContent = identityMessage(error);
    }
  });

  document.querySelectorAll("[data-identity-action]").forEach(button => button.addEventListener("click", () => {
    const register = button.dataset.identityAction === "register";
    createForm.hidden = !register;
    loginForm.hidden = register;
    sessionPanel.hidden = true;
    pendingRegistrationButton.hidden = register;
    document.getElementById("identity-action-title")?.remove();
    identityNotice.textContent = register
      ? "Создайте ONE ID за несколько шагов. Резервное восстановление можно настроить отдельно."
      : "Введите ONE ID и пароль локального хранилища. Пароль и закрытый ключ не передаются узлу.";
  }));


  const emailFields = document.getElementById("identity-email-fields");
  const emailInput = document.getElementById("identity-email");
  const emailCodeFields = document.getElementById("identity-email-code-fields");
  const emailCodeInput = document.getElementById("identity-email-code");
  const emailStatus = document.getElementById("identity-email-status");
  let verifiedEmailToken = null;
  let verifiedEmailAddress = null;
  document.getElementById("identity-participant-type").addEventListener("change", event => {
    const human = event.target.value === "human";
    emailFields.hidden = !human;
    emailInput.required = human;
    verifiedEmailToken = null;
    verifiedEmailAddress = null;
    emailCodeFields.hidden = true;
  });
  document.getElementById("identity-email-send-code").addEventListener("click", async () => {
    try {
      const base = identityApiBase();
      const email = emailInput.value.trim().toLowerCase();
      emailStatus.textContent = "Отправляем код подтверждения…";
      const response = await fetch(base + "/v1/identity/email/request-code", {
        method: "POST", headers: {"Content-Type": "application/json"},
        body: JSON.stringify({email}), cache: "no-store", credentials: "omit"
      });
      const result = await response.json();
      if (!response.ok) throw new Error(result.error || "email_delivery_failed");
      verifiedEmailToken = null;
      verifiedEmailAddress = null;
      emailCodeFields.hidden = false;
      emailStatus.textContent = "Код отправлен. Он действует 10 минут.";
    } catch (error) { emailStatus.textContent = identityMessage(error); }
  });
  document.getElementById("identity-email-verify-code").addEventListener("click", async () => {
    try {
      const base = identityApiBase();
      const email = emailInput.value.trim().toLowerCase();
      const response = await fetch(base + "/v1/identity/email/verify-code", {
        method: "POST", headers: {"Content-Type": "application/json"},
        body: JSON.stringify({email, code: emailCodeInput.value.trim()}),
        cache: "no-store", credentials: "omit"
      });
      const result = await response.json();
      if (!response.ok || !result.verified) throw new Error(result.error || "email_code_rejected");
      verifiedEmailToken = result.delivery_token;
      verifiedEmailAddress = email;
      emailStatus.textContent = "Почта подтверждена. Теперь можно создать ONE ID.";
    } catch (error) {
      verifiedEmailToken = null;
      verifiedEmailAddress = null;
      emailStatus.textContent = identityMessage(error);
    }
  });

  createForm.addEventListener("submit", async event => {
    event.preventDefault();
    const guardianPasswords = [1, 2, 3].map(index =>
      document.getElementById("guardian-password-" + index).value);
    const guardianConfirmations = [1, 2, 3].map(index =>
      document.getElementById("guardian-confirm-" + index).value);
    const recoveryFieldsUsed = guardianPasswords.some(Boolean) || guardianConfirmations.some(Boolean);
    if (recoveryFieldsUsed && guardianPasswords.some((password, index) =>
      !password || password !== guardianConfirmations[index])) {
      identityNotice.textContent = "Заполните все три пароля хранителей и их подтверждения либо оставьте настройку пустой.";
      return;
    }
    const isHuman = document.getElementById("identity-participant-type").value === "human";
    if (isHuman && (!verifiedEmailToken || verifiedEmailAddress !== emailInput.value.trim().toLowerCase())) {
      identityNotice.textContent = "Сначала подтвердите электронную почту."; return;
    }
    const controllerPassword = document.getElementById("controller-password").value;
    const controllerConfirmation = document.getElementById("controller-confirmation").value;
    if (controllerPassword !== controllerConfirmation) {
      identityNotice.textContent = "Пароли локального хранилища не совпадают.";
      return;
    }
    try {
      identityNotice.textContent = "Создаём ONE ID и защищаем ключи на этом устройстве…";
      const created = await window.OCWIdentity.createIdentity({
        displayName: document.getElementById("identity-display-name").value,
        participantType: document.getElementById("identity-participant-type").value,
        controllerPassword,
        controllerConfirmation,
        ...(recoveryFieldsUsed ? {guardianPasswords} : {})
      });
      const downloadContainer = document.getElementById("guardian-download-links");
      downloadContainer.replaceChildren();
      created.guardianFiles.forEach(file => {
        const link = document.createElement("a");
        link.href = file.url;
        link.download = file.filename;
        link.textContent = "Скачать " + file.filename;
        downloadContainer.appendChild(link);
      });
      const publicDocumentBlob = new Blob(
        [JSON.stringify(created.document, null, 2) + "\n"],
        {type: "application/json"});
      const publicDocumentLink = document.createElement("a");
      publicDocumentLink.href = URL.createObjectURL(publicDocumentBlob);
      publicDocumentLink.download = "one-id-public-document.json";
      publicDocumentLink.textContent = "Скачать публичный документ ONE ID";
      downloadContainer.appendChild(publicDocumentLink);
      pendingIdentityId = created.document.one_id;
      document.getElementById("identity-login-one-id").value = pendingIdentityId;
      createForm.reset();
      identityNotice.textContent = "Локальный ONE ID создан: " + pendingIdentityId +
        ". Ключи восстановления созданы и зашифрованы локально. ";
      let base;
      try {
        base = identityApiBase();
      } catch (error) {
        identityNotice.textContent += identityMessage(error);
        pendingRegistrationButton.hidden = false;
        return;
      }
      identityNotice.textContent += "Отправляем только публичный документ и ожидаем BFT-финализацию…";
      const result = await window.OCWIdentity.registerIdentity(base, created.document);
      pendingRegistrationButton.hidden = true;
      identityNotice.textContent = "ONE ID зарегистрирован и подтверждён BFT-реестром: " +
        result.one_id + (Number.isInteger(result.height) ? " · высота " + result.height : "") + ".";
      if (isHuman && verifiedEmailToken) {
        const files = await window.OCWIdentity.exportRecoveryGuardianFilesForEmail(
          created.document.one_id, controllerPassword);
        const encodedFiles = [];
        for (const file of files) {
          const blob = await fetch(file.url).then(response => response.blob());
          const bytes = new Uint8Array(await blob.arrayBuffer());
          let binary = "";
          for (let offset = 0; offset < bytes.length; offset += 0x8000) {
            binary += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000));
          }
          encodedFiles.push({filename: file.filename, content_base64: btoa(binary)});
        }
        const delivery = await fetch(base + "/v1/identity/email/send-recovery", {
          method: "POST", headers: {"Content-Type": "application/json"},
          body: JSON.stringify({email: verifiedEmailAddress, delivery_token: verifiedEmailToken,
            one_id: created.document.one_id, files: encodedFiles}),
          cache: "no-store", credentials: "omit", signal: AbortSignal.timeout(20000)
        });
        const deliveryResult = await delivery.json();
        if (!delivery.ok || !deliveryResult.sent) throw new Error(deliveryResult.error || "recovery_email_failed");
        verifiedEmailToken = null;
        identityNotice.textContent += " Три зашифрованных файла отправлены на подтверждённую почту. Пароль к файлам не отправлялся.";
      }
      identityNotice.textContent += " Теперь выполните вход с заданным паролем.";
      notify("ONE ID зарегистрирован в BFT-реестре.");
      createForm.hidden = true;
      loginForm.hidden = false;
    } catch (error) {
      identityNotice.textContent = identityMessage(error);
      if (pendingIdentityId) {
        pendingRegistrationButton.hidden = false;
        identityNotice.textContent += " Локальная копия сохранена: " + pendingIdentityId +
          ". Её можно зарегистрировать позже, когда API будет доступен.";
      }
    }
  });

  loginForm.addEventListener("submit", async event => {
    event.preventDefault();
    await checkNetworkApi();
    if (!networkBftUsable) {
      identityNotice.textContent = "Вход пока заблокирован: сначала настройте узел и дождитесь подтверждённого актуального BFT-кворума.";
      return;
    }
    try {
      const base = identityApiBase();
      const oneId = document.getElementById("identity-login-one-id").value.trim();
      const password = document.getElementById("identity-login-password").value;
      identityNotice.textContent = "Расшифровываем ключ только в браузере и проверяем challenge узла…";
      const result = await window.OCWIdentity.login(base, oneId, password);
      document.getElementById("identity-session-one-id").textContent = result.oneId;
      document.getElementById("identity-session-proof").textContent = result.signedRequestVerified
        ? "Узел проверил подпись контрольного запроса. Закрытый ключ не покидал браузер."
        : "Вход выполнен, но проверка подписи запроса не завершилась.";
      sessionPanel.hidden = false;
      createForm.hidden = true;
      loginForm.hidden = true;
      document.getElementById("identity-login-password").value = "";
      identityNotice.textContent = "Вход выполнен. Сеанс хранится только в памяти этой вкладки и завершится при закрытии или перезагрузке страницы.";
      window.dispatchEvent(new CustomEvent("ocw:identity-session", {
        detail: {oneId: result.oneId, localVaultPassword: password}
      }));
      showView("profile");
      notify("Вы вошли с ONE ID.");
    } catch (error) {
      identityNotice.textContent = identityMessage(error);
    }
  });

  const recoveryForm = document.getElementById("identity-recovery-form");
  recoveryForm.addEventListener("submit", async event => {
    event.preventDefault();
    try {
      const documentFile = document.getElementById("identity-recovery-document").files[0];
      if (!documentFile) throw new Error("previous_identity_document_required");
      const previousDocument = JSON.parse(await documentFile.text());
      const guardianCustodyFiles = [];
      for (let index = 1; index <= 3; index += 1) {
        const file = document.getElementById("identity-recovery-guardian-" + index).files[0];
        const passphrase = document.getElementById("identity-recovery-password-" + index).value;
        if (!file && !passphrase) continue;
        if (!file || !passphrase) throw new Error("guardian_file_and_password_required");
        guardianCustodyFiles.push({
          payload: JSON.parse(await file.text()),
          passphrase
        });
      }
      const newPassword = document.getElementById("identity-recovery-new-password").value;
      const confirmation = document.getElementById("identity-recovery-new-confirmation").value;
      if (newPassword !== confirmation) throw new Error("controller_password_mismatch");
      identityNotice.textContent = "Проверяем файлы хранителей и формируем подписанный переход. Закрытые ключи остаются в браузере…";
      const recovered = await window.OCWIdentity.recoverIdentity(
        identityApiBase(), previousDocument, newPassword, guardianCustodyFiles);
      document.getElementById("identity-login-one-id").value = recovered.document.one_id;
      recoveryForm.reset();
      recoveryForm.closest("details").open = false;
      identityNotice.textContent = "Восстановление ONE ID подтверждено BFT-реестром: " +
        recovered.document.one_id + " · новая ревизия " + recovered.document.revision +
        ". Войдите с новым паролем ключа управления.";
      loginForm.hidden = false;
      createForm.hidden = true;
      notify("Восстановление ONE ID завершено.");
    } catch (error) {
      identityNotice.textContent = identityMessage(error);
    }
  });

  document.getElementById("identity-sign-test").addEventListener("click", async () => {
    try {
      const result = await window.OCWIdentity.signedFetch(identityApiBase(),
        "/v1/identity/request/verify", {method: "POST", body: {operation: "profile.read"}});
      document.getElementById("identity-session-proof").textContent =
        "Подпись проверена узлом. ONE ID: " + result.one_id + " · запрос: " + result.path;
      notify("Подпись запроса подтверждена.");
    } catch (error) {
      identityNotice.textContent = identityMessage(error);
    }
  });

  document.getElementById("identity-logout").addEventListener("click", async () => {
    let revocationConfirmed = true;
    try {
      await window.OCWIdentity.logout(identityApiBase());
    } catch (error) {
      revocationConfirmed = false;
    }
    sessionPanel.hidden = true;
    identityAuthenticated = false;
    document.getElementById("profile-identity-card").hidden = true;
    document.getElementById("profile-wallet-card").hidden = true;
    loginForm.hidden = false;
    document.getElementById("identity-login-password").value = "";
    identityNotice.textContent = revocationConfirmed
      ? "Вы вышли. Узел подтвердил отзыв сеанса; зашифрованный ONE ID остался на этом устройстве."
      : "Локальный сеанс закрыт, но узел не подтвердил отзыв токена. Он истечёт автоматически.";
    notify("Сеанс завершён.");
  });

  document.querySelectorAll(".reaction-button,.comment-button,.share-button").forEach(button => button.addEventListener("click", () => notify("Действие доступно после подключения пользовательских данных к сети.")));


  let networkBftUsable = false;

  function renderNetworkSnapshot(data) {
    const title = document.getElementById("live-network-title");
    const description = document.getElementById("live-network-description");
    const banner = document.getElementById("live-network-status");
    const healthy = data.healthy === true;
    const matches = Number.isInteger(data.matching_validators)
      ? data.matching_validators
      : Array.isArray(data.matching_validators) ? data.matching_validators.length : 0;
    const quorum = Number.isInteger(data.quorum) ? data.quorum : 0;
    const bft = data.bft || data;
    const completeCheckpoint = Number.isInteger(bft.epoch) && Number.isInteger(bft.height) &&
      typeof (bft.value_hash || data.value_hash) === "string" &&
      (bft.value_hash || data.value_hash).length > 0;
    const usable = data.usable === true || (
      data.network_connected === true && data.state === "quorum_verified" &&
      quorum > 0 && matches >= quorum && completeCheckpoint
    );
    document.getElementById("network-node-health").textContent = healthy ? "Доступен" : "Нет ответа";
    document.getElementById("network-node-id").textContent = data.node_id
      ? "Узел: " + data.node_id : (data.configured ? "HTTPS API отвечает" : "Адрес API не задан");
    document.getElementById("network-quorum-value").textContent = quorum > 0 ? matches + " / " + quorum : "—";
    document.getElementById("network-validator-value").textContent = quorum > 0
      ? "Совпадающие валидаторы / кворум" : "Кворум пока не известен";
    document.getElementById("network-checkpoint-value").textContent = completeCheckpoint
      ? "Эпоха " + bft.epoch + " · высота " + bft.height : "Нет контрольной точки";
    document.getElementById("network-hash-value").textContent = completeCheckpoint
      ? "Хеш: " + (bft.value_hash || data.value_hash).slice(0, 20) + "…" : "Хеш не подтверждён";
    networkBftUsable = usable;
    banner.dataset.state = usable ? "connected" : "disconnected";
    if (usable) {
      title.textContent = "Узел сообщает: BFT-кворум подтверждён";
      description.textContent = "Совпадающие валидаторы: " + matches + " · необходимый кворум: " +
        quorum + " · эпоха: " + bft.epoch + " · высота: " + bft.height +
        ". Это статус настроенного узла, а не доказательство независимости его оператора.";
    } else {
      title.textContent = healthy
        ? "API доступен, но актуальный BFT-кворум не подтверждён"
        : "Нет подтверждённого подключения к узлу";
      description.textContent = data.reason || "Проверьте HTTPS-адрес и доступность BFT-кворума.";
    }
  }

  async function checkNetworkApi() {
    const config = window.OCW_CONFIG || {};
    const base = typeof config.apiBaseUrl === "string" ? config.apiBaseUrl.trim().replace(/\/+$/, "") : "";
    const title = document.getElementById("live-network-title");
    const description = document.getElementById("live-network-description");
    const banner = document.getElementById("live-network-status");
    if (!base) {
      banner.dataset.state = "disconnected";
      title.textContent = "API узла не настроен";
      description.textContent = "Укажите HTTPS-адрес действующего узла. Показатели сети пока не получены.";
      renderNetworkSnapshot({configured:false,healthy:false,usable:false,reason:"Адрес API узла не настроен."});
      return;
    }
    title.textContent = "Проверяем подключение к API узла…";
    description.textContent = "Получаем состояние сервиса и свежесть BFT-кворума.";
    try {
      if (window.OCWAndroid && typeof window.OCWAndroid.getNetworkSnapshot === "function") {
        const snapshot = JSON.parse(window.OCWAndroid.getNetworkSnapshot());
        renderNetworkSnapshot(snapshot);
        return;
      }
      const [healthResponse, statusResponse] = await Promise.all([
        fetch(base + "/health", {headers:{Accept:"application/json"},cache:"no-store",signal:AbortSignal.timeout(5000)}),
        fetch(base + "/v1/network/status", {headers:{Accept:"application/json"},cache:"no-store",signal:AbortSignal.timeout(8000)})
      ]);
      if (!healthResponse.ok || !statusResponse.ok) throw new Error("HTTP " + (!statusResponse.ok ? statusResponse.status : healthResponse.status));
      const health = await healthResponse.json();
      const status = await statusResponse.json();
      renderNetworkSnapshot({...status,healthy:health.ok===true,node_id:health.node_id||null});
    } catch (error) {
      renderNetworkSnapshot({configured:true,healthy:false,usable:false,state:"unavailable",
        reason:"Не удалось получить безопасный ответ API. Проверьте адрес, HTTPS, CORS и доступность узла."});
    }
  }

  const networkApiForm = document.getElementById("network-api-form");
  const networkApiInput = document.getElementById("network-api-url");
  const networkApiConfigStatus = document.getElementById("network-api-config-status");
  if (networkApiInput) networkApiInput.value = window.OCW_CONFIG?.apiBaseUrl || "";
  networkApiForm?.addEventListener("submit", event => {
    event.preventDefault();
    const raw = networkApiInput.value.trim();
    try {
      const parsed = new URL(raw);
      if (parsed.protocol !== "https:" || !parsed.hostname || parsed.username || parsed.password ||
          parsed.search || parsed.hash || (parsed.pathname && parsed.pathname !== "/")) {
        throw new Error("Укажите только HTTPS-адрес узла без пути, логина и параметров.");
      }
      const base = parsed.origin;
      if (window.OCWAndroid && typeof window.OCWAndroid.setApiBaseUrl === "function") {
        const saved = JSON.parse(window.OCWAndroid.setApiBaseUrl(base));
        if (!saved.ok) throw new Error(saved.error || "Не удалось сохранить адрес.");
      }
      try { localStorage.setItem("ocw-api-base-v1", base); } catch {}
      window.OCW_CONFIG = {...(window.OCW_CONFIG||{}),apiBaseUrl:base};
      networkApiConfigStatus.textContent = "Адрес сохранён локально. Проверяем узел…";
      checkNetworkApi();
    } catch (error) {
      networkApiConfigStatus.textContent = error.message || "Некорректный HTTPS-адрес.";
    }
  });
  document.getElementById("network-api-clear")?.addEventListener("click", () => {
    try { localStorage.removeItem("ocw-api-base-v1"); } catch {}
    try { window.OCWAndroid?.clearApiBaseUrl?.(); } catch {}
    window.OCW_CONFIG = {...(window.OCW_CONFIG||{}),apiBaseUrl:""};
    networkApiInput.value = "";
    networkApiConfigStatus.textContent = "Адрес API удалён с этого устройства.";
    checkNetworkApi();
  });
  document.getElementById("network-api-refresh")?.addEventListener("click", checkNetworkApi);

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