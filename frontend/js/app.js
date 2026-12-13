/* Онбординг-анкета ProofAudit, 5 шагов:
   1 ссылка → 2 файл Kubernetes → 3 вопросы (4 × 5 ответов) → 4 пустое поле пожеланий →
   5 ревью: редактируемый черновик (из ссылки, ответов, пожеланий) + сетевые зоны + теги → дашборд. */
(function () {
  const root = document.getElementById("app");
  const esc = (s) => String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const MAX_BYTES = 2 * 1024 * 1024;
  const KUBECTL = "kubectl get deploy,sts,ds,svc,netpol,ns -A -o yaml";
  const DEMO_SITE = "shopdemo.example";
  const ADMIN_ZONE = "zone:admin";
  const CIDR_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/;

  /* ---------- вопросы: кто имеет доступ ---------- */
  const Q_KEYS = ["website", "backend", "storage", "admin"];
  const QUESTIONS = {
    website: { label: "Сайт", title: "Кто может открыть сайт?" },
    backend: { label: "Бэкенд", title: "Кто может обращаться к бэкенду?" },
    storage: { label: "Хранилище данных", title: "Кто может подключаться к хранилищу данных?" },
    admin: { label: "Админка и мониторинг", title: "Кто может заходить в админку и мониторинг?" },
  };
  const OPTIONS = [
    { id: "anyone", title: "Все в интернете", hint: "Любой адрес" },
    { id: "inside", title: "Любой сервис внутри", hint: "Только из кластера, не из интернета" },
    { id: "selected", title: "Только выбранные", hint: "Определённые сервисы или админская подсеть" },
    { id: "nobody", title: "Никто", hint: "Входящие подключения не нужны" },
    { id: "unsure", title: "Не знаю", hint: "Покажем, у кого доступ есть сейчас" },
  ];
  const OPT = Object.fromEntries(OPTIONS.map((o) => [o.id, o]));

  /* ---------- экраны ---------- */
  const SCREENS = ["site", "file", "q:website", "q:backend", "q:storage", "q:admin", "notes", "review", "done"];
  const GROUPS = [
    { name: "Сайт", screens: ["site"] },
    { name: "Конфиги", screens: ["file"] },
    { name: "Вопросы", screens: ["q:website", "q:backend", "q:storage", "q:admin"] },
    { name: "Пожелания", screens: ["notes"] },
    { name: "Проверка", screens: ["review"] },
  ];

  const S = {
    i: 0, maxI: 0,
    site: "", siteErr: "",
    fileLabel: "", parsed: null, busy: false, fileErr: "",
    targets: { website: null, backend: null, storage: null, admin: null },
    answers: { website: null, backend: null, storage: null, admin: null },
    sources: { website: [], backend: [], storage: [], admin: [] },
    zones: { internal: "10.0.0.0/8", admin: "10.0.99.0/24" },
    notes: "",
    draftReady: false,
    company: "", description: "", accessSummary: "", notesSummary: "",
    tags: [], spareTags: [],
  };

  /* ---------- данные из файла ---------- */
  const workloads = () => (S.parsed && S.parsed.model ? S.parsed.model.workloads : []);
  const inventory = () => (S.parsed ? S.parsed.inventory || [] : []);
  const wById = (id) => workloads().find((w) => w.id === id);
  const invById = (id) => inventory().find((x) => x.id === id);
  const parsedOk = () => S.parsed && !(S.parsed.errors && S.parsed.errors.length) && workloads().length > 0;
  const shortName = (id) => (id === ADMIN_ZONE ? "админская подсеть" : (id || "").split("/").pop());

  function autoMap() {
    const ws = workloads();
    const guess = (id) => (invById(id) || {}).guess;
    const find = (fn) => (ws.find(fn) || {}).id || null;
    S.targets = {
      storage: find((w) => guess(w.id) === "database"),
      admin: find((w) => guess(w.id) === "admin" || /grafana|prometheus|monitor|kibana/i.test(w.name)),
      backend: find((w) => /^(api|backend|server)/i.test(w.name)),
      website: find((w) => /web|front|site/i.test(w.name)) || find((w) => guess(w.id) === "web"),
    };
    S.sources = {
      website: [],
      backend: S.targets.website ? [S.targets.website] : [],
      storage: S.targets.backend ? [S.targets.backend] : [],
      admin: [ADMIN_ZONE],
    };
    S.draftReady = false;
  }

  /* ---------- сайт ---------- */
  function hostOf(s) {
    const v = (s || "").trim();
    if (!v) return null;
    try {
      const u = new URL(/^[a-z]+:\/\//i.test(v) ? v : "https://" + v);
      return /^[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(u.hostname) ? u.hostname.replace(/^www\./, "") : null;
    } catch (e) { return null; }
  }
  const companyFromHost = (h) => { const b = (h || "").split(".")[0] || ""; return b ? b[0].toUpperCase() + b.slice(1) : ""; };

  /* ---------- зоны ---------- */
  const splitList = (s) => s.split(/[,\s]+/).map((x) => x.trim()).filter(Boolean);
  function cidrOk(c) {
    const m = c.match(CIDR_RE);
    return !!m && m.slice(1, 5).every((o) => Number(o) <= 255) && Number(m[5]) <= 32;
  }
  function zoneErr(key) {
    const list = splitList(S.zones[key]);
    if (key === "internal" && !list.length) return "Укажите хотя бы одну подсеть. Формат: 10.0.0.0/8";
    return list.every(cidrOk) ? "" : key === "internal" ? "Формат: 10.0.0.0/8" : "Формат: 10.0.99.0/24";
  }

  /* ---------- ответы → политики (Policy JSON, input-spec 6.2) ---------- */
  function answerText(k) {
    const a = S.answers[k];
    if (!a) return "—";
    return OPT[a].title.charAt(0).toLowerCase() + OPT[a].title.slice(1);
  }
  function buildPolicies() {
    const out = [];
    // origin по контракту ядра: template | custom; политики анкеты строит код → template
    const add = (p) => out.push({ id: `P${out.length + 1}`, origin: "template", port: null, ...p });
    const adminCidrs = splitList(S.zones.admin);
    for (const k of ["storage", "admin", "backend", "website"]) {
      const w = wById(S.targets[k]), a = S.answers[k], label = QUESTIONS[k].label;
      if (!w || !a || a === "anyone" || a === "unsure") continue;
      const target = { namespace: w.namespace, podSelector: { ...w.labels } };
      add({ kind: "not_reachable_from_internet", target, text: `${label}: недоступно из интернета` });
      if (a === "selected" && S.sources[k].length) {
        const allowed = [];
        S.sources[k].forEach((id) => {
          if (id === ADMIN_ZONE) adminCidrs.forEach((c) => allowed.push({ cidr: c }));
          else { const s = wById(id); if (s) allowed.push({ namespace: s.namespace, podSelector: { ...s.labels } }); }
        });
        add({ kind: "only_reachable_from", target, allowed_sources: allowed, text: `${label}: только ${S.sources[k].map(shortName).join(", ")}` });
      }
      if (a === "nobody") add({ kind: "only_reachable_from", target, allowed_sources: [], text: `${label}: никто` });
    }
    return out;
  }

  /* ---------- черновик ревью (мок; с бэкендом его пишет Claude) ---------- */
  function makeDraft() {
    const host = hostOf(S.site), ws = workloads(), inv = inventory();
    const exposed = inv.filter((x) => x.exposed).map((x) => shortName(x.id));
    S.company = companyFromHost(host);
    S.description = `${S.company} — проект на ${host}. В Kubernetes ${ws.length} ${plural(ws.length, "сервис", "сервиса", "сервисов")}: ${ws.map((w) => w.name).join(", ")}. ` +
      `Наружу сейчас открыто: ${exposed.length ? exposed.join(", ") : "ничего"}.`;
    S.accessSummary = Q_KEYS.map((k) => `${QUESTIONS[k].label}${S.targets[k] ? ` (${shortName(S.targets[k])})` : ""} — ${answerText(k)}`).join("\n");
    S.notesSummary = S.notes.trim();
    S.tags = draftTags(); S.spareTags = [];
    S.draftReady = true;
  }
  function draftTags() {
    const t = ["Kubernetes"];
    const imgs = workloads().map((w) => (w.image || "").toLowerCase()).join(" ");
    [["postgres", "PostgreSQL"], ["mysql", "MySQL"], ["mongo", "MongoDB"], ["redis", "Redis"], ["nginx", "Nginx"]].forEach(([k, v]) => imgs.includes(k) && t.push(v));
    const svcs = S.parsed.model.services || [];
    if (svcs.some((s) => s.type === "LoadBalancer")) t.push("LoadBalancer");
    if (S.answers.website === "anyone") t.push("Публичный сайт");
    if (S.answers.admin === "selected" && S.sources.admin.includes(ADMIN_ZONE)) t.push("Админка через VPN");
    const st = invById(S.targets.storage), adm = invById(S.targets.admin);
    if (st && !st.has_policy) t.push("Хранилище без сетевой политики");
    if (adm && adm.exposed) t.push("Админка смотрит наружу");
    if (Q_KEYS.some((k) => S.answers[k] === "unsure")) t.push("Есть «не знаю»");
    return [...new Set(t)];
  }

  function plural(n, one, few, many) {
    const m10 = n % 10, m100 = n % 100;
    if (m10 === 1 && m100 !== 11) return one;
    if (m10 >= 2 && m10 <= 4 && (m100 < 12 || m100 > 14)) return few;
    return many;
  }

  /* ---------- можно ли дальше ---------- */
  function canNext() {
    const s = SCREENS[S.i];
    if (s === "site") return !!hostOf(S.site);
    if (s === "file") return parsedOk();
    if (s.startsWith("q:")) {
      const k = s.slice(2);
      return !!S.answers[k];
    }
    if (s === "review") return !!S.company.trim() && !zoneErr("internal") && !zoneErr("admin");
    return true;
  }

  /* ---------- линейные иконки (stroke 2, сетка 24) ---------- */
  const PATHS = {
    check: '<path d="M5 12.5l4.5 4.5L19 7.5"/>',
    left: '<path d="M19 12H5M11 6l-6 6 6 6"/>',
    right: '<path d="M5 12h14M13 6l6 6-6 6"/>',
    upload: '<path d="M12 16V4M7 9l5-5 5 5M4 16v3a1 1 0 001 1h14a1 1 0 001-1v-3"/>',
    alert: '<path d="M12 8v5M12 16.5v.01"/><circle cx="12" cy="12" r="9"/>',
    x: '<path d="M6 6l12 12M18 6L6 18"/>',
    plus: '<path d="M12 5v14M5 12h14"/>',
    spinner: '<path d="M12 3a9 9 0 109 9"/>',
    chevron: '<path d="M9 6l6 6-6 6"/>',
  };
  const ICON = Object.fromEntries(Object.keys(PATHS).map((k) => [k, (s = 16) => `<svg class="ico${k === "spinner" ? " spin" : ""}" width="${s}" height="${s}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">${PATHS[k]}</svg>`]));
  /* ---------- пиксельные знаки (сетка 8×8): только статусы, не текст и не кнопки ---------- */
  const PX_GRID = {
    check: ["........", "......##", ".....##.", "#...##..", "##.##...", ".###....", "..#.....", "........"],
    upload: ["...##...", "..####..", ".######.", "...##...", "...##...", "#......#", "#......#", "########"],
    alert: ["...##...", "...##...", "...##...", "...##...", "...##...", "........", "...##...", "...##..."],
  };
  const PX = Object.fromEntries(Object.entries(PX_GRID).map(([k, rows]) => {
    let d = "";
    rows.forEach((r, y) => { for (let x = 0; x < 8; ) { if (r[x] !== "#") { x++; continue; } const f = x; while (r[x] === "#") x++; d += `M${f} ${y}h${x - f}v1h-${x - f}z`; } });
    return [k, (s = 16) => `<svg class="ico px" width="${s}" height="${s}" viewBox="0 0 8 8" fill="currentColor" shape-rendering="crispEdges" aria-hidden="true" focusable="false"><path d="${d}"/></svg>`];
  }));
  const PX_LOAD = `<span class="px-load" aria-hidden="true"><i></i><i></i><i></i></span>`;
  const NEXT_LABEL = { site: "К загрузке файла", file: "К вопросам", "q:website": "Следующий вопрос", "q:backend": "Следующий вопрос", "q:storage": "Следующий вопрос", "q:admin": "К пожеланиям", notes: "К проверке" };

  /* ---------- разметка ---------- */
  function progress() {
    const cur = SCREENS[S.i];
    const gi = GROUPS.findIndex((g) => g.screens.includes(cur));
    return `<ol class="progress" aria-label="Шаги анкеты">${GROUPS.map((g, i) => {
      const st = cur === "done" || i < gi ? "done" : i === gi ? "current" : "todo";
      const fill = st === "done" ? 1 : st === "current" ? (g.screens.indexOf(cur) + 1) / g.screens.length : 0;
      const first = SCREENS.indexOf(g.screens[0]);
      const clickable = st !== "current" && cur !== "done" && first <= S.maxI;
      const sub = st === "current" && g.screens.length > 1 ? ` <span class="progress-sub">${g.screens.indexOf(cur) + 1}/${g.screens.length}</span>` : "";
      const inner = `<span class="progress-bar"><span style="width:${fill * 100}%"></span></span>
        <span class="progress-name"><span class="progress-n">${st === "done" ? PX.check(16) : i + 1}</span>${g.name}${sub}</span>`;
      return `<li class="progress-item is-${st}" ${st === "current" ? 'aria-current="step"' : ""}>${clickable
        ? `<button type="button" class="progress-link" data-action="goto" data-s="${g.screens[0]}" aria-label="Вернуться к шагу «${g.name}»">${inner}</button>` : inner}</li>`;
    }).join("")}</ol>`;
  }
  function nav(opts = {}) {
    const back = S.i > 0 ? `<button type="button" class="btn btn-ghost" data-action="back">${ICON.left()}Назад</button>` : "<span></span>";
    const skip = opts.skip ? `<button type="button" class="btn btn-ghost" data-action="next" id="skip" ${S.notes.trim() ? "hidden" : ""}>Пропустить</button>` : "";
    const label = opts.next || NEXT_LABEL[SCREENS[S.i]] || "Продолжить";
    return `<div class="nav">${back}<div class="nav-right">${skip}<button type="button" class="btn btn-primary" data-action="next" id="next" ${canNext() ? "" : "disabled"}>${label}${ICON.right()}</button></div></div>`;
  }
  const head = (title, sub) => `<h1 class="title" tabindex="-1">${title}</h1>${sub ? `<p class="sub">${sub}</p>` : ""}`;
  function msgs(p) {
    const rows = [...(p.errors || []).map((m) => ["err", m]), ...(p.warnings || []).map((m) => ["warn", m]), ...(p.info || []).map((m) => ["info", m])];
    return rows.length ? `<ul class="msgs">${rows.map(([c, m]) => `<li class="msg msg-${c}">${esc(m)}</li>`).join("")}</ul>` : "";
  }

  /* 1. ссылка */
  function screenSite() {
    return `${head("Какой сайт проверяем?", "По ссылке назовём проект и подготовим описание.")}
      <label class="field-label" for="site">Адрес сайта</label>
      <div class="input-group ${S.siteErr ? "is-invalid" : ""}">
        <span class="input-prefix">https://</span>
        <input id="site" class="input" type="text" inputmode="url" autocomplete="url" placeholder="example.com" value="${esc(S.site)}" aria-describedby="site-err" ${S.siteErr ? 'aria-invalid="true"' : ""}>
      </div>
      <p class="field-err" id="site-err">${esc(S.siteErr)}</p>
      <button type="button" class="link" data-action="demo-all">Заполнить демо-данными (ShopDemo)</button>
      ${nav()}`;
  }

  /* 2. файл */
  function screenFile() {
    const p = S.parsed, inv = inventory(), ok = parsedOk();
    const m = ok ? S.parsed.model : null;
    const stats = ok ? `Распознано: Workload ${m.workloads.length} · Service ${m.services.length} · NetworkPolicy ${m.networkPolicies.length}` : "";
    return `${head("Загрузите файл Kubernetes", "YAML-манифесты: Deployment, Service, NetworkPolicy. Секреты не нужны.")}
      ${S.fileLabel ? `
        <div class="file-row ${S.busy ? "is-busy" : ok ? "is-ok" : "is-err"}" aria-live="polite">
          <span class="file-icon">${S.busy ? PX_LOAD : ok ? PX.check(16) : PX.alert(16)}</span>
          <span class="file-main"><b>${esc(S.fileLabel)}</b><span class="muted small">${S.busy ? "Разбираем…" : esc(stats)}</span></span>
          <button type="button" class="link" data-action="clear-file">Заменить</button>
        </div>` : `
        <label class="drop" id="drop">
          <input type="file" id="file-input" accept=".yaml,.yml" multiple class="sr-only">
          <span class="drop-icon">${PX.upload(24)}</span>
          <span><b>Перетащите файлы</b> или нажмите, чтобы выбрать</span>
          <span class="muted small">.yaml, .yml · до 2 МБ</span>
        </label>`}
      ${S.fileErr ? `<p class="field-err" role="alert">${esc(S.fileErr)}</p>` : ""}
      ${p && !S.busy ? msgs(p) : ""}
      ${!S.fileLabel ? `
        <details class="howto"><summary>${ICON.chevron(14)}Как выгрузить из кластера</summary>
          <div class="cmd"><code>${KUBECTL}</code><button type="button" class="btn btn-small" data-action="copy">Копировать</button></div>
        </details>
        <button type="button" class="link" data-action="demo-file">Взять демо-файл ShopDemo</button>` : ""}
      ${nav()}`;
  }

  /* 3. вопросы */
  function screenQuestion(k) {
    const q = QUESTIONS[k], n = Q_KEYS.indexOf(k) + 1, a = S.answers[k];
    return `${head(q.title)}<p class="sr-only">Вопрос ${n} из 4</p>
      <div class="options" role="radiogroup" aria-label="${esc(q.title)}">
        ${OPTIONS.map((o, oi) => `
          <button type="button" role="radio" aria-checked="${a === o.id}" class="option ${a === o.id ? "is-on" : ""}" data-action="answer" data-k="${k}" data-v="${o.id}" aria-keyshortcuts="${oi + 1}">
            <span class="radio" aria-hidden="true"></span>
            <span class="option-text"><b>${o.title}</b><span class="muted">${o.hint}</span></span>
            <kbd class="key" aria-hidden="true">${oi + 1}</kbd>
          </button>`).join("")}
      </div>
      <p class="muted small kbd-hint">Выбор — клавишами 1–5</p>
      ${nav()}`;
  }

  /* 4. пустое поле */
  function screenNotes() {
    return `${head("Что ещё важно для аудита?", "Правила, исключения, на что смотреть в первую очередь. Можно пропустить.")}
      <label class="sr-only" for="notes">Пожелания к аудиту</label>
      <textarea id="notes" class="inbox" rows="9" placeholder="Напишите своими словами…">${esc(S.notes)}</textarea>
      <p class="muted small kbd-hint">Ctrl + Enter — продолжить</p>
      ${nav({ skip: true })}`;
  }

  /* 5. ревью */
  function screenReview() {
    const zi = zoneErr("internal"), za = zoneErr("admin");
    return `${head("Проверьте и поправьте", "Черновик собран по ссылке, ответам и пожеланиям. Всё можно изменить.")}
      <div class="review">
        <section class="review-sec">
          <div class="card-head"><h2 class="card-title">О проекте</h2><span class="pill pill-accent">черновик от Claude</span></div>
          <div class="field"><label class="field-label" for="company">Название компании</label>
            <input id="company" class="input" value="${esc(S.company)}"></div>
          <div class="field"><label class="field-label" for="description">Краткое описание</label>
            <textarea id="description" class="input" rows="3">${esc(S.description)}</textarea>
            <p class="field-src">из ссылки ${esc(hostOf(S.site))} и файла ${esc(S.fileLabel)}</p></div>
        </section>

        <section class="review-sec">
          <div class="card-head"><h2 class="card-title">Кто к чему имеет доступ</h2><button type="button" class="link" data-action="goto" data-s="q:website">Ответить заново</button></div>
          <label class="sr-only" for="accessSummary">Доступ</label>
          <textarea id="accessSummary" class="input" rows="4">${esc(S.accessSummary)}</textarea>
          <p class="field-src">из ответов на вопросы</p>
        </section>

        <section class="review-sec">
          <div class="card-head"><h2 class="card-title">Пожелания</h2></div>
          <label class="sr-only" for="notesSummary">Пожелания</label>
          <textarea id="notesSummary" class="input" rows="3" placeholder="Нет пожеланий">${esc(S.notesSummary)}</textarea>
          <p class="field-src">из шага «Пожелания»</p>
        </section>

        <section class="review-sec">
          <div class="card-head"><h2 class="card-title">Сетевые зоны</h2><span class="pill">по умолчанию</span></div>
          <div class="zones">
            <div class="field"><label class="field-label" for="z-internal">Внутренняя сеть</label>
              <input id="z-internal" class="input mono" data-zone="internal" value="${esc(S.zones.internal)}" ${zi ? 'aria-invalid="true"' : ""}>
              <p class="field-err" id="z-internal-e">${esc(zi)}</p></div>
            <div class="field"><label class="field-label" for="z-admin">Админская подсеть (офис или VPN)</label>
              <input id="z-admin" class="input mono" data-zone="admin" value="${esc(S.zones.admin)}" ${za ? 'aria-invalid="true"' : ""}>
              <p class="field-err" id="z-admin-e">${esc(za)}</p></div>
          </div>
        </section>

        <section class="review-sec">
          <div class="card-head"><h2 class="card-title">Теги</h2><span class="muted small">Enter — добавить</span></div>
          <ul class="tags" aria-label="Теги">
            ${S.tags.map((t, i) => `<li class="tag">${esc(t)}<button type="button" data-action="tag-remove" data-i="${i}" aria-label="Убрать тег ${esc(t)}">${ICON.x(14)}</button></li>`).join("")}
            <li class="tag-add"><label class="sr-only" for="tag-input">Новый тег</label><input id="tag-input" class="input input-sm" placeholder="Новый тег" maxlength="40"></li>
          </ul>
          ${S.spareTags.length ? `<div class="chips spare" aria-label="Убранные теги">${S.spareTags.map((t, i) => `<button type="button" class="chip chip-ghost" data-action="tag-restore" data-i="${i}">${ICON.plus(14)}${esc(t)}</button>`).join("")}</div>` : ""}
        </section>
      </div>
      ${nav({ next: "Перейти к дашборду" })}`;
  }

  /* финал: заглушка */
  function screenDone() {
    const payload = buildPayload();
    const mark = (document.querySelector(".brand-mark") || { outerHTML: "" }).outerHTML.replace('class="brand-mark"', 'class="brand-mark done-mark"');
    return `${mark}${head(`Проект «${esc(S.company)}» создан`, "Дашборд — следующий этап.")}
      <dl class="facts">
        <div><dt>Проверок</dt><dd>${payload.policies.length}</dd></div>
        <div><dt>Теги</dt><dd>${esc(S.tags.join(", ") || "—")}</dd></div>
      </dl>
      <details class="howto"><summary>${ICON.chevron(14)}Запрос в API (JSON)</summary><pre class="payload">${esc(JSON.stringify(payload, null, 2))}</pre></details>
      <div class="nav"><button type="button" class="btn btn-ghost" data-action="back">${ICON.left()}Вернуться к анкете</button><span></span></div>`;
  }

  function buildPayload() {
    const zones = { internal: splitList(S.zones.internal), admin: splitList(S.zones.admin) };
    return {
      project: { name: S.company.trim(), site: hostOf(S.site), description: S.description.trim(), tags: S.tags },
      answers: Object.fromEntries(Q_KEYS.map((k) => [k, { service: S.targets[k], access: S.answers[k], ...(S.answers[k] === "selected" ? { allowed: S.sources[k] } : {}) }])),
      access_summary: S.accessSummary.trim(),
      notes: S.notesSummary.trim(),
      zones,
      model: { ...S.parsed.model, zones },
      policies: buildPolicies(),
    };
  }

  /* сводка справа */
  function aside() {
    const inv = inventory();
    const cur = SCREENS[S.i];
    const rows = [
      ["Ссылка", esc(hostOf(S.site) || ""), !!hostOf(S.site), "site"],
      ["Файл", parsedOk() ? `${esc(S.fileLabel)} · ${inv.length} ${plural(inv.length, "сервис", "сервиса", "сервисов")}` : "", !!parsedOk(), "file"],
      ...Q_KEYS.map((k) => [QUESTIONS[k].label + (S.targets[k] ? ` <span class="aside-svc">${esc(shortName(S.targets[k]))}</span>` : ""), S.answers[k] ? esc(answerText(k)) : "", !!S.answers[k], `q:${k}`]),
      ["Пожелания", S.notes.trim() ? esc(S.notes.trim().slice(0, 60)) + (S.notes.trim().length > 60 ? "…" : "") : "", !!S.notes.trim(), "notes"],
    ];
    const done = rows.filter((r) => r[2]).length;
    const item = ([label, value, ok, screen]) => {
      const idx = SCREENS.indexOf(screen);
      const here = screen === cur;
      const body = `<span class="aside-dot" aria-hidden="true">${ok ? PX.check(16) : ""}</span><span class="aside-label">${label}</span><span class="aside-val">${value || `<span class="aside-empty">${here ? "заполняете сейчас" : "—"}</span>`}</span>`;
      const canJump = !here && idx <= S.maxI && cur !== "done";
      return `<li class="${ok ? "is-done" : ""} ${here ? "is-here" : ""}">${canJump ? `<button type="button" class="aside-row" data-action="goto" data-s="${screen}">${body}</button>` : `<span class="aside-row">${body}</span>`}</li>`;
    };
    return `<div class="aside-card">
      <div class="aside-head"><p class="aside-title">Ваш аудит</p><span class="aside-count">${done} из ${rows.length}</span></div>
      <span class="aside-meter" aria-hidden="true"><span style="width:${(done / rows.length) * 100}%"></span></span>
      <ul class="aside-list">${rows.map(item).join("")}</ul></div>`;
  }

  /* ---------- рендер ---------- */
  let lastScreen = null;
  function render(focus) {
    const s = SCREENS[S.i];
    const body = s === "site" ? screenSite() : s === "file" ? screenFile() : s.startsWith("q:") ? screenQuestion(s.slice(2))
      : s === "notes" ? screenNotes() : s === "review" ? screenReview() : screenDone();
    const entering = s !== lastScreen;
    lastScreen = s;
    root.innerHTML = `${progress()}<div class="layout"><section class="screen${entering ? " is-entering" : ""}" data-screen="${s}">${body}</section><aside class="aside" aria-label="Сводка">${aside()}</aside></div>`;
    const host = hostOf(S.site), crumb = document.getElementById("crumb-host");
    if (crumb) { crumb.hidden = !host; document.getElementById("crumb-host-v").textContent = host || ""; }
    bindDrop();
    root.querySelectorAll("textarea.input").forEach(autosize);
    if (focus) {
      const el = root.querySelector(focus === true ? "#site, #notes, .option.is-on, .title" : focus);
      if (el) el.focus({ preventScroll: true });
    }
  }
  function autosize(t) { t.style.height = "auto"; t.style.height = t.scrollHeight + 2 + "px"; }
  const refreshAside = () => { const a = root.querySelector(".aside"); if (a) a.innerHTML = aside(); };
  const refreshNext = () => { const b = root.querySelector("#next"); if (b) b.disabled = !canNext(); };

  function go(i) {
    S.i = Math.max(0, Math.min(SCREENS.length - 1, i));
    S.maxI = Math.max(S.maxI, S.i);
    if (SCREENS[S.i] === "review" && !S.draftReady) makeDraft();
    render(true);
    window.scrollTo({ top: 0 });
  }
  function next() {
    if (SCREENS[S.i] === "site" && !hostOf(S.site)) { S.siteErr = "Введите адрес вида example.com"; return render("#site"); }
    if (SCREENS[S.i] === "review" && canNext()) {
      // анкета → дашборд: данные для POST /api/audit передаём через sessionStorage, режим API сохраняем
      try { sessionStorage.setItem("pa:payload", JSON.stringify({ ...buildPayload(), file: S.fileLabel })); } catch (e) { /* без хранилища дашборд покажет демо */ }
      location.href = "dashboard.html" + location.search;
      return;
    }
    if (canNext()) go(S.i + 1);
  }

  /* ---------- файл ---------- */
  async function parse(loader, label) {
    S.fileLabel = label; S.busy = true; S.parsed = null; S.fileErr = ""; render();
    try { S.parsed = await loader(); }
    catch (e) { S.parsed = { errors: [`Не удалось разобрать файл: ${e.message}`] }; }
    S.busy = false;
    if (parsedOk()) autoMap();
    render();
  }
  async function readFiles(list) {
    const bad = [], files = [];
    for (const f of list) {
      if (!/\.ya?ml$/i.test(f.name)) { bad.push(f.name); continue; }
      files.push({ name: f.name, size: f.size, text: await f.text(), file: f });
    }
    if (!files.length) { S.fileErr = `Нужен файл .yaml или .yml${bad.length ? ` (получили ${bad.join(", ")})` : ""}`; return render(); }
    if (files.reduce((s, f) => s + f.size, 0) > MAX_BYTES) { S.fileErr = "Слишком большой набор файлов (больше 2 МБ)"; return render(); }
    await parse(() => PA.api.parse(files), files.length === 1 ? files[0].name : `${files.length} файлов YAML`);
    if (bad.length) { S.fileErr = `Пропустили ${bad.join(", ")}: нужен .yaml или .yml`; render(); }
  }
  const useDemoFile = () => parse(() => PA.api.demo(), PA.DEMO_FILE_NAME);
  function bindDrop() {
    const drop = root.querySelector("#drop");
    if (!drop) return;
    drop.querySelector("input").addEventListener("change", (e) => readFiles([...e.target.files]));
    ["dragenter", "dragover"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add("is-over"); }));
    ["dragleave", "drop"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.remove("is-over"); }));
    drop.addEventListener("drop", (e) => readFiles([...e.dataTransfer.files]));
  }

  function addTag() {
    const inp = root.querySelector("#tag-input");
    const v = inp.value.trim();
    if (!v) return;
    if (!S.tags.some((t) => t.toLowerCase() === v.toLowerCase())) S.tags.push(v);
    S.spareTags = S.spareTags.filter((t) => t.toLowerCase() !== v.toLowerCase());
    render("#tag-input");
  }

  /* ---------- события ---------- */
  root.addEventListener("click", async (e) => {
    const el = e.target.closest("[data-action]");
    if (!el || el.tagName === "SELECT") return;
    const a = el.dataset.action, k = el.dataset.k;
    if (a === "next") next();
    else if (a === "back") go(S.i - 1);
    else if (a === "goto") go(SCREENS.indexOf(el.dataset.s));
    else if (a === "demo-all") { S.site = DEMO_SITE; S.siteErr = ""; S.i = 1; S.maxI = Math.max(S.maxI, 1); await useDemoFile(); }
    else if (a === "demo-file") useDemoFile();
    else if (a === "clear-file") { S.fileLabel = ""; S.parsed = null; S.fileErr = ""; S.targets = { website: null, backend: null, storage: null, admin: null }; S.draftReady = false; render(); }
    else if (a === "copy") { if (navigator.clipboard) navigator.clipboard.writeText(KUBECTL).then(() => { el.textContent = "Скопировано"; }, () => {}); }
    else if (a === "answer") {
      const v = el.dataset.v;
      S.answers[k] = v; S.draftReady = false;
      render(`[data-v="${v}"]`);
    }
    else if (a === "tag-remove") { const [t] = S.tags.splice(Number(el.dataset.i), 1); S.spareTags.push(t); render(); }
    else if (a === "tag-restore") { const [t] = S.spareTags.splice(Number(el.dataset.i), 1); S.tags.push(t); render(); }
  });


  root.addEventListener("input", (e) => {
    const el = e.target;
    if (el.id === "site") {
      S.site = el.value;
      if (S.siteErr && hostOf(S.site)) { S.siteErr = ""; el.removeAttribute("aria-invalid"); el.closest(".input-group").classList.remove("is-invalid"); root.querySelector("#site-err").textContent = ""; }
    } else if (el.id === "notes") {
      if (S.notes !== el.value) S.draftReady = false;
      S.notes = el.value;
      const skip = root.querySelector("#skip"); if (skip) skip.hidden = !!S.notes.trim();
    } else if (["company", "description", "accessSummary", "notesSummary"].includes(el.id)) {
      S[el.id] = el.value;
      if (el.tagName === "TEXTAREA") autosize(el);
    } else if (el.dataset.zone) {
      S.zones[el.dataset.zone] = el.value;
      const err = zoneErr(el.dataset.zone);
      root.querySelector(`#z-${el.dataset.zone}-e`).textContent = err;
      if (err) el.setAttribute("aria-invalid", "true"); else el.removeAttribute("aria-invalid");
    } else return;
    refreshNext(); refreshAside();
  });

  /* быстрые ответы клавишами 1–5 на экранах вопросов */
  document.addEventListener("keydown", (e) => {
    const s = SCREENS[S.i];
    if (!s.startsWith("q:") || e.metaKey || e.ctrlKey || e.altKey) return;
    if (/^(INPUT|TEXTAREA|SELECT)$/.test(e.target.tagName)) return;
    const n = Number(e.key);
    if (n >= 1 && n <= OPTIONS.length) {
      e.preventDefault();
      const btn = root.querySelector(`.option[data-v="${OPTIONS[n - 1].id}"]`);
      if (btn) btn.click();
    }
  });

  root.addEventListener("keydown", (e) => {
    if (e.key !== "Enter") return;
    const id = e.target.id;
    if (id === "site") { e.preventDefault(); next(); }
    else if (id === "tag-input") { e.preventDefault(); addTag(); }
    else if (id === "notes" && (e.metaKey || e.ctrlKey)) { e.preventDefault(); next(); }
  });

  const mode = document.getElementById("api-mode");
  if (mode) mode.textContent = PA.api.mode === "live" ? "API подключено" : "Демо-режим";
  render();
})();
