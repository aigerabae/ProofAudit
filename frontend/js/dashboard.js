/* Дашборд результата ProofAudit — по памятке frontend-reports.md.
   Цифры и вердикты берём только из отчёта 1 (deterministic) и summary, тексты и советы — из отчёта 2 (claude).
   Числа из текста Claude не парсим. Отчёт 1 рисуем сразу, блоки Claude — когда готовы. */
(function () {
  const root = document.getElementById("dash");
  const esc = (s) => String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const plural = (n, a, b, c) => { const m10 = n % 10, m100 = n % 100; return m10 === 1 && m100 !== 11 ? a : m10 >= 2 && m10 <= 4 && (m100 < 12 || m100 > 14) ? b : c; };

  /* ---------- пиксельные знаки статуса ---------- */
  const GRID = {
    ok: ["........", "......##", ".....##.", "#...##..", "##.##...", ".###....", "..#.....", "........"],
    bad: ["##....##", ".##..##.", "..####..", "...##...", "..####..", ".##..##.", "##....##", "........"],
    unk: ["..####..", ".##..##.", ".....##.", "....##..", "...##...", "........", "...##...", "........"],
  };
  const px = (k, s = 16) => {
    let d = "";
    GRID[k].forEach((r, y) => { for (let x = 0; x < 8; ) { if (r[x] !== "#") { x++; continue; } const f = x; while (r[x] === "#") x++; d += `M${f} ${y}h${x - f}v1h-${x - f}z`; } });
    return `<svg class="px" width="${s}" height="${s}" viewBox="0 0 8 8" fill="currentColor" shape-rendering="crispEdges" aria-hidden="true" focusable="false"><path d="${d}"/></svg>`;
  };
  const LINE = {
    download: '<path d="M12 4v12M7 11l5 5 5-5M4 20h16"/>',
    copy: '<rect x="8" y="8" width="12" height="12" rx="2"/><path d="M16 8V5a1 1 0 00-1-1H5a1 1 0 00-1 1v10a1 1 0 001 1h3"/>',
    plus: '<path d="M12 5v14M5 12h14"/>',
    retry: '<path d="M4 12a8 8 0 0113.7-5.7L20 8M20 4v4h-4M20 12a8 8 0 01-13.7 5.7L4 16M4 20v-4h4"/>',
    chevron: '<path d="M9 6l6 6-6 6"/>',
  };
  const ico = (k, s = 16) => `<svg class="ico" width="${s}" height="${s}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">${LINE[k]}</svg>`;
  const GLOBE = (() => {
    const rows = ["..####..", ".#.##.#.", "#..##..#", "########", "#..##..#", ".#.##.#.", "..####..", "........"];
    let d = "";
    rows.forEach((r, y) => { for (let x = 0; x < 8; ) { if (r[x] !== "#") { x++; continue; } const f = x; while (r[x] === "#") x++; d += `M${f} ${y}h${x - f}v1h-${x - f}z`; } });
    return d;
  })();
  const LOAD = `<span class="px-load" aria-hidden="true"><i></i><i></i><i></i></span>`;

  const VERDICT = {
    proved: { label: "Доказано", cls: "ok", icon: "ok" },
    violated: { label: "Нарушено", cls: "bad", icon: "bad" },
    unknown: { label: "Не проверено", cls: "unk", icon: "unk" },
  };
  const SEV = { critical: "Критично", high: "Высокий", medium: "Средний", low: "Низкий" };
  const RISK = { critical: "Критический риск", high: "Высокий риск", medium: "Средний риск", low: "Низкий риск", none: "Риска нет" };
  const EFFORT = { minutes: "минуты", hours: "часы", days: "дни" };

  /* ---------- состояние ---------- */
  let payload = null;
  try { payload = JSON.parse(sessionStorage.getItem("pa:payload") || "null"); } catch (e) { payload = null; }
  const S = {
    id: null, data: null, error: "", retrying: false, view: "graph", done: new Set(),
    project: (payload && payload.project && payload.project.name) || "Shopdemo",
    site: (payload && payload.project && payload.project.site) || "shopdemo.example",
    file: (payload && payload.file) || "shopdemo.yaml",
    at: new Date(),
  };

  const det = () => (S.data && S.data.deterministic && S.data.deterministic.status === "done" ? S.data.deterministic.report : null);
  const cl = () => (S.data && S.data.claude) || { status: "pending" };
  const an = () => (cl().status === "done" ? cl().analysis : null);
  const sum = () => (S.data && S.data.summary) || (det() && det().summary) || null;

  /* ---------- данные из ответа ---------- */
  function attacks() {
    // ребро атаки: internet → target при external, иначе source → target (памятка, блок 3)
    const set = new Map();
    const fromAnalysis = an() ? an().findings.filter((f) => f.counterexample) : [];
    fromAnalysis.forEach((f) => { const c = f.counterexample; set.set(`${c.external ? "internet" : c.source}>${c.target}`, f.policy); });
    if (!fromAnalysis.length && det()) det().findings.forEach((f) => {
      const m = /^(.+?) → (.+?):(\d+)$/.exec(f.attack || "");
      if (m) { const src = det().graph.nodes.some((n) => n.id === m[1]) ? m[1] : "internet"; set.set(`${src}>${m[2]}`, f.policy); }
    });
    return set;
  }
  const ceText = (c) => `${c.source} → ${c.target}:${c.port}${c.external ? " (из интернета)" : ""}`;

  /* ---------- блоки состояния Claude ---------- */
  function claudeState(compact) {
    const c = cl();
    if (c.status === "pending") return `<div class="d-wait">${LOAD}<span>Claude анализирует…${compact ? "" : " Обычно это 20–60 секунд, отчёт ядра уже готов."}</span></div>`;
    if (c.status === "skipped") return `<p class="msg msg-info">${esc(c.error || "Аналитика Claude не подключена — показан отчёт ядра.")}</p>`;
    if (c.status === "failed") return `<div class="msg msg-err d-fail"><span>${esc(c.error || "Не удалось получить аналитику Claude.")}</span>
      <button type="button" class="btn btn-small" data-a="retry" ${S.retrying ? "disabled" : ""}>${S.retrying ? LOAD : ico("retry", 14)}${S.retrying ? "Повторяем…" : "Повторить"}</button></div>`;
    return "";
  }
  const skeleton = (n = 3) => `<div class="d-skel" aria-hidden="true">${Array.from({ length: n }, (_, i) => `<span style="width:${[92, 78, 64, 84][i % 4]}%"></span>`).join("")}</div>`;

  /* ---------- 1. итог ---------- */
  function donut(s) {
    const R = 52, W = 14, C = 2 * Math.PI * R, GAP = 2;
    const parts = [["proved", s.proved], ["violated", s.violated], ["unknown", s.unknown]].filter(([, v]) => v > 0);
    let off = 0;
    const segs = parts.map(([k, v]) => {
      const len = (v / s.total) * C - (parts.length > 1 ? GAP : 0);
      const seg = `<circle class="dn-${VERDICT[k].cls}" r="${R}" cx="64" cy="64" fill="none" stroke-width="${W}" stroke-dasharray="${Math.max(len, 0.01)} ${C}" stroke-dashoffset="${-off}" data-tip="${VERDICT[k].label}: ${v} из ${s.total}"/>`;
      off += (v / s.total) * C;
      return seg;
    }).join("");
    return `<svg class="donut" width="128" height="128" viewBox="0 0 128 128" role="img" aria-label="Доказано ${s.proved}, нарушено ${s.violated}, не проверено ${s.unknown} из ${s.total}">
      <circle r="${R}" cx="64" cy="64" fill="none" stroke="var(--line)" stroke-width="${W}"/>
      <g transform="rotate(-90 64 64)">${segs}</g></svg>`;
  }
  function summaryCard() {
    const s = sum(), d = det(), a = an();
    if (!s || !d) return `<section class="d-card d-summary">${skeleton(4)}</section>`;
    const risk = a ? a.risk_level : null;
    return `<section class="d-card d-summary" aria-labelledby="sum-h">
      <div class="d-score">
        ${donut(s)}
        <div class="d-score-t">
          <p class="d-hero"><b>${s.proved}</b> из ${s.total}</p>
          <p class="d-hero-l">${plural(s.proved, "правило доказано", "правила доказано", "правил доказано")}</p>
          <ul class="d-legend">
            ${["proved", "violated", "unknown"].map((k) => `<li class="lg-${VERDICT[k].cls}"><i></i>${VERDICT[k].label}<b>${s[k]}</b></li>`).join("")}
          </ul>
        </div>
      </div>
      <div class="d-verdict">
        <div class="d-verdict-top">
          ${risk ? `<span class="risk risk-${risk}">${px(risk === "none" || risk === "low" ? "ok" : "bad", 12)}${RISK[risk]}</span>` : cl().status === "pending" ? `<span class="risk risk-wait">${LOAD}Оцениваем риск</span>` : ""}
          ${a ? (a.consistency.ok
            ? `<span class="d-check" data-tip="${esc(a.consistency.checked)}">${px("ok", 12)}Текст Claude сверен с ядром</span>`
            : "") : ""}
        </div>
        <h2 id="sum-h" class="d-headline">${esc(a ? a.headline : d.headline)}</h2>
        ${a ? `<p class="d-exec">${esc(a.executive_summary)}</p>` : claudeState()}
        ${a && !a.consistency.ok ? `<div class="msg msg-warn d-incons"><b>Расхождения текста Claude с ядром</b><ul>${a.consistency.issues.map((i) => `<li>${esc(i)}</li>`).join("")}</ul><span>Цифры и вердикты на странице взяты из ядра.</span></div>` : ""}
      </div>
    </section>`;
  }

  /* ---------- 2. вердикты ---------- */
  function verdicts() {
    const d = det();
    if (!d) return `<section class="d-card">${skeleton(5)}</section>`;
    return `<section class="d-card d-verdicts" aria-labelledby="v-h">
      <div class="d-card-h"><h2 id="v-h">Вердикты по проверкам</h2><span class="muted small">${d.findings.length} ${plural(d.findings.length, "проверка", "проверки", "проверок")}</span></div>
      <table class="d-table">
        <thead><tr><th scope="col">Проверка</th><th scope="col">Вердикт</th><th scope="col">Пример или причина</th></tr></thead>
        <tbody>${d.findings.map((f) => {
          const v = VERDICT[f.verdict];
          const clickable = f.verdict === "violated";
          return `<tr class="${clickable ? "is-link" : ""}" ${clickable ? `data-goto="fix-${esc(f.policy)}" tabindex="0" aria-label="Открыть разбор ${esc(f.policy)}"` : ""}>
            <td><span class="pid">${esc(f.policy)}</span>${esc(f.text)}</td>
            <td><span class="vd vd-${v.cls}">${px(v.icon, 12)}${v.label}</span></td>
            <td class="d-why">${f.attack ? `<code>${esc(f.attack)}</code>` : f.detail ? `<span>${esc(f.detail)}</span>` : `<span class="muted">для всех адресов и портов</span>`}${clickable ? `<span class="d-go">Разбор${ico("chevron", 14)}</span>` : ""}</td>
          </tr>`;
        }).join("")}</tbody>
      </table>
    </section>`;
  }

  /* ---------- 4б. нарушения по критичности ---------- */
  function severityChart() {
    const a = an();
    const head = `<div class="d-card-h"><h2 id="sev-h">Нарушения по критичности</h2></div>`;
    if (!a) return `<section class="d-card d-sev" aria-labelledby="sev-h">${head}${claudeState(true)}${cl().status === "pending" ? skeleton(4) : `<p class="muted small">Критичность оценивает Claude. Без аналитики показываем только вердикты ядра.</p>`}</section>`;
    const counts = Object.keys(SEV).map((k) => [k, a.findings.filter((f) => f.severity === k).length]);
    const max = Math.max(1, ...counts.map(([, n]) => n));
    return `<section class="d-card d-sev" aria-labelledby="sev-h">${head}
      <ul class="bars" role="list">${counts.map(([k, n]) => `
        <li data-tip="${SEV[k]}: ${n} ${plural(n, "нарушение", "нарушения", "нарушений")}">
          <span class="bar-l">${SEV[k]}</span>
          <span class="bar-t"><span class="bar sev-${k}" style="width:${n ? Math.max((n / max) * 100, 4) : 0}%"></span><b>${n}</b></span>
        </li>`).join("")}
      </ul>
      ${a.patterns && a.patterns.length ? `<div class="d-patterns"><p class="d-mini-h">Общие закономерности</p><ul>${a.patterns.map((p) => `<li>${esc(p)}</li>`).join("")}</ul></div>` : ""}
    </section>`;
  }

  /* ---------- 3. граф доступа ---------- */
  function layout(g) {
    const depth = { internet: 0 };
    const all = [...g.edges, ...(g.unknown_edges || [])];
    let changed = true;
    while (changed) {
      changed = false;
      all.forEach((e) => { if (depth[e.from] != null && (depth[e.to] == null || depth[e.to] > depth[e.from] + 1) && e.to !== "internet") { depth[e.to] = depth[e.from] + 1; changed = true; } });
    }
    const maxD = Math.max(0, ...Object.values(depth));
    g.nodes.forEach((n) => { if (depth[n.id] == null) depth[n.id] = maxD + 1; });
    const cols = {};
    g.nodes.forEach((n) => (cols[depth[n.id]] = cols[depth[n.id]] || []).push(n));
    const nCols = Object.keys(cols).length, colW = 190, rowH = 78, NW = 132, NH = 44;
    const rows = Math.max(...Object.values(cols).map((c) => c.length));
    const H = Math.max(rows * rowH + 40, 200), W = 40 + (nCols - 1) * colW + NW + 40;
    const pos = {};
    Object.entries(cols).forEach(([dpt, list]) => {
      list.sort((a, b) => a.id.localeCompare(b.id));
      const top = (H - list.length * rowH) / 2 + (rowH - NH) / 2;
      list.forEach((n, i) => (pos[n.id] = { x: 40 + Number(dpt) * colW, y: top + i * rowH, w: NW, h: NH }));
    });
    return { pos, W, H, NW, NH };
  }
  function graphSvg(g) {
    const { pos, W, H } = layout(g);
    const atk = attacks();
    const groups = {};
    g.nodes.filter((n) => n.kind === "workload").forEach((n) => { const ns = n.id.includes("/") ? n.id.split("/")[0] : "default"; (groups[ns] = groups[ns] || []).push(pos[n.id]); });
    const nsBoxes = Object.entries(groups).map(([ns, ps]) => {
      const x1 = Math.min(...ps.map((p) => p.x)) - 16, y1 = Math.min(...ps.map((p) => p.y)) - 30, x2 = Math.max(...ps.map((p) => p.x + p.w)) + 16, y2 = Math.max(...ps.map((p) => p.y + p.h)) + 16;
      return `<g class="g-ns"><rect x="${x1}" y="${y1}" width="${x2 - x1}" height="${y2 - y1}" rx="12"/><text x="${x1 + 12}" y="${y1 + 18}">namespace ${esc(ns)}</text></g>`;
    }).join("");
    const path = (a, b) => {
      const x1 = a.x + a.w, y1 = a.y + a.h / 2, x2 = b.x, y2 = b.y + b.h / 2;
      if (x2 > x1 + 10) { const mx = (x1 + x2) / 2; return { d: `M${x1} ${y1} C${mx} ${y1}, ${mx} ${y2}, ${x2 - 6} ${y2}`, lx: mx, ly: (y1 + y2) / 2 }; }
      // одна колонка: короткая вертикаль между соседями; подпись порта сбоку от линии
      const down = y2 > y1, cx = (a.x + a.w / 2 + b.x + b.w / 2) / 2 + (down ? 24 : -24);
      const sy = down ? a.y + a.h : a.y, ey = down ? b.y - 6 : b.y + b.h + 6;
      return { d: `M${cx} ${sy} L${cx} ${ey}`, lx: cx + 30, ly: (sy + ey) / 2 };
    };
    const edges = g.edges.map((e) => {
      const key = `${e.from}>${e.to}`, pol = atk.get(key), p = path(pos[e.from], pos[e.to]);
      const tip = `${e.from} → ${e.to}, порт ${e.example_port}${pol ? ` · атака, нарушает ${pol}` : " · путь доказан ядром"}`;
      return `<g class="g-edge ${pol ? "is-atk" : ""}" data-tip="${esc(tip)}"><path class="g-hit" d="${p.d}"/><path class="g-line" d="${p.d}" marker-end="url(#${pol ? "arr-atk" : "arr"})"/>
        <g class="g-port" transform="translate(${p.lx} ${p.ly})"><rect x="-20" y="-10" width="40" height="20" rx="5"/><text y="4">${e.example_port}</text></g></g>`;
    }).join("");
    const unk = (g.unknown_edges || []).map((e) => {
      const p = path(pos[e.from], pos[e.to]);
      return `<g class="g-edge is-unk" data-tip="${esc(`${e.from} → ${e.to} · ядро не уверено: ${e.detail}`)}"><path class="g-hit" d="${p.d}"/><path class="g-line" d="${p.d}" marker-end="url(#arr-unk)"/>
        <g class="g-port" transform="translate(${p.lx} ${p.ly})"><rect x="-12" y="-10" width="24" height="20" rx="5"/><text y="4">?</text></g></g>`;
    }).join("");
    const targets = new Set([...atk.keys()].map((k) => k.split(">")[1]));
    const nodes = g.nodes.map((n) => {
      const p = pos[n.id], name = n.kind === "internet" ? "Интернет" : n.id.split("/").pop();
      return `<g class="g-node ${n.kind === "internet" ? "is-net" : ""} ${targets.has(n.id) ? "is-target" : ""}" transform="translate(${p.x} ${p.y})" data-tip="${esc(n.kind === "internet" ? "Любой адрес в интернете" : n.id)}">
        <rect width="${p.w}" height="${p.h}" rx="8"/>
        ${n.kind === "internet" ? `<g transform="translate(14 ${p.h / 2 - 8}) scale(2)" class="g-globe"><path shape-rendering="crispEdges" d="${GLOBE}"/></g>` : `<rect class="g-dot" x="14" y="${p.h / 2 - 3}" width="6" height="6"/>`}
        <text x="${n.kind === "internet" ? 40 : 28}" y="${p.h / 2 + 5}">${esc(name)}</text>
      </g>`;
    }).join("");
    const marker = (id) => `<marker id="${id}" viewBox="0 0 8 8" refX="6" refY="4" markerWidth="8" markerHeight="8" markerUnits="userSpaceOnUse" orient="auto-start-reverse"><path d="M0 0L8 4L0 8z" class="${id}"/></marker>`;
    return `<svg class="g-svg" width="${W}" height="${H}" style="width:min(100%, ${Math.round(W * 1.35)}px)" viewBox="0 0 ${W} ${H}" role="img" aria-label="Граф доступа: ${g.edges.length} путей, из них путей атаки ${atk.size}">
      <defs>${marker("arr")}${marker("arr-atk")}${marker("arr-unk")}</defs>${nsBoxes}${unk}${edges}${nodes}</svg>`;
  }
  function matrix(g) {
    const atk = attacks();
    const src = g.nodes.map((n) => n.id), dst = g.nodes.filter((n) => n.kind !== "internet").map((n) => n.id);
    const cell = (f, t) => {
      const e = g.edges.find((x) => x.from === f && x.to === t), u = (g.unknown_edges || []).find((x) => x.from === f && x.to === t);
      if (e) return `<td class="${atk.has(`${f}>${t}`) ? "m-atk" : "m-ok"}">${e.example_port}</td>`;
      if (u) return `<td class="m-unk" title="${esc(u.detail)}">?</td>`;
      return `<td class="m-none">—</td>`;
    };
    return `<div class="m-wrap"><table class="d-table m-table"><caption class="sr-only">Матрица доступа: строки — источники, столбцы — цели, в ячейке пример порта</caption>
      <thead><tr><th scope="col">Откуда \\ Куда</th>${dst.map((d) => `<th scope="col"><code>${esc(d)}</code></th>`).join("")}</tr></thead>
      <tbody>${src.map((s) => `<tr><th scope="row">${s === "internet" ? "Интернет" : `<code>${esc(s)}</code>`}</th>${dst.map((d) => (d === s ? `<td class="m-self"></td>` : cell(s, d))).join("")}</tr>`).join("")}</tbody></table></div>`;
  }
  function graph() {
    const d = det();
    if (!d) return `<section class="d-card">${skeleton(6)}</section>`;
    const g = d.graph;
    return `<section class="d-card d-graph" aria-labelledby="g-h">
      <div class="d-card-h"><h2 id="g-h">Кто до кого может достучаться</h2>
        <div class="seg" role="tablist" aria-label="Вид">
          <button type="button" role="tab" aria-selected="${S.view === "graph"}" class="${S.view === "graph" ? "is-on" : ""}" data-a="view" data-v="graph">Граф</button>
          <button type="button" role="tab" aria-selected="${S.view === "matrix"}" class="${S.view === "matrix" ? "is-on" : ""}" data-a="view" data-v="matrix">Матрица</button>
        </div></div>
      ${S.view === "graph" ? `<div class="g-wrap">${graphSvg(g)}</div>` : matrix(g)}
      <ul class="g-legend">
        <li><i class="lk-ok"></i>Путь существует (доказано ядром)</li>
        <li><i class="lk-atk"></i>Путь атаки — нарушает правило</li>
        ${(g.unknown_edges || []).length ? `<li><i class="lk-unk"></i>Ядро не уверено</li>` : ""}
      </ul>
    </section>`;
  }

  /* ---------- 4. нарушения и исправления ---------- */
  function violations() {
    const a = an(), d = det();
    if (!d) return "";
    const head = `<div class="d-sec-h"><h2 id="fx-h">Нарушения и как исправить</h2>${a ? `<span class="muted small">от самого опасного</span>` : ""}</div>`;
    if (!a) {
      const list = d.findings.filter((f) => f.verdict === "violated");
      return `<section class="d-sec" aria-labelledby="fx-h">${head}${claudeState()}
        <div class="fx-list">${list.map((f) => `<article class="d-card fx" id="fix-${esc(f.policy)}">
          <div class="fx-top"><span class="vd vd-bad">${px("bad", 12)}Нарушено</span><span class="pid">${esc(f.policy)}</span></div>
          <h3>${esc(f.text)}</h3>
          ${f.attack ? `<p class="fx-ce"><span>Пример атаки</span><code>${esc(f.attack)}</code></p>` : ""}
          ${f.because.length ? `<p class="fx-k">Почему</p><ul class="fx-because">${f.because.map((b) => `<li>${esc(b)}</li>`).join("")}</ul>` : ""}
          ${cl().status === "pending" ? skeleton(2) : ""}
        </article>`).join("")}</div></section>`;
    }
    return `<section class="d-sec" aria-labelledby="fx-h">${head}<div class="fx-list">${a.findings.map((f) => `
      <article class="d-card fx sev-card-${f.severity}" id="fix-${esc(f.policy)}">
        <div class="fx-top"><span class="sev sev-${f.severity}">${SEV[f.severity]}</span><span class="pid">${esc(f.policy)}</span>${f.source === "core" ? `<span class="pill" data-tip="Claude пропустил эту находку, её добавил код из данных ядра">добавлено ядром</span>` : ""}</div>
        <h3>${esc(f.title)}</h3>
        <p class="fx-policy">${esc(f.text)}</p>
        ${f.counterexample ? `<p class="fx-ce"><span>Пример атаки</span><code>${esc(ceText(f.counterexample))}</code></p>` : ""}
        <dl class="fx-grid">
          <div><dt>Что происходит</dt><dd>${esc(f.what_happens)}</dd></div>
          <div><dt>Почему</dt><dd>${esc(f.why)}</dd></div>
          <div><dt>Чем грозит бизнесу</dt><dd>${esc(f.business_impact)}</dd></div>
        </dl>
        ${f.because && f.because.length ? `<div class="fx-rules"><p class="fx-k">Через какие правила проходит трафик</p><ul class="fx-because">${f.because.map((b) => `<li>${esc(b)}</li>`).join("")}</ul></div>` : ""}
        <div class="fx-fix"><p class="fx-k">Что сделать${(() => { const st = stepFor(f.policy); return st ? ` · шаг ${st.order} плана, ≈ ${EFFORT[st.effort] || esc(st.effort)}` : ""; })()}</p><p>${esc(f.fix)}</p></div>
        ${f.fix_yaml ? `<details class="howto fx-yaml"><summary>${ico("chevron", 14)}Исправленный YAML</summary>
          <div class="code"><button type="button" class="btn btn-small code-copy" data-a="copy" data-p="${esc(f.policy)}">${ico("copy", 14)}Скопировать</button><pre><code>${esc(f.fix_yaml)}</code></pre></div></details>` : ""}
      </article>`).join("")}</div></section>`;
  }

  /* ---------- 5. план ---------- */
  function plan() {
    const a = an(), d = det();
    const head = `<div class="d-card-h"><h2 id="pl-h">План исправлений</h2></div>`;
    if (!a) return `<section class="d-card d-plan" aria-labelledby="pl-h">${head}${claudeState(true)}${cl().status === "pending" ? skeleton(4) : ""}</section>`;
    const violated = new Set(d.findings.filter((f) => f.verdict === "violated").map((f) => f.policy));
    const steps = [...a.priorities].sort((x, y) => x.order - y.order);
    const closed = new Set();
    const remain = [violated.size, ...steps.map((p) => { p.closes.forEach((c) => closed.add(c)); return [...violated].filter((v) => !closed.has(v)).length; })];
    const max = Math.max(1, ...remain);
    const labels = ["Сейчас", ...steps.map((p) => `Шаг ${p.order}`)];
    return `<section class="d-card d-plan" aria-labelledby="pl-h">${head}
      <div class="pl-grid">
        <ol class="pl-list">${steps.map((p) => `
          <li class="${S.done.has(p.order) ? "is-done" : ""}">
            <label><input type="checkbox" data-a="step" data-o="${p.order}" ${S.done.has(p.order) ? "checked" : ""}><span class="pl-box" aria-hidden="true">${px("ok", 12)}</span>
              <span class="pl-body"><span class="pl-act"><span class="pl-n">${p.order}</span>${esc(p.action)}</span>
              <span class="pl-meta">${p.closes.length ? p.closes.map((c) => `<span class="pid">${esc(c)}</span>`).join("") : `<span class="muted">укрепление без закрытия проверок</span>`}<span class="pl-eff">≈ ${EFFORT[p.effort] || esc(p.effort)}</span></span></span></label>
          </li>`).join("")}
        </ol>
        <figure class="cols" aria-label="Сколько нарушений останется после каждого шага">
          <figcaption class="d-mini-h">Нарушений останется</figcaption>
          <div class="cols-plot">${remain.map((n, i) => `
            <div class="col" data-tip="${labels[i]}: ${n} ${plural(n, "нарушение", "нарушения", "нарушений")}">
              <b>${n}</b><span class="col-bar ${n ? "" : "is-zero"}" style="height:${n ? (n / max) * 100 : 0}%"></span><span class="col-l">${labels[i]}</span>
            </div>`).join("")}
          </div>
        </figure>
      </div>
    </section>`;
  }

  /* ---------- 6. что доказано ---------- */
  function proved() {
    const a = an(), d = det();
    if (!d) return "";
    const list = a ? a.proved : d.findings.filter((f) => f.verdict === "proved").map((f) => ({ policy: f.policy, text: f.text, meaning: "" }));
    if (!list.length) return "";
    return `<section class="d-sec" aria-labelledby="pr-h"><div class="d-sec-h"><h2 id="pr-h">Что доказано</h2><span class="muted small">для всех адресов и портов</span></div>
      <div class="pr-list">${list.map((p) => `<article class="d-card pr">
        <span class="pr-ico">${px("ok", 16)}</span>
        <div><p class="pr-t"><span class="pid">${esc(p.policy)}</span>${esc(p.text)}</p>${p.meaning ? `<p class="pr-m">${esc(p.meaning)}</p>` : ""}</div>
      </article>`).join("")}</div></section>`;
  }

  /* ---------- производные цифры (только из данных ядра и структуры Claude, без парсинга текста) ---------- */
  const EFFORT_RANK = { minutes: 1, hours: 2, days: 3 };
  function stepFor(policy) {
    const a = an();
    return a ? [...a.priorities].sort((x, y) => x.order - y.order).find((p) => p.closes.includes(policy)) : null;
  }
  function exposure() {
    const d = det(), atk = attacks(), g = d.graph;
    return g.nodes.filter((n) => n.kind === "workload").map((n) => {
      const inc = g.edges.filter((e) => e.to === n.id), out = g.edges.filter((e) => e.from === n.id);
      const net = inc.find((e) => e.from === "internet");
      const atkIn = [...atk.entries()].filter(([k]) => k.split(">")[1] === n.id).map(([, p]) => p);
      const unk = (g.unknown_edges || []).filter((e) => e.to === n.id || e.from === n.id);
      const level = atkIn.length ? (net && atk.has(`internet>${n.id}`) ? "bad" : "warn") : unk.length ? "unk" : net ? "info" : "ok";
      return { id: n.id, net, inc, out, atkIn, unk, level };
    });
  }

  /* ---------- 1б. ключевые показатели ---------- */
  function kpis() {
    const s = sum(), d = det(), a = an();
    if (!s || !d) return "";
    const atk = attacks(), ex = exposure();
    const pct = s.total ? Math.round((s.proved / s.total) * 100) : 0;
    const open = ex.filter((e) => e.net);
    const crit = a ? a.findings.filter((f) => f.severity === "critical" || f.severity === "high").length : null;
    const violated = d.findings.filter((f) => f.verdict === "violated").map((f) => f.policy);
    let effort = null;
    if (a && violated.length) {
      const steps = violated.map(stepFor).filter(Boolean);
      if (steps.length === violated.length) effort = steps.reduce((m, p) => (EFFORT_RANK[p.effort] > EFFORT_RANK[m] ? p.effort : m), "minutes");
    }
    const tile = (cls, v, l, sub) => `<div class="kpi kpi-${cls}"><p class="kpi-v">${v}</p><p class="kpi-l">${l}</p>${sub ? `<p class="kpi-s">${sub}</p>` : ""}</div>`;
    return `<section class="kpis" aria-label="Ключевые показатели">
      ${tile(pct >= 80 ? "ok" : pct >= 50 ? "warn" : "bad", `${pct}<small>%</small>`, "правил доказано", `${s.proved} из ${s.total}, для всех адресов и портов`)}
      ${tile(s.violated ? "bad" : "ok", s.violated, plural(s.violated, "нарушение", "нарушения", "нарушений"), crit != null ? `${crit} ${plural(crit, "критичное или высокое", "критичных или высоких", "критичных или высоких")}` : "критичность оценивает Claude")}
      ${tile(atk.size ? "bad" : "ok", atk.size, plural(atk.size, "путь атаки", "пути атаки", "путей атаки"), `из ${d.graph.edges.length} ${plural(d.graph.edges.length, "доступного пути", "доступных путей", "доступных путей")} в кластере`)}
      ${tile(open.length ? "warn" : "ok", `${open.length}<small> из ${ex.length}</small>`, "сервисов открыто в интернет", open.length ? open.map((e) => esc(e.id.split("/").pop())).join(", ") : "наружу ничего не открыто")}
      ${tile(effort ? "ok" : "unk", effort ? `≈ ${EFFORT[effort]}` : "—", "чтобы закрыть все нарушения", effort ? "по плану исправлений Claude" : a ? "не все нарушения есть в плане" : "появится после аналитики Claude")}
    </section>`;
  }

  /* ---------- 3б. поверхность атаки по сервисам ---------- */
  function exposureTable() {
    const d = det();
    if (!d) return "";
    const ex = exposure();
    const LV = { bad: ["bad", "Атака из интернета"], warn: ["bad", "Атака изнутри кластера"], unk: ["unk", "Есть непроверенные пути"], info: ["info", "Открыт в интернет по правилам"], ok: ["ok", "Только внутренний доступ"] };
    const order = { bad: 0, warn: 1, unk: 2, info: 3, ok: 4 };
    return `<section class="d-card d-exp" aria-labelledby="ex-h">
      <div class="d-card-h"><h2 id="ex-h">Поверхность атаки по сервисам</h2><span class="muted small">${ex.length} ${plural(ex.length, "сервис", "сервиса", "сервисов")} · по доказанным путям ядра</span></div>
      <table class="d-table ex-table">
        <thead><tr><th scope="col">Сервис</th><th scope="col">Из интернета</th><th scope="col">Кто может подключиться</th><th scope="col">Куда ходит сам</th><th scope="col">Оценка</th></tr></thead>
        <tbody>${[...ex].sort((x, y) => order[x.level] - order[y.level]).map((e) => `<tr>
          <td><code>${esc(e.id)}</code></td>
          <td>${e.net ? `<span class="ex-port ${atkHas("internet", e.id) ? "is-atk" : ""}">порт ${e.net.example_port}</span>` : `<span class="muted">закрыт</span>`}</td>
          <td>${e.inc.filter((x) => x.from !== "internet").map((x) => `<span class="ex-chip ${atkHas(x.from, e.id) ? "is-atk" : ""}">${esc(x.from.split("/").pop())}:${x.example_port}</span>`).join("") || `<span class="muted">никто внутри</span>`}
            ${e.unk.filter((u) => u.to === e.id).map((u) => `<span class="ex-chip is-unk" title="${esc(u.detail)}">${esc(u.from.split("/").pop())}: ?</span>`).join("")}</td>
          <td>${e.out.map((x) => `<span class="ex-chip">${esc(x.to.split("/").pop())}:${x.example_port}</span>`).join("") || `<span class="muted">—</span>`}</td>
          <td><span class="vd vd-${LV[e.level][0]}">${px(LV[e.level][0] === "bad" ? "bad" : LV[e.level][0] === "unk" ? "unk" : "ok", 12)}${LV[e.level][1]}</span>${e.atkIn.length ? `<span class="ex-pol">нарушает ${e.atkIn.map(esc).join(", ")}</span>` : ""}</td>
        </tr>`).join("")}</tbody>
      </table>
    </section>`;
  }
  function atkHas(from, to) { return attacks().has(`${from}>${to}`); }

  /* ---------- 4в. не удалось проверить ---------- */
  function unknowns() {
    const d = det();
    if (!d) return "";
    const list = d.findings.filter((f) => f.verdict === "unknown");
    if (!list.length) return "";
    return `<section class="d-sec" aria-labelledby="unk-h"><div class="d-sec-h"><h2 id="unk-h">Не удалось проверить</h2><span class="muted small">здесь нет ни доказательства, ни атаки</span></div>
      <div class="pr-list">${list.map((f) => { const st = stepFor(f.policy); return `<article class="d-card pr pr-unk">
        <span class="pr-ico">${px("unk", 16)}</span>
        <div><p class="pr-t"><span class="pid">${esc(f.policy)}</span>${esc(f.text)}</p>
          ${f.detail ? `<p class="pr-m"><b>Почему:</b> ${esc(f.detail)}</p>` : ""}
          <p class="pr-m">${st ? `<b>Как проверить:</b> ${esc(st.action)} — шаг ${st.order} плана, ≈ ${EFFORT[st.effort] || esc(st.effort)}.` : "Пока это правило не проверено, считайте его потенциальным риском."}</p></div>
      </article>`; }).join("")}</div></section>`;
  }

  /* ---------- 7. паспорт аудита и сверка ---------- */
  function passport() {
    const d = det(), s = sum(), a = an();
    if (!d || !s) return "";
    const ns = [...new Set(d.graph.nodes.filter((n) => n.kind === "workload").map((n) => (n.id.includes("/") ? n.id.split("/")[0] : "default")))];
    const rows = [
      ["Проект", esc(S.project)], ["Сайт", `<span class="mono">${esc(S.site)}</span>`], ["Конфигурация", `<span class="mono">${esc(S.file)}</span>`],
      ["Дата", S.at.toLocaleString("ru-RU")], ["Сервисов", d.graph.nodes.filter((n) => n.kind === "workload").length],
      ["Namespace", ns.map(esc).join(", ")], ["Правил проверено", s.total], ["Метод", "логическая модель сети + решатель Z3"],
      ["Аналитика", a ? "Claude, текст сверен с ядром" : cl().status === "pending" ? "Claude анализирует…" : "только отчёт ядра"],
    ];
    return `<section class="d-card d-pass" aria-labelledby="ps-h">
      <div class="d-card-h"><h2 id="ps-h">Паспорт аудита</h2>${S.id ? `<span class="muted small mono">${esc(S.id)}</span>` : ""}</div>
      <dl class="ps-grid">${rows.map(([k, v]) => `<div><dt>${k}</dt><dd>${v}</dd></div>`).join("")}</dl>
      ${a ? `<div class="ps-check ${a.consistency.ok ? "" : "is-warn"}">${px(a.consistency.ok ? "ok" : "unk", 12)}<span><b>${a.consistency.ok ? "Сверка с ядром пройдена" : "Есть расхождения с ядром"}.</b> ${esc(a.consistency.checked)}${a.consistency.issues.length ? `: ${a.consistency.issues.map(esc).join("; ")}` : ""}</span></div>` : ""}
    </section>`;
  }

  /* ---------- 8. подвал ---------- */
  function footer() {
    const d = det();
    if (!d) return "";
    return `<footer class="d-foot">
      <div><p class="d-mini-h">Как работает проверка</p><p>${esc(d.method)}</p></div>
      <div><p class="d-mini-h">Что не входит в аудит</p><ul>${d.out_of_scope.map((o) => `<li>${esc(o)}</li>`).join("")}</ul></div>
      <div class="d-foot-dl"><p class="d-mini-h">Скачать</p>
        <button type="button" class="link" data-a="pdf">${ico("download", 14)}Отчёт целиком (.pdf)</button>
        <button type="button" class="link" data-a="dl" data-k="det">${ico("download", 14)}Отчёт ядра (.md)</button>
        ${an() ? `<button type="button" class="link" data-a="dl" data-k="claude">${ico("download", 14)}Аналитика Claude (.md)</button>` : ""}
      </div>
    </footer>`;
  }

  /* ---------- сборка ---------- */
  function render() {
    if (S.error) {
      root.innerHTML = `<div class="d-card d-error"><h1 class="title">Не удалось получить отчёт</h1><p class="sub">${esc(S.error)}</p>
        <div class="nav"><a class="btn btn-ghost" href="index.html">Вернуться к анкете</a><button type="button" class="btn btn-primary" data-a="reload">${ico("retry", 16)}Попробовать снова</button></div></div>`;
      return;
    }
    const dateStr = S.at.toLocaleString("ru-RU", { day: "numeric", month: "long", hour: "2-digit", minute: "2-digit" });
    root.innerHTML = `
      <div class="d-head">
        <div><h1 class="d-title">Отчёт аудита</h1>
          <p class="d-sub">${esc(S.project)} · <span class="mono">${esc(S.file)}</span> · ${dateStr}${PA.api.mode !== "live" ? ` · <span class="muted">демо-данные</span>` : ""}</p></div>
        <div class="d-actions">
          <a class="btn btn-ghost" href="index.html">${ico("plus", 16)}Новый аудит</a>
          <button type="button" class="btn btn-primary" data-a="pdf" ${det() && !S.pdfBusy ? "" : "disabled"}>${S.pdfBusy ? `${LOAD}Готовим PDF…` : `${ico("download", 16)}Скачать PDF`}</button>
        </div>
      </div>
      ${S.pdfErr ? `<p class="msg msg-err" role="alert">${esc(S.pdfErr)}</p>` : ""}
      ${summaryCard()}
      ${kpis()}
      <div class="d-row">${verdicts()}${severityChart()}</div>
      ${graph()}
      ${exposureTable()}
      ${violations()}
      ${unknowns()}
      ${plan()}
      ${proved()}
      ${passport()}
      ${footer()}`;
    const host = document.getElementById("crumb-host"), hv = document.getElementById("crumb-host-v");
    if (host && hv) { host.hidden = !S.site; hv.textContent = S.site; }
  }

  /* ---------- опрос API ---------- */
  async function poll() {
    try {
      const r = await PA.api.reports(S.id);
      S.data = r.body;
      render();
      if (r.http === 202) setTimeout(poll, 1500);
    } catch (e) { S.error = e.message || "Сервер недоступен"; render(); }
  }
  async function start() {
    S.error = ""; S.data = null; render();
    try {
      const body = payload ? { model: payload.model, zones: payload.zones, policies: payload.policies } : null;
      if (PA.api.mode === "live" && !body) throw new Error("Нет данных анкеты. Пройдите анкету заново.");
      const res = await PA.api.audit(body);
      S.id = res.audit_id;
      poll();
    } catch (e) { S.error = e.message || "Сервер недоступен"; render(); }
  }

  /* ---------- события ---------- */
  /* ---------- PDF: светлая версия страницы → html2pdf (подгружается только по кнопке) ---------- */
  const HTML2PDF = "https://cdnjs.cloudflare.com/ajax/libs/html2pdf.js/0.10.1/html2pdf.bundle.min.js";
  let libPromise = null;
  const loadLib = () => libPromise || (libPromise = new Promise((ok, fail) => {
    if (window.html2pdf) return ok();
    const s = document.createElement("script");
    s.src = HTML2PDF; s.onload = ok; s.onerror = () => { libPromise = null; fail(new Error("Не удалось загрузить модуль PDF. Проверьте интернет.")); };
    document.head.appendChild(s);
  }));
  async function downloadPdf() {
    if (S.pdfBusy || !det()) return;
    S.pdfBusy = true; S.pdfErr = ""; render();
    const wrap = document.createElement("div");
    const holder = document.createElement("div");
    try {
      await loadLib();
      const page = root.cloneNode(true);
      page.removeAttribute("id");
      // в документе только содержание: без кнопок, переключателей и интерактива
      page.querySelectorAll(".d-actions, .seg, .code-copy, [data-a=retry], .d-foot-dl, .d-go").forEach((n) => n.remove());
      page.querySelectorAll("details").forEach((d) => d.setAttribute("open", ""));
      page.querySelectorAll("[data-tip]").forEach((n) => n.removeAttribute("data-tip"));
      page.querySelectorAll('input[type="checkbox"]').forEach((n) => n.closest("label") && n.closest("label").removeAttribute("for"));
      const stamp = document.createElement("p");
      stamp.className = "pdf-stamp";
      stamp.textContent = `ProofAudit · сформировано ${new Date().toLocaleString("ru-RU")}${cl().status === "pending" ? " · аналитика Claude ещё не готова" : ""}`;
      page.appendChild(stamp);
      wrap.className = "pdf-wrap";
      wrap.appendChild(page);
      holder.className = "pdf-holder";
      holder.appendChild(wrap);
      document.body.appendChild(holder);
      if (document.fonts && document.fonts.ready) await document.fonts.ready;
      const name = `proofaudit-${S.project.toLowerCase().replace(/[^a-z0-9а-яё]+/gi, "-")}-report.pdf`;
      await window.html2pdf().set({
        margin: [10, 10, 12, 10],
        filename: name,
        image: { type: "jpeg", quality: 0.96 },
        html2canvas: { scale: 2, backgroundColor: "#ffffff", useCORS: true },
        jsPDF: { unit: "mm", format: "a4", orientation: "portrait" },
        pagebreak: { mode: ["css"], avoid: [".kpi", ".fx-rules", ".ps-grid", ".ps-check", ".cols", ".fx h3", ".pl-list", ".d-hero", ".d-head", ".d-card-h", ".d-mini-h", ".g-wrap", ".m-wrap", ".fx-top", ".fx-ce", ".fx-grid", ".fx-fix", ".code", ".pr", ".pl-list li", ".d-table tr", ".d-foot"] },
      }).from(wrap).save();
    } catch (e) {
      S.pdfErr = e.message || "Не удалось собрать PDF. Попробуйте ещё раз.";
    } finally {
      holder.remove();
      S.pdfBusy = false; render();
    }
  }

  function download(kind) {
    const d = det(), a = an();
    const md = kind === "claude" && a ? a.markdown : d && d.markdown;
    if (!md) return;
    const blob = new Blob([md], { type: "text/markdown;charset=utf-8" });
    const url = URL.createObjectURL(blob), link = document.createElement("a");
    link.href = url; link.download = `proofaudit-${S.project.toLowerCase().replace(/[^a-z0-9а-яё]+/gi, "-")}-${kind === "claude" ? "analysis" : "report"}.md`;
    document.body.appendChild(link); link.click(); link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  function goTo(id) {
    const el = document.getElementById(id);
    if (!el) return;
    el.scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start" });
    el.classList.remove("is-flash"); void el.offsetWidth; el.classList.add("is-flash");
  }
  root.addEventListener("click", async (e) => {
    const row = e.target.closest("tr[data-goto]");
    if (row) return goTo(row.dataset.goto);
    const el = e.target.closest("[data-a]");
    if (!el) return;
    const a = el.dataset.a;
    if (a === "view") { S.view = el.dataset.v; render(); }
    else if (a === "dl") download(el.dataset.k);
    else if (a === "pdf") downloadPdf();
    else if (a === "reload") start();
    else if (a === "copy") {
      const f = an() && an().findings.find((x) => x.policy === el.dataset.p);
      if (f && navigator.clipboard) navigator.clipboard.writeText(f.fix_yaml).then(() => { el.innerHTML = `${px("ok", 12)}Скопировано`; setTimeout(() => (el.innerHTML = `${ico("copy", 14)}Скопировать`), 1800); }, () => {});
    } else if (a === "retry") {
      S.retrying = true; render();
      try { await PA.api.retryAnalysis(S.id); } catch (err) { /* статус придёт в опросе */ }
      S.retrying = false; poll();
    }
  });
  root.addEventListener("change", (e) => {
    const el = e.target.closest('[data-a="step"]');
    if (!el) return;
    const o = Number(el.dataset.o);
    el.checked ? S.done.add(o) : S.done.delete(o);
    el.closest("li").classList.toggle("is-done", el.checked);
  });
  root.addEventListener("keydown", (e) => {
    const row = e.target.closest("tr[data-goto]");
    if (row && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); goTo(row.dataset.goto); }
  });

  /* подсказки при наведении: один слой на всю страницу */
  const tip = document.createElement("div");
  tip.className = "tip"; tip.setAttribute("role", "tooltip"); tip.hidden = true;
  document.body.appendChild(tip);
  root.addEventListener("pointermove", (e) => {
    const t = e.target.closest("[data-tip]");
    if (!t) { tip.hidden = true; return; }
    tip.textContent = t.getAttribute("data-tip"); tip.hidden = false;
    const r = tip.getBoundingClientRect();
    tip.style.left = Math.min(e.clientX + 14, innerWidth - r.width - 8) + "px";
    tip.style.top = Math.max(e.clientY - r.height - 12, 8) + "px";
  });
  root.addEventListener("pointerleave", () => (tip.hidden = true));

  start();
})();
