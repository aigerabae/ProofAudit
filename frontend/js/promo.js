/* Вариант «с баннерами»: продающие блоки поверх анкеты.
   app.js не меняется — блоки встраиваются после каждого рендера. Чтобы вернуть обычную версию, откройте index.html. */
(function () {
  const root = document.getElementById("app");
  if (!root) return;

  const GRID = {
    ok: ["........", "......##", ".....##.", "#...##..", "##.##...", ".###....", "..#.....", "........"],
    bad: ["##....##", ".##..##.", "..####..", "...##...", "..####..", ".##..##.", "##....##", "........"],
    unk: ["..####..", ".##..##.", ".....##.", "....##..", "...##...", "........", "...##...", "........"],
    key: ["..###...", ".##.##..", ".##.##..", "..###...", "...#....", "...##...", "...#....", "...##..."],
    doc: [".#####..", ".#...##.", ".#....#.", ".#.##.#.", ".#....#.", ".#.##.#.", ".#....#.", ".######."],
    sum: ["########", ".#......", "..#.....", "...#....", "..#.....", ".#......", "########", "........"],
  };
  const px = (k, s = 16) => {
    let d = "";
    GRID[k].forEach((r, y) => { for (let x = 0; x < 8; ) { if (r[x] !== "#") { x++; continue; } const f = x; while (r[x] === "#") x++; d += `M${f} ${y}h${x - f}v1h-${x - f}z`; } });
    return `<svg class="px" width="${s}" height="${s}" viewBox="0 0 8 8" fill="currentColor" shape-rendering="crispEdges" aria-hidden="true" focusable="false"><path d="${d}"/></svg>`;
  };

  const ROWS = [
    ["ok", "web", "интернет", "доступен только сайт", "Доказано"],
    ["bad", "db", "только api", "есть путь из web мимо api", "Нарушено"],
    ["unk", "admin", "офис и VPN", "не хватает NetworkPolicy", "Проверить"],
  ];

  const hero = () => `
    <section class="promo-hero" aria-labelledby="promo-h">
      <div class="promo-copy">
        <h2 id="promo-h">Не сканер, а доказательство</h2>
        <p>Сканер ищет известные дыры. ProofAudit математически проверяет каждое правило доступа в ваших Kubernetes-конфигах и показывает, где путь есть, а где его точно нет.</p>
        <ul class="promo-points">
          <li>${px("sum")}<span><b>Вердикт по каждому правилу</b> доказано, нарушено или нужна проверка</span></li>
          <li>${px("key")}<span><b>Без доступа к кластеру</b> хватит YAML-манифестов, секреты не нужны</span></li>
          <li>${px("doc")}<span><b>Отчёт для команды</b> понятным языком, с конкретными сервисами</span></li>
        </ul>
      </div>
    </section>`;

  const sideCard = () => `
    <div class="promo-side">
      <p class="promo-side-t">Почему ответы так важны</p>
      <p>Каждый ответ превращается в правило, которое мы докажем на ваших конфигах. Чем точнее ответы, тем точнее отчёт.</p>
      <div class="promo-side-ex"><code>db</code> ← только <code>api</code> ${px("ok", 12)}</div>
    </div>`;

  function decorate() {
    const screen = root.querySelector(".screen");
    if (!screen) return;
    const s = screen.dataset.screen;
    const progress = root.querySelector(".progress");
    const hasHero = root.querySelector(".promo-hero");
    if (s === "site" && progress && !hasHero) progress.insertAdjacentHTML("beforebegin", hero());
    if (s !== "site" && hasHero) hasHero.remove();
    const aside = root.querySelector(".aside");
    if (aside && !aside.querySelector(".promo-side") && s !== "done" && s !== "site") aside.insertAdjacentHTML("beforeend", sideCard());
  }

  new MutationObserver(decorate).observe(root, { childList: true });
  decorate();
})();
