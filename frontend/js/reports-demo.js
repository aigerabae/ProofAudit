/* Демо-ответ GET /api/audits/{id}/reports для ShopDemo — строго по типам из памятки frontend-reports.md.
   Нужен, пока бэкенд не подключён (?api=live включает настоящий опрос). Цифры согласованы между собой:
   summary = подсчёт findings, атаки на графе = counterexample. */
window.PA = window.PA || {};

(function () {
  const summary = { total: 5, proved: 2, violated: 2, unknown: 1 };

  const findings = [
    { policy: "P1", text: "Хранилище (shop/db) недоступно из интернета", verdict: "proved", verdict_label: "✓ доказано",
      attack: null, because: [], detail: null },
    { policy: "P2", text: "Хранилище (shop/db) доступно только от бэкенда (shop/api)", verdict: "violated", verdict_label: "✗ нарушено",
      attack: "shop/web → shop/db:5432", because: ["у shop/db нет ни одной NetworkPolicy — разрешён любой входящий трафик внутри кластера"], detail: null },
    { policy: "P3", text: "Админка (shop/admin) недоступна из интернета", verdict: "violated", verdict_label: "✗ нарушено",
      attack: "1.0.0.0 → shop/admin:9000", because: ["Service shop/admin типа LoadBalancer открывает порт 9000 наружу", "NetworkPolicy shop/allow-admin разрешает ingress от 0.0.0.0/0"], detail: null },
    { policy: "P4", text: "Бэкенд (shop/api) недоступен из интернета", verdict: "proved", verdict_label: "✓ доказано",
      attack: null, because: [], detail: null },
    { policy: "P5", text: "Админка (shop/admin) доступна только из админской подсети 10.0.99.0/24", verdict: "unknown", verdict_label: "? не удалось проверить",
      attack: null, because: [], detail: "Правило с namedPort «metrics» не сопоставлено ни с одним контейнером — ядро не может однозначно вычислить порт" },
  ];

  const graph = {
    nodes: [
      { id: "internet", kind: "internet" },
      { id: "shop/web", kind: "workload" },
      { id: "shop/admin", kind: "workload" },
      { id: "shop/api", kind: "workload" },
      { id: "shop/db", kind: "workload" },
    ],
    edges: [
      { from: "internet", to: "shop/web", example_port: 80 },
      { from: "internet", to: "shop/admin", example_port: 9000 },
      { from: "shop/web", to: "shop/api", example_port: 8080 },
      { from: "shop/api", to: "shop/db", example_port: 5432 },
      { from: "shop/web", to: "shop/db", example_port: 5432 },
      { from: "shop/admin", to: "shop/api", example_port: 8080 },
    ],
    unknown_edges: [{ from: "shop/web", to: "shop/admin", detail: "namedPort «metrics» не разрешён" }],
  };

  const fixAdmin = `apiVersion: v1
kind: Service
metadata:
  name: admin
  namespace: shop
spec:
  type: ClusterIP        # было LoadBalancer
  selector:
    app: admin
  ports:
    - port: 9000
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-admin
  namespace: shop
spec:
  podSelector:
    matchLabels:
      app: admin
  ingress:
    - from:
        - ipBlock:
            cidr: 10.0.99.0/24   # было 0.0.0.0/0
      ports:
        - port: 9000`;

  const fixDb = `apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: db-only-from-api
  namespace: shop
spec:
  podSelector:
    matchLabels:
      app: db
  policyTypes: [Ingress]
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: api
      ports:
        - port: 5432`;

  const detMarkdown = `# Отчёт ProofAudit — shopdemo.yaml

Доказано 2 из 5 проверок, нарушено 2, не удалось проверить 1.

| Проверка | Вердикт | Пример |
| --- | --- | --- |
${findings.map((f) => `| ${f.policy} ${f.text} | ${f.verdict_label} | ${f.attack || f.detail || "—"} |`).join("\n")}
`;

  const analysis = {
    headline: "Админка открыта в интернет, а база принимает подключения не только от бэкенда",
    executive_summary: "Из пяти правил доступа два доказаны для всех адресов и портов: база и бэкенд закрыты от интернета. Два нарушены: панель администратора доступна любому адресу в интернете на порту 9000, а к базе данных может подключиться фронтенд в обход бэкенда. Обе проблемы закрываются правкой двух YAML-файлов за несколько минут.",
    markdown: "",
    summary,
    risk_level: "high",
    findings: [
      { policy: "P3", text: findings[2].text, severity: "critical", title: "Админка доступна из интернета",
        what_happens: "Любой человек в интернете открывает shop/admin на порту 9000 и попадает на страницу входа в админку. Дальше — перебор паролей или известные уязвимости панели.",
        why: "Service типа LoadBalancer выставляет порт наружу, а NetworkPolicy allow-admin разрешает трафик с 0.0.0.0/0.",
        business_impact: "Захват админки означает доступ к заказам и данным клиентов. Это утечка персональных данных и штрафы.",
        fix: "Перевести Service в ClusterIP и ограничить NetworkPolicy админской подсетью 10.0.99.0/24.",
        fix_yaml: fixAdmin, verdict: "violated", counterexample: { source: "1.0.0.0", target: "shop/admin", port: 9000, external: true },
        because: findings[2].because, detail: null, source: "claude" },
      { policy: "P2", text: findings[1].text, severity: "high", title: "База доступна в обход бэкенда",
        what_happens: "Если взломан фронтенд shop/web, злоумышленник подключается к базе shop/db напрямую на порт 5432, минуя проверки бэкенда.",
        why: "У shop/db нет ни одной NetworkPolicy, поэтому в кластере к ней может подключиться любой под.",
        business_impact: "Одна уязвимость во фронтенде превращается в полный доступ к базе данных.",
        fix: "Добавить NetworkPolicy, которая пускает к базе только поды бэкенда на порт 5432.",
        fix_yaml: fixDb, verdict: "violated", counterexample: { source: "shop/web", target: "shop/db", port: 5432, external: false },
        because: findings[1].because, detail: null, source: "claude" },
    ],
    proved: [
      { policy: "P1", text: findings[0].text, meaning: "Ни один адрес интернета не может открыть соединение с базой ни на одном порту." },
      { policy: "P4", text: findings[3].text, meaning: "Бэкенд недоступен снаружи: до него доходит только трафик изнутри кластера." },
    ],
    patterns: ["Нет политики «запретить всё по умолчанию» в namespace shop", "Сервисы с LoadBalancer без ограничения источников"],
    priorities: [
      { order: 1, action: "Закрыть админку: Service → ClusterIP, NetworkPolicy только для 10.0.99.0/24", closes: ["P3"], effort: "minutes" },
      { order: 2, action: "Добавить NetworkPolicy для базы: только от shop/api на 5432", closes: ["P2"], effort: "minutes" },
      { order: 3, action: "Заменить namedPort «metrics» на номер порта, чтобы проверить правило админской подсети", closes: ["P5"], effort: "hours" },
      { order: 4, action: "Включить default deny для namespace shop", closes: [], effort: "hours" },
    ],
    consistency: { ok: true, issues: [], checked: "5 находок и 2 доказанных правила сверены с данными ядра" },
  };
  analysis.markdown = `# Аналитика Claude — shopdemo\n\n**${analysis.headline}**\n\n${analysis.executive_summary}\n\n` +
    analysis.findings.map((f) => `## ${f.policy}. ${f.title}\n\n${f.what_happens}\n\n**Почему:** ${f.why}\n\n**Чем грозит:** ${f.business_impact}\n\n**Что сделать:** ${f.fix}\n\n\`\`\`yaml\n${f.fix_yaml}\n\`\`\``).join("\n\n");

  const deterministic = {
    headline: "Доказано 2 из 5 правил. Нарушено 2: админка открыта в интернет, база доступна не только от бэкенда.",
    summary, graph, findings,
    method: "Конфиги переводятся в логическую модель сети, и SMT-решатель Z3 ищет хотя бы один пакет, который нарушает правило. Нашёл — правило нарушено, и пакет показан как пример атаки. Доказал, что такого пакета нет ни для одного адреса и порта, — правило доказано.",
    markdown: detMarkdown,
    out_of_scope: ["Уязвимости в коде приложений", "Пароли, секреты и права в RBAC", "Сетевые правила облака вне Kubernetes (Security Groups, firewall)", "Трафик, исходящий из кластера (egress)"],
  };

  /* Мок жизненного цикла: отчёт 1 сразу, Claude — через ~3 секунды.
     Для показа состояний: ?claude=skipped | failed | pending */
  const params = new URLSearchParams(location.search);
  const claudeMode = params.get("claude") || "done";
  const started = Date.now();
  let retried = false;

  PA.mockReports = {
    audit() { return Promise.resolve({ audit_id: "demo-shopdemo", summary, links: { report: "#", analysis: "#", reports: "#" } }); },
    reports(id) {
      const elapsed = Date.now() - started;
      let claude;
      if (claudeMode === "skipped") claude = { status: "skipped", error: "Ключ Claude API не настроен на сервере — показан только отчёт ядра.", analysis: null };
      else if (claudeMode === "failed" && !retried) claude = { status: "failed", error: "Claude API не ответил за 60 секунд.", analysis: null };
      else if (claudeMode === "pending" || elapsed < 3200) claude = { status: "pending", error: null, analysis: null };
      else claude = { status: "done", error: null, analysis };
      const ready = claude.status !== "pending";
      return new Promise((r) => setTimeout(() => r({
        http: ready ? 200 : 202,
        body: { audit_id: id, status: ready ? "done" : "running", summary,
          deterministic: { status: "done", error: null, report: deterministic },
          claude, links: { report: "#", analysis: "#", reports: "#" } },
      }), 150));
    },
    retryAnalysis() { retried = true; return new Promise((r) => setTimeout(() => r({ ok: true }), 1500)); },
  };
})();
