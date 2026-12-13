# Памятка для фронтенда: как показывать отчёты ProofAudit

После аудита есть два отчёта по одним и тем же данным ядра:

- **Отчёт 1, детерминированный** (`deterministic`): факты от Z3-ядра. Есть всегда, готов через доли секунды.
- **Отчёт 2, аналитика Claude** (`claude`): выводы, риск, сценарии атак, исправления, план. Готов через 20–60 секунд, может отсутствовать, если нет ключа.

На сайте это один отчёт с графиками. Цифры и вердикты всегда берём из отчёта 1 и `summary`, а тексты и советы из отчёта 2. Числа из текста Claude не парсим.

Пример реального ответа: [`reports-example.json`](reports-example.json).

## Откуда брать данные

1. `POST /api/audit` с `{model, zones, policies}` (их отдаёт `GET /api/demo` или `POST /api/parse`). В ответе `audit_id`, вердикты и `links`.
2. Опрашивать `GET /api/audits/{audit_id}/reports` раз в 1–2 секунды.
   - `202`: что-то ещё строится. Если `deterministic.status == "done"`, уже рисуем отчёт 1, а на месте блоков Claude показываем «Claude анализирует…».
   - `200`: оба отчёта в конечном статусе, опрос прекращаем.

| Поле | Значения | Что показать |
| --- | --- | --- |
| `deterministic.status` | `pending` / `done` / `failed` | `failed` бывает только при сбое, текст в `deterministic.error` |
| `claude.status` | `pending` / `done` / `skipped` / `failed` | `skipped`: нет ключа, показать отчёт 1 и текст из `claude.error`. `failed`: ошибка Claude API, показать `claude.error` и кнопку «Повторить» (`POST /api/audits/{id}/analysis`, ответ до минуты) |

## Что показывать и какими графиками

### 1. Итог (шапка)

| Данные | Путь |
| --- | --- |
| Счётчики | `summary.total`, `summary.proved`, `summary.violated`, `summary.unknown` |
| Вывод одной фразой | `claude.analysis.headline`, без Claude: `deterministic.report.headline` |
| Уровень риска | `claude.analysis.risk_level`: `critical` / `high` / `medium` / `low` / `none` |
| Резюме для руководителя | `claude.analysis.executive_summary` |

График: кольцевая диаграмма «доказано / нарушено / не проверено» (зелёный / красный / серый) и крупно «2 из 5 доказано». Рядом цветной бейдж риска.

### 2. Вердикты по каждой проверке

Данные: `deterministic.report.findings[]`. Поля: `policy` (P1…), `text` (формулировка), `verdict` (`proved` / `violated` / `unknown`), `verdict_label` (готовая подпись с иконкой), `attack` (строка `источник → цель:порт` или `null`), `because` (через какие правила прошёл трафик), `detail` (почему не удалось проверить).

Вид: таблица или карточки с иконкой ✓ ✗ ?. Клик по нарушению открывает разбор из блока 4 (сопоставлять по `policy`).

### 3. Граф доступа «кто до кого может достучаться»

Данные: `deterministic.report.graph`:

- `nodes[]`: `{id, kind}`, где `kind` равен `internet` или `workload`. Namespace — часть `id` до `/` (`shop/db`).
- `edges[]`: `{from, to, example_port}`. Это доказанные ядром пути, `example_port` — пример порта.
- `unknown_edges[]` (может не быть): `{from, to, detail}`. Ядро не уверено, есть ли путь.

Вид: сетевой граф (Cytoscape.js, vis-network или React Flow). Узел `internet` слева или сверху, сервисы сгруппированы по namespace, на рёбрах подписан порт. `unknown_edges` рисовать пунктиром серым.

**Подсветить атаки красным.** Для каждой находки с `counterexample` красим ребро `internet → target`, если `external == true`, иначе ребро `source → target`. Например, у P3 это `internet → shop/admin:9000`.

Для больших кластеров удобнее матрица смежности (строки — источники, столбцы — цели, ячейка — порт).

### 4. Нарушения и как исправить (Claude)

Данные: `claude.analysis.findings[]`, уже отсортированы от самой опасной.

| Поле | Что это |
| --- | --- |
| `policy`, `text` | id и формулировка проверки |
| `severity` | `critical` / `high` / `medium` / `low`, цвет карточки |
| `title` | короткое название проблемы |
| `what_happens` | сценарий атаки простыми словами |
| `why` | какое правило это допускает |
| `business_impact` | чем грозит бизнесу |
| `fix` | что сделать |
| `fix_yaml` | исправленный YAML: блок кода с кнопкой «Скопировать» (может быть пустой строкой) |
| `verdict`, `counterexample`, `because`, `detail` | факты из ядра, те же, что в отчёте 1 |
| `source` | `claude`; `core` — Claude эту находку пропустил, и её добавил код из данных ядра |

Пример атаки показывать из `counterexample`: `{source, target, port, external}` → `1.0.0.0 → shop/admin:9000 (из интернета)`.

График: столбики «нарушения по критичности».

### 5. План исправлений

Данные: `claude.analysis.priorities[]`: `order`, `action`, `closes` (какие проверки закроет шаг), `effort` (`minutes` / `hours` / `days`).

Вид: нумерованный чек-лист с бейджами закрываемых проверок. График «сколько нарушений останется после шага N»: на шаге N остаётся число нарушений минус объединение `closes` шагов 1…N.

### 6. Что доказано

Данные: `claude.analysis.proved[]`: `policy`, `text`, `meaning` (что именно гарантировано). Без Claude берём из `deterministic.report.findings` с `verdict == "proved"`. Вид: зелёные карточки с пометкой «доказано для всех адресов и портов».

### 7. Сверка с ядром

Данные: `claude.analysis.consistency`: `ok` и `issues[]`. При `ok == false` показать жёлтую плашку со списком расхождений. Это фишка для жюри: текст Claude проверен кодом.

### 8. Подвал

- `deterministic.report.out_of_scope[]`: «Что не входит в аудит».
- `deterministic.report.method`: как работает проверка.
- У обоих отчётов есть `markdown`. Его можно отдать как «Скачать отчёт» или вывести для печати.

## Типы (TypeScript)

```ts
type Verdict = "proved" | "violated" | "unknown";
type Status = "pending" | "done" | "failed" | "skipped";
interface Summary { total: number; proved: number; violated: number; unknown: number }
interface Counterexample { source: string; target: string; port: number; external: boolean }
interface Graph {
  nodes: { id: string; kind: "internet" | "workload" }[];
  edges: { from: string; to: string; example_port: number }[];
  unknown_edges?: { from: string; to: string; detail: string }[];
}
interface ReportsResponse {
  audit_id: string;
  status: "queued" | "running" | "done" | "failed";
  summary: Summary | null;
  deterministic: {
    status: Status; error: string | null;
    report: null | {
      headline: string; summary: Summary; graph: Graph; method: string; markdown: string;
      out_of_scope: string[];
      findings: { policy: string; text: string; verdict: Verdict; verdict_label: string;
        attack: string | null; because: string[]; detail: string | null }[];
    };
  };
  claude: {
    status: Status; error: string | null;
    analysis: null | {
      headline: string; executive_summary: string; markdown: string; summary: Summary;
      risk_level: "critical" | "high" | "medium" | "low" | "none";
      findings: { policy: string; text: string; severity: "critical" | "high" | "medium" | "low";
        title: string; what_happens: string; why: string; business_impact: string; fix: string;
        fix_yaml: string; verdict: Verdict; counterexample: Counterexample | null;
        because: string[]; detail: string | null; source: "claude" | "core" }[];
      proved: { policy: string; text: string; meaning: string }[];
      patterns: string[];
      priorities: { order: number; action: string; closes: string[]; effort: "minutes" | "hours" | "days" }[];
      consistency: { ok: boolean; issues: string[]; checked: string };
    };
  };
  links: { report: string; analysis: string; reports: string };
}
```
