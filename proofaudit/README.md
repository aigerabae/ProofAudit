# ProofAudit — доказательный аудит сетевого доступа Kubernetes

**Трек:** Breakthrough · **Хакатон:** Claude Code Build Day Astana, 2 декабря 2026

## Для кого и какую проблему решает

**Пользователь:** разработчик или безопасник небольшой компании, который разворачивает приложение в Kubernetes, но не эксперт в сетевой безопасности. Второй читатель отчёта — владелец бизнеса.

**Проблема:** ошибки настройки доступа — главная причина облачных инцидентов. Сканеры по шаблонам отвечают «0 найденных проблем», но это не значит «проблем нет». На вопрос «может ли хоть кто-то из интернета достучаться до нашей базы?» они не отвечают для *всех* возможных запросов.

**Что улучшаем:** ProofAudit берёт Kubernetes-манифесты (Deployment, Service, NetworkPolicy) и для каждой политики безопасности выдаёт один из трёх вердиктов:

| Вердикт | Значение |
| --- | --- |
| ✓ Доказано | Z3 перебрал все 2³² адресов и все порты и не нашёл ни одного нарушения |
| ✗ Нарушено | Конкретный пример атаки: «`1.0.0.0` → `shop/admin:9000` через правило `admin-ingress ingress[1]` и Service `admin` (LoadBalancer)» |
| ? Не удалось проверить | Конструкция, которую мы не моделируем честно (например, `matchExpressions`). Мы не угадываем |

Claude переводит свои правила пользователя в формальный JSON и пишет пояснения к отчёту, а цифры и вердикты получает только от формального чекера.

## Что реализовано

- **API (FastAPI)**: загрузка манифестов, демо, перевод своих правил, аудит, два отчёта, история аудитов. Swagger: `http://localhost:8000/docs`.
- **Два отчёта по каждому аудиту.** Отчёт 1 детерминированный: собран кодом только из данных ядра, есть всегда. Отчёт 2 пишет Claude API (`claude-opus-5-5`): выводы, сценарии атак, риск для бизнеса, исправленный YAML и план работ. Факты в отчёте 2 код сверяет с ядром (подробнее в разделе «Два отчёта»).
- **Очередь задач аудита (Redis) и воркер**: аудит (Z3 + генерация отчёта) идёт в отдельном процессе, API не блокируется. Задачи переживают перезапуск воркера и Redis.
- **PostgreSQL**: история всех аудитов (модель сети, зоны, политики, вердикты, граф, отчёт, длительность, ошибки). Исходные YAML и `Secret` не сохраняются.
- **Z3-ядро** (`../core_converter_infr2smt`, отдельный пакет со своими тестами): парсер Kubernetes-манифестов (Namespace, Deployment/StatefulSet/DaemonSet/Pod, Service, NetworkPolicy с `matchExpressions`, `ipBlock` + `except`, именованные порты, `kubectl get -o yaml`) и проверка политик `not_reachable_from_internet`, `only_reachable_from`, `all_pods_isolated` + граф достижимости «кто до кого может достучаться». Там, где модель честно не уверена (например, `externalTrafficPolicy: Cluster`), вердикт «не удалось проверить» с причиной.
- **Обработка ошибок ввода**: битый YAML с номером строки, нет сервисов, пустой ввод, файл не `.yaml`, больше 2 МБ, неверный CIDR, нет политик, несуществующий namespace в политике, не-JSON, `Secret` (пропускается с предупреждением). Все ошибки приходят в одном формате с понятным текстом.
- **Демо-набор ShopDemo** (`demo/shopdemo`) с двумя заложенными дырами и исправленная версия (`demo/shopdemo-fixed`).
- **Smoke-тест happy path** (`backend/tests/smoke.py`) и быстрые unit-тесты (`backend/tests/test_units.py`).

## Как запустить локально

Нужен только **Docker** с Docker Compose v2 (Docker Desktop на Windows/macOS или Docker Engine на Linux). Python ставить не нужно.

1. Склонируйте репозиторий и перейдите в папку проекта:
   ```bash
   git clone https://github.com/Alem-AI-Hackathon/hack-ed6595ac-team-404.git
   cd hack-ed6595ac-team-404/Breakthrough/proofaudit
   ```
2. (Необязательно) Создайте `.env`, если нужен отчёт от Claude или порт 8000 занят:
   ```bash
   cp .env.example .env      # Windows PowerShell: Copy-Item .env.example .env
   ```
   Для отчёта 2 впишите в `.env` свой ключ: `ANTHROPIC_API_KEY=sk-ant-...`. Без `.env` всё работает на значениях по умолчанию, только отчёт 2 будет со статусом `skipped` и подсказкой, что ключ не задан.
3. Запустите весь стек одной командой (первая сборка 1–3 минуты):
   ```bash
   docker compose up -d --build
   ```
   Поднимутся 4 контейнера: `db` (PostgreSQL 17), `redis` (Redis 7), `api` (FastAPI) и `worker` (воркер аудита).
4. Проверьте, что всё здорово:
   ```bash
   docker compose ps                         # api в статусе (healthy)
   curl http://localhost:8000/api/health     # {"status":"ok","postgres":"ok","redis":"ok",...}
   ```
   Или откройте в браузере `http://localhost:8000/api/health`.
5. Прогоните smoke-тест основного сценария:
   ```bash
   docker compose exec api python tests/smoke.py
   ```
   В конце должно быть `SMOKE OK`. Тест проверяет демо, аудит через очередь, вердикты из спецификации, оба отчёта, историю в PostgreSQL, исправленную версию демо (5 из 5 доказано) и 8 типичных ошибок ввода.
6. Откройте Swagger `http://localhost:8000/docs` и пройдите сценарий руками (раздел ниже).
7. Остановить: `docker compose down`. Остановить и удалить историю аудитов: `docker compose down -v`.

**Если что-то пошло не так:**
- Порт 8000 занят: впишите `API_PORT=8080` в `.env` и повторите шаг 3, адрес станет `http://localhost:8080`.
- Логи: `docker compose logs api worker`.

## Как проверить основной сценарий

Через Swagger (`/docs`) или curl:

```bash
# 1. Демо-набор: модель сети, найденные сервисы, политики P1–P5
curl -s http://localhost:8000/api/demo > demo.json

# 2. Аудит (Python нужен только для склейки JSON; можно сделать то же в Swagger)
python -c "import json;d=json.load(open('demo.json'));print(json.dumps({'model':d['model'],'zones':d['model']['zones'],'policies':d['suggested_policies']}))" > audit-request.json
curl -s -X POST http://localhost:8000/api/audit -H "Content-Type: application/json" -d @audit-request.json

# 3. История и отчёт
curl -s http://localhost:8000/api/audits
curl -s http://localhost:8000/api/audits/<audit_id>/report     # отчёт 1, детерминированный
curl -s http://localhost:8000/api/audits/<audit_id>/analysis   # отчёт 2, аналитика Claude

# Свои манифесты
curl -s -X POST http://localhost:8000/api/parse -F "files=@demo/shopdemo/shopdemo.yaml"
```

**Ожидаемый результат на ShopDemo** (`summary = {"total": 5, "proved": 2, "violated": 3, "unknown": 0}`):

| ID | Политика | Вердикт | Пример атаки и причина |
| --- | --- | --- | --- |
| P1 | db недоступна из интернета | ✓ доказано | Service `db` типа ClusterIP |
| P2 | db доступна только от api | ✗ нарушено | `shop/web` → `db:5432`, у `db` нет NetworkPolicy |
| P3 | admin недоступна из интернета | ✗ нарушено | `1.0.0.0` → `admin:9000`, правило `admin-ingress ingress[1]` + Service `admin` (LoadBalancer) |
| P4 | api доступен только от web | ✓ доказано | — |
| P5 | admin:9000 только из `10.0.99.0/24` | ✗ нарушено | `1.0.0.0` → `admin:9000`, то же правило |

После исправления (`demo/shopdemo-fixed`) все пять политик получают ✓.

Если убрать из Service `externalTrafficPolicy: Local`, P3 и P5 станут «? не удалось проверить»: при `Cluster` Kubernetes подменяет IP клиента, и ядро честно не утверждает ни «доказано», ни «нарушено».

## API

| Метод | Вход | Выход |
| --- | --- | --- |
| `POST /api/parse` | `multipart/form-data`: `files` (YAML), `text`, `zones` · или JSON `{"text", "zones"}` | `{model, inventory, suggested_policies, warnings, errors}` |
| `GET /api/demo` | — | то же для ShopDemo + политики P1–P5 |
| `POST /api/policies/translate` | `{text, model}` | `{policy, readback}` (пересказ генерирует код, не Claude) |
| `POST /api/company/lookup` | `{"url": "https://example.com/"}` | `{name, website, source}` |
| `POST /api/specifications/extract` | `{text, model}` | `{policies: [{policy, evidence, readback}], zones: [{zone, cidr, evidence}], warnings}` |
| `POST /api/audit` | `{model, zones, policies, wait?}` | `{audit_id, status, verdicts, summary, graph, duration_ms}`; при `wait=false` или долгом аудите `202 {audit_id}` |
| `GET /api/audits` | `?limit&offset` | история аудитов |
| `GET /api/audits/{id}` | — | аудит целиком |
| `GET /api/audits/{id}/report` | — | отчёт 1, детерминированный (`202`, пока строится) |
| `GET /api/audits/{id}/analysis` | — | отчёт 2, аналитика Claude (`202`, пока Claude думает) |
| `POST /api/audits/{id}/analysis` | — | построить отчёт 2 заново (например, после добавления ключа) |
| `GET /api/audits/{id}/reports` | — | оба отчёта со статусами: `{summary, deterministic, claude, links}` (для сайта) |
| `POST /api/report` | `{audit_id}` или `{verdicts, summary, graph, model, policies}` | `{report}` |
| `GET /api/health` | — | состояние PostgreSQL, Redis, очереди и подключённых частей |

Ошибки всегда в одном формате: `{"error": {"code", "message", "details"}}`; `422` — ошибка ввода, `404` — не найдено, `502` — упала часть ядра, `503` — недоступна БД или очередь.

## Извлечение данных через Claude

Оба метода используют `ANTHROPIC_API_KEY` и `CLAUDE_MODEL`. При наличии ключа `POST /api/policies/translate` также использует Claude и по-прежнему возвращает одно правило. Без ключа этот метод использует демонстрационный переводчик.

`/api/company/lookup` загружает публичный HTML по HTTP(S) через проверенный IPv4-адрес. Каждый редирект проверяется заново. Claude выбирает название из метаданных или заголовка страницы. При недостаточных данных `name` равен `null`. Результат отражает название на сайте. Верификация юридического лица лежит за пределами метода.

`/api/specifications/extract` принимает описание системы и `model` из `/api/parse`. Например, из «До admin должны доходить только запросы из 10.0.99.0/24 на порт 9000. Администраторская зона — 10.0.99.0/24» метод предложит проверку и CIDR зоны, если `admin` однозначно определяется в модели. Цитаты и пересказ позволяют проверить предложения. После подтверждения передайте выбранные правила и обновлённые зоны в `/api/audit`.

## Архитектура

```
браузер / curl
     │ HTTP JSON
     ▼
┌──────────────┐  1. INSERT audit (queued)  ┌──────────────┐
│ api (FastAPI)│ ─────────────────────────► │ PostgreSQL   │  история аудитов
│              │  2. RPUSH audit_id         └──────────────┘
│              │ ───────────► ┌───────┐            ▲
└──────────────┘              │ Redis │            │ 4. verdicts, graph, report
       ▲  5. ответ            └───────┘            │
       │  (ждёт status=done)      │ 3. BLPOP       │
       └──────────────────────────┼────────────────┘
                                  ▼
                        ┌───────────────────┐
                        │ worker            │ audit (Z3) → отчёт 1 (код) → отчёт 2 (Claude, в фоне)
                        └───────────────────┘
```

**Почему Redis, а не Kafka.** Нам нужна очередь задач «одна задача — один воркер — подтверждение», а не журнал событий. В Redis это встроено (списки), контейнер стартует за секунду и весит ~30 МБ. Kafka требует JVM, KRaft-конфигурации, consumer groups и управления offset'ами, стартует десятки секунд и съедает гигабайт памяти, а нагрузка у нас — единицы аудитов в минуту. Для жюри, которое запускает проект одной командой, это лишние точки отказа.

**Надёжность очереди.** Источник правды — PostgreSQL: строка аудита создаётся до постановки в Redis. Воркер захватывает задачу атомарным `UPDATE ... WHERE status='queued'`, поэтому дубликаты безвредны. Раз в 30 секунд воркер переотправляет задачи, застрявшие в `queued` (например, после перезапуска Redis), и возвращает в очередь задачи, упавшие вместе с воркером (`running` дольше 5 минут); после 3 попыток задача помечается `failed` с понятной ошибкой. Масштабирование: `docker compose up -d --scale worker=3`.

## Два отчёта

После каждого аудита воркер строит два отчёта и сохраняет оба в PostgreSQL.

**Отчёт 1, детерминированный** (`GET /api/audits/{id}/report`). Собирается кодом за миллисекунды только из данных ядра: итоги, таблица вердиктов, примеры атак, через какие правила прошёл трафик, граф доступа, что не входит в аудит. Есть всегда, даже без интернета и ключа.

**Отчёт 2, аналитика Claude** (`GET /api/audits/{id}/analysis`). Claude получает вердикты, примеры атак, граф, модель сети и политики и возвращает JSON строго по схеме (structured outputs): вывод одной фразой, уровень риска, резюме для руководителя, по каждой находке сценарий атаки, причину, риск для бизнеса, исправление и исправленный YAML, общие причины, план работ по порядку и что именно доказано. Отчёт строится в фоне, поэтому долгий запрос к Claude не задерживает очередь аудитов.

**Почему отчёту 2 можно доверять.** Факты в нём не от модели:
- итоги (`summary`), вердикты и примеры атак код берёт из ядра, а не из ответа Claude;
- находки по политикам, которые доказаны или не существуют, отбрасываются, а нарушение, которое Claude пропустил, добавляется из данных ядра;
- каждый IP, CIDR, порт и «N из M» в тексте Claude сверяется с данными аудита.

Результат сверки лежит в `analysis.consistency` (`ok` и список `issues`), сайт может показать предупреждение. Статусы `analysis_status`: `pending` (Claude думает), `done`, `skipped` (не задан `ANTHROPIC_API_KEY`), `failed` (ошибка Claude API, текст в `analysis_error`). Настройки в `.env`: `CLAUDE_MODEL`, `CLAUDE_EFFORT` (по умолчанию `medium`), `CLAUDE_MAX_TOKENS`. При отказе модели сервер Anthropic сам повторяет запрос на запасной модели (`CLAUDE_FALLBACKS=default`, отключается значением `off`).

## Точки подключения частей команды

Все части подключаются в `backend/app/integration.py`, по одной строке на часть:

```python
PARSE = "app.plugins.z3_core:parse"                        # ядро: YAML -> модель
AUDIT = "app.plugins.z3_core:audit"                        # ядро: Z3-проверка политик и граф
BUILD_REPORT = "app.plugins.template_report:build_report"  # отчёт 1: детерминированный
ANALYZE = "app.plugins.claude_analysis:analyze"            # отчёт 2: аналитика Claude API
TRANSLATE = "app.plugins.mock_translate:translate"         # демо без ключа Claude
```

`app/plugins/z3_core.py` — тонкий адаптер к пакету `core_converter_infr2smt`: переводит сообщения ядра на русский и превращает его ошибки ввода в ответ 422. Запасные реализации на случай отладки: `app.plugins.builtin_parser:parse`, `app.plugins.reference_core:audit` (эталон из спецификации) и `app.plugins.mock_analysis:analyze` (отчёт 2 без Claude, для показа офлайн).

Строку можно перекрыть и без правки кода, переменной в `.env`: `PROOFAUDIT_AUDIT=app.plugins.reference_core:audit`. Функции могут быть обычными или `async`. API проверяет ответ каждой части (вердикты, ID политик) и сам пересчитывает `summary`, поэтому цифры в отчёте всегда считает код. Что сейчас подключено, видно в `GET /api/health` → `components`.

Docker собирается из папки `Breakthrough/` (`context: ..` в `docker-compose.yml`), чтобы ядро попало в образ.

## Разработка без Docker

```bash
cd backend
uv sync
docker compose -f ../docker-compose.yml -f ../docker-compose.dev.yml up -d db redis
# DATABASE_URL / REDIS_URL по умолчанию смотрят на 127.0.0.1
uv run fastapi dev app/main.py    # API с hot reload
uv run python -m app.worker       # воркер, во втором терминале
uv run pytest                     # unit-тесты API + ядра на демо, инфраструктура не нужна
cd ../.. && uv run --project proofaudit/backend python -m unittest discover -s core_converter_infr2smt/tests  # тесты ядра
uv run ruff check . && uv run mypy .
```

## Что не входит в аудит

- Загруженные манифесты совпадают с тем, что реально развёрнуто.
- В кластере установлен сетевой плагин, который применяет NetworkPolicy.
- Для LoadBalancer/NodePort сохраняется исходный IP клиента (`externalTrafficPolicy: Local`).
- Не проверяются: исходящий трафик, Ingress-контроллеры, уязвимости в самом ПО, украденные учётные данные.

## Как мы использовали Claude Code

1. **Инфраструктура вокруг ядра за один заход.** Claude Code по спецификации команды (`input-spec.md`) написал API, очередь на Redis, воркер, схему PostgreSQL, docker-compose и smoke-тест, а затем сам поднял стек в Docker и прогнал тест: вердикты ShopDemo совпали с ожидаемыми из спецификации с первого запуска. Проверяли вручную: сверили вердикты P1–P5 и рёбра графа с таблицей из спецификации.
2. **Что пришлось поправить.** Первая версия Dockerfile брала `uv` из `ghcr.io`, а `python`-образ — из Docker Hub; при сборке Docker Hub ответил `429 Too Many Requests`. Claude Code переделал установку `uv` через `pip` (меньше реестров — меньше точек отказа у жюри) и снизил требование до Python ≥ 3.12. `mypy --strict` нашёл непараметризованные `dict` и `bytes | str` из Redis — исправлено до зелёного прогона.
3. **Выбор очереди.** Kafka против Redis: Claude Code обосновал Redis (одна команда запуска, семантика очереди задач) и предложил держать источник правды в PostgreSQL, чтобы задачи не терялись при перезапуске Redis.

<!-- Айгерим: дополнить примерами по ядру Z3, отчёту и фронтенду. -->
