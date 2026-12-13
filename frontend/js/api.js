/* Слой API. Режим:
   - mock (по умолчанию): всё считается в браузере через mock-api.js;
   - live: настоящие эндпоинты из input-spec, раздел 8. Включается ?api=live в адресе
     или window.PA_API_MODE = "live" до подключения этого файла.
   Когда бэкенд Никиты Березы готов, достаточно открыть страницу с ?api=live. */
window.PA = window.PA || {};

(function () {
  const params = new URLSearchParams(location.search);
  // страницу раздаёт бэкенд (http) → live; открыли файлом → mock. Перекрывается ?api=mock|live
  const mode = params.get("api") || window.PA_API_MODE || (location.protocol === "file:" ? "mock" : "live");
  const base = window.PA_API_BASE || "";
  // ошибки API: {"error": {"code", "message", "details"}}
  const errText = (body, status) => (body.error && body.error.message) || body.detail || `Сервер ответил ${status}`;

  async function call(path, opts) {
    const res = await fetch(base + path, opts);
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(errText(body, res.status));
    return body;
  }
  const json = (data) => ({ method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(data) });

  PA.api = {
    mode,
    /** files: [{name, text, file?}] → {model, inventory, suggested_policies, warnings, errors} */
    parse(files) {
      if (mode !== "live") return PA.mockApi.parse(files);
      const fd = new FormData();
      files.forEach((f) => (f.file ? fd.append("files", f.file, f.name) : fd.append("text", f.text)));
      return call("/api/parse", { method: "POST", body: fd });
    },
    demo() {
      return mode === "live" ? call("/api/demo") : PA.mockApi.demo();
    },
    /** → {policy, readback} или {error} */
    /** POST /api/audit {model, zones, policies} → {audit_id, …} */
    audit(payload) {
      return mode === "live" ? call("/api/audit", json(payload)) : PA.mockReports.audit(payload);
    },
    /** GET /api/audits/{id}/reports → {http: 200|202, body: ReportsResponse}. 202 — ещё строится. */
    async reports(id) {
      if (mode !== "live") return PA.mockReports.reports(id);
      const res = await fetch(`${base}/api/audits/${encodeURIComponent(id)}/reports`);
      const body = await res.json().catch(() => ({}));
      if (res.status !== 200 && res.status !== 202) throw new Error(errText(body, res.status));
      return { http: res.status, body };
    },
    /** POST /api/audits/{id}/analysis — повторить аналитику Claude (ответ до минуты) */
    retryAnalysis(id) {
      return mode === "live" ? call(`/api/audits/${encodeURIComponent(id)}/analysis`, { method: "POST" }) : PA.mockReports.retryAnalysis(id);
    },
    translate(text, model, zones) {
      return mode === "live" ? call("/api/policies/translate", json({ text, model: { ...model, zones } })) : PA.mockApi.translate(text, model, zones);
    },
  };
})();
