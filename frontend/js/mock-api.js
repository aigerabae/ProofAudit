/* Мок бэкенда для работы формы до готовности API.
   Повторяет контракты input-spec: модель (раздел 7), /api/parse и /api/policies/translate (раздел 8),
   Policy JSON (6.2), сообщения об ошибках (12). Настоящий разбор делает бэкенд — этот файл потом не нужен. */
window.PA = window.PA || {};

(function () {
  const MAX_BYTES = 2 * 1024 * 1024;
  const WORKLOAD_KINDS = ["Deployment", "StatefulSet", "DaemonSet", "Pod"];
  const KNOWN_KINDS = new Set([...WORKLOAD_KINDS, "Namespace", "Service", "NetworkPolicy"]);
  const DB_IMAGES = ["postgres", "mysql", "mariadb", "mongo", "redis"];
  const DB_PORTS = [5432, 3306, 27017, 6379];
  const DEFAULT_ZONES = { internal: ["10.0.0.0/8"], admin: ["10.0.99.0/24"] };

  const wait = (ms) => new Promise((r) => setTimeout(r, ms));

  function labelsOf(sel) {
    if (!sel) return {};
    return Object.assign({}, sel.matchLabels || {});
  }
  function matches(selector, labels) {
    return Object.entries(selector || {}).every(([k, v]) => labels[k] === v);
  }

  function loadDocs(files, errors) {
    const docs = [];
    if (typeof jsyaml === "undefined") {
      errors.push("Не загрузилась библиотека разбора YAML. Проверьте интернет и обновите страницу");
      return docs;
    }
    for (const f of files) {
      try {
        jsyaml.loadAll(f.text, (d) => {
          if (!d || typeof d !== "object") return;
          if (d.kind === "List" && Array.isArray(d.items)) d.items.forEach((it) => docs.push(it));
          else docs.push(d);
        });
      } catch (e) {
        const line = e.mark ? e.mark.line + 1 : "?";
        errors.push(`Файл ${f.name}, строка ${line}: не удалось прочитать YAML`);
      }
    }
    return docs;
  }

  function parse(files) {
    const errors = [], warnings = [], info = [];
    const total = files.reduce((s, f) => s + f.text.length, 0);
    if (total > MAX_BYTES) {
      return { errors: ["Слишком большой набор файлов (больше 2 МБ)"], warnings, info, inventory: [], suggested_policies: [], model: null };
    }
    const docs = loadDocs(files, errors);
    const model = { namespaces: [], workloads: [], services: [], networkPolicies: [], zones: DEFAULT_ZONES, warnings: [] };
    const flags = { egress: false, unsupported: false };

    for (const d of docs) {
      const kind = d.kind, md = d.metadata || {}, spec = d.spec || {};
      const ns = md.namespace || "default";
      if (kind === "Secret") { warnings.push(`Секреты мы не используем и не сохраняем — ${md.name || "Secret"} пропущен`); continue; }
      if (!KNOWN_KINDS.has(kind)) { info.push(`Пропущено (не анализируется): ${kind || "без kind"} ${md.name || ""}`.trim()); continue; }

      if (kind === "Namespace") {
        model.namespaces.push({ name: md.name, labels: md.labels || {} });
      } else if (WORKLOAD_KINDS.includes(kind)) {
        const podSpec = kind === "Pod" ? spec : (spec.template && spec.template.spec) || {};
        const labels = kind === "Pod" ? md.labels || {} : (spec.template && spec.template.metadata && spec.template.metadata.labels) || {};
        const containers = podSpec.containers || [];
        const ports = [];
        containers.forEach((c) => (c.ports || []).forEach((p) => p.containerPort && ports.push(p.containerPort)));
        model.workloads.push({
          id: `${ns}/${md.name}`, namespace: ns, name: md.name, kind, labels, ports,
          image: (containers[0] && containers[0].image) || "",
        });
      } else if (kind === "Service") {
        const ports = (spec.ports || []).map((p) => {
          if (typeof p.targetPort === "string") flags.unsupported = true;
          return { port: p.port, targetPort: p.targetPort != null ? p.targetPort : p.port, nodePort: p.nodePort };
        });
        model.services.push({ name: md.name, namespace: ns, type: spec.type || "ClusterIP", selector: spec.selector || {}, ports });
      } else if (kind === "NetworkPolicy") {
        const ps = spec.podSelector || {};
        if (ps.matchExpressions) flags.unsupported = true;
        const policyTypes = spec.policyTypes || ["Ingress"];
        if (policyTypes.includes("Egress") || spec.egress) flags.egress = true;
        const ingress = (spec.ingress || []).map((rule) => ({
          from: (rule.from || []).map((peer) => {
            if ((peer.podSelector && peer.podSelector.matchExpressions) || (peer.namespaceSelector && peer.namespaceSelector.matchExpressions)) flags.unsupported = true;
            if (peer.ipBlock) return { cidr: peer.ipBlock.cidr, except: peer.ipBlock.except || [] };
            const out = {};
            if (peer.podSelector) out.podSelector = labelsOf(peer.podSelector);
            if (peer.namespaceSelector) out.namespaceSelector = labelsOf(peer.namespaceSelector);
            return out;
          }),
          ports: (rule.ports || []).map((p) => {
            if (typeof p.port === "string") flags.unsupported = true;
            if (p.protocol && p.protocol !== "TCP") warnings.push(`Политика ${md.name}: протокол ${p.protocol} не проверяется, учитываем только TCP`);
            return p.port;
          }),
        }));
        model.networkPolicies.push({ name: md.name, namespace: ns, podSelector: labelsOf(ps), policyTypes, ingress });
      }
    }

    if (flags.unsupported) warnings.push("Часть правил не поддерживается (matchExpressions или именованные порты) — связанные проверки будут помечены «не удалось проверить»");
    if (flags.egress) warnings.push("Исходящий трафик (egress) не проверяется");

    if (!errors.length && !model.workloads.length) errors.push("Не нашли ни одного сервиса. Загрузите файлы с Deployment или Pod");
    if (!errors.length && model.workloads.length && !model.networkPolicies.length) {
      warnings.push("Сетевых политик нет: в Kubernetes это значит, что всё открыто для всех. Скорее всего, аудит найдёт проблемы");
    }

    const inventory = model.workloads.map((w) => {
      const exposedBy = model.services.filter((s) => s.namespace === w.namespace && (s.type === "LoadBalancer" || s.type === "NodePort") && Object.keys(s.selector).length && matches(s.selector, w.labels));
      const hasPolicy = model.networkPolicies.some((p) => p.namespace === w.namespace && p.policyTypes.includes("Ingress") && matches(p.podSelector, w.labels));
      return { id: w.id, ports: w.ports, exposed: exposedBy.length > 0, has_policy: hasPolicy, guess: guessType(w, exposedBy.length > 0) };
    });

    model.warnings = warnings.slice();
    return { model, inventory, suggested_policies: errors.length ? [] : suggest(model, inventory), warnings, info, errors };
  }

  function guessType(w, exposed) {
    const img = (w.image || "").toLowerCase();
    if (DB_IMAGES.some((d) => img.includes(d)) || w.ports.some((p) => DB_PORTS.includes(p))) return "database";
    if (/admin/i.test(w.name)) return "admin";
    if (exposed) return "web";
    return "service";
  }

  /* Предвыбор шаблонов (input-spec 6.1). Формат suggested_policies в спеке не зафиксирован —
     здесь это массив Policy JSON (6.2). Для ShopDemo даёт ровно P1–P5 из раздела 14. */
  function suggest(model, inventory) {
    const byId = Object.fromEntries(model.workloads.map((w) => [w.id, w]));
    const target = (w) => ({ namespace: w.namespace, podSelector: { ...w.labels } });
    const groups = { dbNet: [], dbOnly: [], adminNet: [], internalOnly: [], adminOnly: [] };

    for (const item of inventory) {
      const w = byId[item.id];
      if (item.guess === "database") {
        groups.dbNet.push({ kind: "not_reachable_from_internet", target: target(w), port: null, text: `${w.name} недоступна из интернета` });
        const backends = model.workloads.filter((o) => o.namespace === w.namespace && /^(api|backend|server)/i.test(o.name));
        if (backends.length) {
          groups.dbOnly.push({
            kind: "only_reachable_from", target: target(w), port: null,
            allowed_sources: backends.map((b) => ({ namespace: b.namespace, podSelector: { ...b.labels } })),
            text: `${w.name} доступна только от ${backends.map((b) => b.name).join(", ")}`,
          });
        }
      } else if (item.guess === "admin") {
        groups.adminNet.push({ kind: "not_reachable_from_internet", target: target(w), port: null, text: `${w.name} недоступна из интернета` });
        const port = w.ports[0] != null ? w.ports[0] : null;
        groups.adminOnly.push({
          kind: "only_reachable_from", target: target(w), port,
          allowed_sources: model.zones.admin.map((c) => ({ cidr: c })),
          text: `${w.name}${port != null ? ":" + port : ""} только из ${model.zones.admin.join(", ")}`,
        });
      } else if (!item.exposed) {
        const pol = model.networkPolicies.find((p) => p.namespace === w.namespace && matches(p.podSelector, w.labels));
        const peers = pol ? pol.ingress.flatMap((r) => r.from).filter((f) => f.podSelector && Object.keys(f.podSelector).length) : [];
        if (peers.length) {
          const names = peers.map((f) => model.workloads.find((o) => o.namespace === w.namespace && matches(f.podSelector, o.labels))).filter(Boolean).map((o) => o.name);
          groups.internalOnly.push({
            kind: "only_reachable_from", target: target(w), port: null,
            allowed_sources: peers.map((f) => ({ namespace: w.namespace, podSelector: f.podSelector })),
            text: `${w.name} доступен только от ${names.join(", ") || PA.selectorText(peers[0].podSelector)}`,
          });
        }
      }
    }
    const list = [...groups.dbNet, ...groups.dbOnly, ...groups.adminNet, ...groups.internalOnly, ...groups.adminOnly];
    return list.map((p, i) => ({ id: `P${i + 1}`, origin: "template", ...p }));
  }

  /* Мок перевода своей политики. В бою это Claude → Policy JSON (6.3); здесь — простые правила по ключевым словам. */
  function translate(text, model, zones) {
    const t = text.toLowerCase();
    const synonyms = { database: /баз|бд|database|db\b|postgres/, admin: /админ|admin/, web: /веб|сайт|web|фронт/ };
    const mentioned = [];
    for (const w of model.workloads) {
      const g = guessType(w, /web|front|site/i.test(w.name));
      const idx = Math.min(...[t.indexOf(w.name.toLowerCase()), (synonyms[g] && t.search(synonyms[g])) ?? -1].filter((i) => i >= 0).concat([Infinity]));
      if (idx !== Infinity) mentioned.push({ w, idx });
    }
    mentioned.sort((a, b) => a.idx - b.idx);
    const uniq = mentioned.filter((m, i) => mentioned.findIndex((x) => x.w.id === m.w.id) === i);
    if (!uniq.length) return { error: "Не удалось понять правило: не нашли такой сервис. Переформулируйте, например «Админка доступна только из офиса»" };
    const w = uniq[0].w;
    const portMatch = t.match(/порт\w*\s*(\d{1,5})|:(\d{1,5})/);
    const port = portMatch ? Number(portMatch[1] || portMatch[2]) : null;
    const target = { namespace: w.namespace, podSelector: { ...w.labels } };

    let policy;
    if (/интернет|извне|снаружи|публичн/.test(t) && /не\s*доступ|недоступ|нельзя|закрыт|не должн/.test(t)) {
      policy = { kind: "not_reachable_from_internet", target, port };
    } else if (/только/.test(t)) {
      let sources = [];
      if (/офис|vpn|впн|администратор|админск\w* подсет/.test(t)) sources = (zones.admin || []).map((c) => ({ cidr: c }));
      else sources = uniq.slice(1).map((m) => ({ namespace: m.w.namespace, podSelector: { ...m.w.labels } }));
      const cidrs = text.match(/\d{1,3}(?:\.\d{1,3}){3}\/\d{1,2}/g);
      if (cidrs) sources = sources.concat(cidrs.map((c) => ({ cidr: c })));
      if (!sources.length) return { error: "Не удалось понять, от кого разрешён доступ. Назовите сервис или подсеть" };
      policy = { kind: "only_reachable_from", target, allowed_sources: sources, port };
    } else {
      return { error: "Не удалось понять правило, переформулируйте. Примеры: «База недоступна из интернета», «Админка доступна только из офиса»" };
    }
    policy.origin = "custom";
    policy.text = text.trim();
    return { policy, readback: PA.readback(policy) };
  }

  PA.mockApi = {
    async parse(files) { await wait(350); return parse(files); },
    async demo() { await wait(250); return parse([{ name: PA.DEMO_FILE_NAME, text: PA.DEMO_YAML }]); },
    async translate(text, model, zones) { await wait(600); return translate(text, model, zones); },
  };
})();
