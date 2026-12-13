/* Пересказ политики генерирует КОД из Policy JSON (input-spec 6.3, п. 4), а не Claude.
   Так человек подтверждает ровно то, что пойдёт в Z3. */
window.PA = window.PA || {};

PA.selectorText = function (sel) {
  const pairs = Object.entries(sel || {});
  if (!pairs.length) return "все поды";
  return "поды " + pairs.map(([k, v]) => `${k}=${v}`).join(", ");
};

PA.sourceText = function (src) {
  if (src.cidr) return `адреса ${src.cidr}`;
  const ns = src.namespace ? ` в ${src.namespace}` : "";
  return PA.selectorText(src.podSelector) + ns;
};

PA.readback = function (p) {
  const target = `${PA.selectorText(p.target && p.target.podSelector)} в ${(p.target && p.target.namespace) || "default"}`;
  const port = p.port == null ? "на любой порт" : `на порт ${p.port}`;
  if (p.kind === "not_reachable_from_internet") {
    return `Проверим: до (${target}) нельзя достучаться ни с одного адреса интернета, ${port}.`;
  }
  if (p.kind === "only_reachable_from") {
    const srcs = (p.allowed_sources || []).map(PA.sourceText).join(" или ");
    return `Проверим: до (${target}) можно достучаться только от: ${srcs || "—"}, ${port}.`;
  }
  if (p.kind === "all_pods_isolated") {
    return `Проверим: в namespace ${p.namespace} у каждого пода есть сетевая политика.`;
  }
  return `Неизвестный тип проверки: ${p.kind}`;
};

PA.KIND_LABEL = {
  not_reachable_from_internet: "закрыт от интернета",
  only_reachable_from: "доступ только от…",
  all_pods_isolated: "все поды изолированы",
};
