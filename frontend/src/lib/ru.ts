/** Shared Russian labels for values that come from the backend as machine keys. */
export const SEV_RU: Record<string, string> = { critical: "критично", high: "высокая", medium: "средняя", low: "низкая", info: "инфо" };
export const ALERT_STATUS_RU: Record<string, string> = { new: "новый", ack: "принят", resolved: "решён", all: "все" };
export const INCIDENT_STATUS_RU: Record<string, string> = { open: "открыт", contained: "локализован", closed: "закрыт" };
export const CATEGORY_RU: Record<string, string> = {
  sqli: "SQL-инъекция", xss: "XSS", authz: "авторизация (IDOR)", "secret-leak": "утечка секретов", outdated: "устаревшее ПО",
  "weak-auth": "слабая аутентификация", exposure: "открытый сервис", permissions: "права доступа",
};
export const ru = (map: Record<string, string>, k: string | null | undefined) => (k ? map[k] ?? k : "");
export const EVENT_KIND_RU: Record<string, string> = {
  discovery: "обнаружение", scan: "сканирование", web_test: "веб-запрос", auth_test: "проверка пароля", config_analysis: "анализ конфигурации",
  finding: "находка", compromise: "взлом", audit: "аудит", identify: "найдена проблема", remediation: "исправление", firewall: "межсетевой экран",
  service: "служба", detection_rule: "правило IDS", waf: "WAF", containment: "блокировка", ids_alert: "алерт IDS", round: "игра",
  node_status: "узел", config_change: "изменение конфигурации", evidence: "доказательство", mission: "миссия", incident: "инцидент", alert_triage: "разбор алерта",
};
export const kindRu = (tag: string) => tag.startsWith("detected:") ? `обнаружено: ${tag.slice(9)}` : EVENT_KIND_RU[tag] ?? tag;
