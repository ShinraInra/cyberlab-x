const TOKEN_KEY = "cyberlabx.token";

export function getToken(): string | null {
  try { return localStorage.getItem(TOKEN_KEY); } catch { return null; }
}
export function setToken(t: string | null) {
  try { t ? localStorage.setItem(TOKEN_KEY, t) : localStorage.removeItem(TOKEN_KEY); } catch { /* storage unavailable */ }
}

export class ApiError extends Error {
  constructor(public status: number, message: string) { super(message); }
}

let onUnauthorized: () => void = () => {};
export function setUnauthorizedHandler(fn: () => void) { onUnauthorized = fn; }

export async function api<T = any>(path: string, opts: { method?: string; body?: unknown } = {}): Promise<T> {
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  const token = getToken();
  if (token) headers.Authorization = `Bearer ${token}`;
  let res: Response;
  try {
    res = await fetch(path, { method: opts.method ?? (opts.body !== undefined ? "POST" : "GET"), headers,
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined });
  } catch {
    throw new ApiError(0, "Сервер недоступен — проверьте, что сервер CYBERLAB X запущен и вы в той же сети.");
  }
  if (res.status === 401 && token) onUnauthorized();
  const ct = res.headers.get("content-type") ?? "";
  const data = ct.includes("json") ? await res.json().catch(() => null) : await res.text();
  if (!res.ok) {
    let msg = `HTTP ${res.status}`;
    if (data && typeof data === "object" && "detail" in data) {
      const d = (data as any).detail;
      msg = typeof d === "string" ? d : Array.isArray(d) ? d.map((x: any) => `${FIELD_RU[x.loc?.slice(-1)[0]] ?? x.loc?.slice(-1)[0] ?? ""}: ${validationRu(x)}`).join("; ") : msg;
    }
    throw new ApiError(res.status, msg);
  }
  return data as T;
}

export async function download(path: string, filename: string) {
  const res = await fetch(path, { headers: { Authorization: `Bearer ${getToken()}` } });
  if (!res.ok) throw new ApiError(res.status, "download failed");
  const blob = await res.blob();
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  URL.revokeObjectURL(a.href);
}

const FIELD_RU: Record<string, string> = {
  username: "логин", password: "пароль", display_name: "имя", new_password: "новый пароль", old_password: "текущий пароль",
  role: "роль", title: "название", name: "название", code: "код", flag: "флаг", evidence: "доказательство", path: "путь",
  minutes: "длительность", difficulty: "сложность", question: "вопрос", text: "текст", notes: "заметки",
};
function validationRu(x: { type?: string; msg?: string; ctx?: Record<string, unknown> }): string {
  const c = x.ctx ?? {};
  switch (x.type) {
    case "string_pattern_mismatch": return "недопустимые символы или формат";
    case "string_too_short": return `слишком коротко (минимум ${c.min_length} симв.)`;
    case "string_too_long": return `слишком длинно (максимум ${c.max_length} симв.)`;
    case "missing": return "обязательное поле";
    case "greater_than_equal": return `должно быть не меньше ${c.ge}`;
    case "less_than_equal": return `должно быть не больше ${c.le}`;
    case "int_parsing": return "нужно целое число";
    default: return x.msg ?? "неверное значение";
  }
}
