import { useEffect, useState } from "react";
import { Activity, Eye, HeartPulse, RefreshCw, ScrollText, ShieldAlert, UserCog, UserPlus } from "lucide-react";
import { api } from "../lib/api";
import { useAction, useLab } from "../lib/store";
import { fmtDateTime } from "../lib/format";
import type { User } from "../lib/types";
import { Badge, Dot, PageHeader, Panel, SevBadge, Spinner, TeamBadge, Toggle, cx } from "../components/ui";
import { RoundControl } from "./Dashboard";

function Health() {
  const [h, setH] = useState<any>(null);
  const [loading, setLoading] = useState(false);
  const load = () => { setLoading(true); api("/api/admin/health").then(setH).catch(() => {}).finally(() => setLoading(false)); };
  useEffect(() => { load(); }, []);
  const c = h?.components;
  const Row = ({ name, ok, detail }: { name: string; ok: boolean | null; detail: string }) => (
    <div className="flex items-center justify-between border-b border-ink-800 py-2 text-sm">
      <span className="flex items-center gap-2"><Dot tone={ok === null ? "gray" : ok ? "green" : "red"} pulse={!!ok} />{name}</span>
      <span className="max-w-[60%] truncate text-right font-mono text-xs text-ink-300" title={detail}>{detail}</span>
    </div>
  );
  return (
    <Panel title="Состояние компонентов" icon={<HeartPulse className="h-4 w-4" />} right={<button className="btn-ghost !py-1 text-xs" onClick={load}>{loading ? <Spinner /> : <RefreshCw className="h-3.5 w-3.5" />} Проверить снова</button>}>
      {c ? (<>
        <Row name="API" ok detail="FastAPI · отвечает" />
        <Row name="База данных" ok={c.database.ok} detail={c.database.ok ? `${c.database.driver} · ${c.database.latency_ms} ms` : c.database.error} />
        <Row name="WebSocket-хаб" ok detail={`подключений: ${c.websocket.clients}`} />
        {Object.entries(c.lab_nodes).map(([n, v]: any) => <Row key={n} name={`Узел ${n}`} ok={v.online} detail={v.online ? `${v.latency_ms} мс · игра ${v.round ?? "нет"}${v.received != null ? ` · получено событий: ${v.received}` : ""}` : v.error ?? "не в сети"} />)}
        <Row name="Сканер nmap" ok={c.nmap.ok ? true : null} detail={c.nmap.ok ? c.nmap.path : "не установлен (используется встроенный сканер)"} />
        <Row name="OWASP ZAP" ok={c.zap.status === "online" ? true : c.zap.enabled ? false : null} detail={c.zap.status} />
        <Row name="Отправка в Wazuh" ok={c.wazuh.enabled ? true : null} detail={c.wazuh.status} />
        <div className="mt-2 text-xs text-ink-400">Режим лаборатории: <b className="text-ink-200">{c.lab_mode}</b></div>
      </>) : <Spinner />}
    </Panel>
  );
}

function Users() {
  const { run } = useAction();
  const [users, setUsers] = useState<User[]>([]);
  const [nu, setNu] = useState({ username: "", display_name: "", password: "", role: "red" });
  const load = () => api<User[]>("/api/admin/users").then(setUsers).catch(() => {});
  useEffect(() => { load(); }, []);
  return (
    <Panel title="Учётные записи" icon={<UserCog className="h-4 w-4" />} bodyClass="p-0">
      <table className="tbl"><thead><tr><th>Пользователь</th><th>Роль</th><th>Уровень</th><th>Рейтинг</th><th>Активен</th><th>В сети</th><th /></tr></thead><tbody>
        {users.map((u) => (
          <tr key={u.id}>
            <td><div className="text-white">{u.display_name}</div><div className="font-mono text-xs text-ink-400">@{u.username}</div></td>
            <td><select className="input !w-auto !py-1 text-xs" value={u.role} onChange={(e) => run("role", () => api(`/api/admin/users/${u.id}`, { method: "PATCH", body: { role: e.target.value } }), "Роль изменена").then(load)}>{["red", "blue", "teacher", "admin"].map((r) => <option key={r} value={r}>{ROLE_RU[r]}</option>)}</select></td>
            <td className="font-mono">{u.level}</td><td className="font-mono">{u.rating}</td>
            <td><Toggle checked={u.is_active} onChange={(v) => run("act", () => api(`/api/admin/users/${u.id}`, { method: "PATCH", body: { is_active: v } }), v ? "Включён" : "Отключён").then(load)} /></td>
            <td><Dot tone={u.online ? "green" : "gray"} pulse={u.online} /></td>
            <td className="text-right"><button className="btn-ghost !py-1 text-xs" onClick={() => { const p = prompt(`Новый пароль для ${u.username} (от 10 символов, большие и маленькие буквы и цифра):`); if (p) run("pw", () => api(`/api/admin/users/${u.id}`, { method: "PATCH", body: { password: p } }), "Пароль сброшен"); }}>Сбросить пароль</button></td>
          </tr>))}
      </tbody></table>
      <div className="grid gap-2 border-t border-ink-700 p-4 md:grid-cols-5">
        <input className="input" placeholder="логин" value={nu.username} onChange={(e) => setNu({ ...nu, username: e.target.value })} />
        <input className="input" placeholder="отображаемое имя" value={nu.display_name} onChange={(e) => setNu({ ...nu, display_name: e.target.value })} />
        <input className="input" type="password" placeholder="пароль" value={nu.password} onChange={(e) => setNu({ ...nu, password: e.target.value })} />
        <select className="input" value={nu.role} onChange={(e) => setNu({ ...nu, role: e.target.value })}>{["red", "blue", "teacher", "admin"].map((r) => <option key={r} value={r}>{ROLE_RU[r]}</option>)}</select>
        <button className="btn-primary" onClick={() => run("new", () => api("/api/admin/users", { body: nu }), "Учётная запись создана").then((r) => { if (r) { setNu({ username: "", display_name: "", password: "", role: "red" }); load(); } })}><UserPlus className="h-4 w-4" /> Создать</button>
      </div>
    </Panel>
  );
}

function Audit() {
  const [rows, setRows] = useState<any[]>([]);
  const load = () => api("/api/admin/audit?limit=400").then(setRows).catch(() => {});
  useEffect(() => { load(); const iv = window.setInterval(load, 10000); return () => window.clearInterval(iv); }, []);
  return (
    <Panel title="Журнал аудита" icon={<ScrollText className="h-4 w-4" />} bodyClass="p-0 max-h-[560px] overflow-y-auto">
      <table className="tbl"><thead><tr><th>Время</th><th>Пользователь</th><th>Действие</th><th>IP</th><th>Итог</th><th>Подробности</th></tr></thead><tbody>
        {rows.map((a) => <tr key={a.id}><td className="whitespace-nowrap font-mono text-xs">{fmtDateTime(a.ts)}</td><td className="font-mono text-xs">{a.username || "—"}</td><td className="font-mono text-xs text-ink-100">{a.action}</td><td className="font-mono text-xs">{a.ip}</td>
          <td><Badge tone={a.success ? "green" : "red"}>{a.success ? "успешно" : "отказ"}</Badge></td><td className="max-w-[320px] truncate font-mono text-[11px] text-ink-400" title={JSON.stringify(a.details)}>{JSON.stringify(a.details)}</td></tr>)}
      </tbody></table>
    </Panel>
  );
}

const ROLE_RU: Record<string, string> = { red: "Red (атака)", blue: "Blue (защита)", teacher: "Учитель", admin: "Администратор" };

export default function Admin() {
  const { lab, refresh } = useLab();
  const { run } = useAction();
  const [tab, setTab] = useState<"overview" | "users" | "audit">("overview");
  return (
    <div className="space-y-5">
      <PageHeader title="Администрирование" subtitle="Учётные записи, управление игрой, лабораторией, состояние компонентов и журнал аудита." icon={<ShieldAlert className="h-5 w-5" />} accent="cyan" right={<RoundControl />} />
      <div className="flex gap-1">{(["overview", "users", "audit"] as const).map((t) => <button key={t} onClick={() => setTab(t)} className={cx("rounded-lg px-4 py-2 text-sm", tab === t ? "bg-ink-700 text-white" : "text-ink-300 hover:bg-ink-800")}>{({ overview: "Обзор", users: "Пользователи", audit: "Аудит" } as Record<string, string>)[t]}</button>)}</div>
      {tab === "overview" && (
        <div className="grid gap-5 xl:grid-cols-2">
          <Health />
          <div className="space-y-5">
            <Panel title="Управление лабораторией" icon={<Activity className="h-4 w-4" />}>
              <div className="flex items-center justify-between rounded-lg border border-ink-700 p-3">
                <div><div className="text-sm text-white">«Туман войны»</div><div className="text-xs text-ink-400">Если включён, каждая команда видит только свои действия; Blue видит атаки через алерты IDS.</div></div>
                <Toggle checked={!!lab?.fog_of_war} onChange={(v) => run("fog", () => api("/api/admin/settings", { method: "PUT", body: { fog_of_war: v } }), `«Туман войны» ${v ? "включён" : "выключен"}`).then(refresh)} />
              </div>
              <button className="btn-ghost mt-3" onClick={() => run("push", () => api("/api/admin/lab/push", { method: "POST" }), (r: any) => `Конфигурация отправлена: ${Object.entries(r).map(([k, v]) => `${k}=${v ? "ок" : "ОШИБКА"}`).join(", ")}`)}><RefreshCw className="h-4 w-4" /> Отправить конфигурацию узлам заново</button>
            </Panel>
            <Panel title="Сценарий (видит только администратор)" icon={<Eye className="h-4 w-4" />} bodyClass="p-0 max-h-[440px] overflow-y-auto">
              {lab?.vulns.length ? (
                <table className="tbl"><thead><tr><th>Проблема</th><th>Статус</th><th>Флаг</th></tr></thead><tbody>
                  {lab.vulns.map((v) => <tr key={v.key}><td><div className="flex items-center gap-2"><SevBadge sev={v.severity} /><span className="font-mono text-xs text-ink-300">{v.node}</span></div><div className="text-sm">{v.title}</div></td>
                    <td className="space-x-1">{v.captured && <TeamBadge team="red" />}{v.remediated && <Badge tone="green">исправлено</Badge>}{v.blue_found && !v.remediated && <Badge tone="blue">найдено защитой</Badge>}{v.observed && <Badge tone="amber">замечено</Badge>}</td>
                    <td className="font-mono text-[11px] text-ink-300">{v.flag}</td></tr>)}
                </tbody></table>) : <div className="p-4 text-sm text-ink-400">Игра не идёт.</div>}
            </Panel>
          </div>
        </div>
      )}
      {tab === "users" && <Users />}
      {tab === "audit" && <Audit />}
    </div>
  );
}
