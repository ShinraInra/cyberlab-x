import { useEffect, useMemo, useState } from "react";
import { Bar, BarChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Ban, Check, CheckCheck, FilePlus2, Radar, Siren } from "lucide-react";
import { api } from "../lib/api";
import { useAction, useLab, useStream } from "../lib/store";
import { ago, fmtTime } from "../lib/format";
import type { Alert } from "../lib/types";
import { Badge, Empty, PageHeader, Panel, SevBadge, Toggle, cx } from "../components/ui";
import { chartTooltip } from "./Dashboard";
import { ALERT_STATUS_RU, SEV_RU, ru } from "../lib/ru";

const SEV_COLOR: Record<string, string> = { critical: "#ff3b5c", high: "#fb923c", medium: "#ffb020", low: "#22d3ee", info: "#7d8da3" };

export function useAlerts() {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const load = () => api<Alert[]>("/api/blue/alerts?limit=300").then(setAlerts).catch(() => {});
  useEffect(() => { load(); }, []);
  useStream("alert", (m) => setAlerts((a) => [m.alert, ...a]));
  useStream("alert_update", (m) => setAlerts((a) => a.map((x) => (x.id === m.alert.id ? m.alert : x))));
  useStream("round", load);
  return { alerts, reload: load };
}

export function AlertTable({ alerts, compact, selected, onSelect }: { alerts: Alert[]; compact?: boolean; selected?: number[]; onSelect?: (ids: number[]) => void }) {
  const { user } = useLab();
  const { run } = useAction();
  if (!alerts.length) return <Empty icon={<Siren className="h-6 w-6" />}>Алертов нет. Тихо… даже слишком?</Empty>;
  const canAct = user?.role === "blue";
  return (
    <table className="tbl">
      <thead><tr>{onSelect && <th />}<th>Время</th><th>Важн.</th>{!compact && <th>Правило</th>}{!compact && <th>Узел</th>}<th>Алерт</th>{!compact && <th>Кол-во</th>}<th>Статус</th><th /></tr></thead>
      <tbody>
        {alerts.map((a) => (
          <tr key={a.id} className={cx(a.status === "new" && "bg-threat/[0.03]")}>
            {onSelect && <td><input type="checkbox" className="accent-neon" checked={selected?.includes(a.id)} onChange={(e) => onSelect(e.target.checked ? [...(selected ?? []), a.id] : (selected ?? []).filter((x) => x !== a.id))} /></td>}
            <td className="whitespace-nowrap font-mono text-xs text-ink-300" title={a.ts}>{compact ? ago(a.ts) : fmtTime(a.ts)}</td>
            <td><SevBadge sev={a.severity} /></td>
            {!compact && <td className="font-mono text-xs text-ink-300">{a.rule}</td>}
            {!compact && <td className="whitespace-nowrap font-mono text-xs">{a.node}</td>}
            <td className="min-w-[220px] text-ink-100">{a.title}{compact && <div className="font-mono text-[10px] text-ink-400">{a.rule} · {a.node}</div>}{!compact && a.details?.query && <div className="mt-0.5 break-all font-mono text-[11px] text-amber">{a.details.query}</div>}</td>
            {!compact && <td className="font-mono text-xs">{a.details?.count ?? 1}</td>}
            <td><Badge tone={a.status === "new" ? "red" : a.status === "ack" ? "amber" : "green"}>{ru(ALERT_STATUS_RU, a.status)}</Badge></td>
            <td className="whitespace-nowrap text-right">
              {canAct && a.status === "new" && <button className="btn-ghost !px-2 !py-1 text-xs" title="Принять (взять в работу)" onClick={() => run("ack", () => api(`/api/blue/alerts/${a.id}/ack`, { body: { status: "ack" } }), (r: any) => `Алерт #${a.id} принят (+${r.points})`)}><Check className="h-3.5 w-3.5" /></button>}
              {canAct && a.status === "ack" && <button className="btn-ghost !px-2 !py-1 text-xs" title="Отметить решённым" onClick={() => run("res", () => api(`/api/blue/alerts/${a.id}/ack`, { body: { status: "resolved" } }), "Решено")}><CheckCheck className="h-3.5 w-3.5" /></button>}
              {canAct && !compact && a.round_id && <button className="btn-ghost ml-1 !px-2 !py-1 text-xs text-threat" title="Локализовать: заблокировать источник атаки на 45 с" onClick={() => run("block", () => api("/api/blue/block", { body: { alert_id: a.id } }), "Источник атаки заблокирован на fw-01 на 45 с")}><Ban className="h-3.5 w-3.5" /></button>}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export default function Soc() {
  const { lab, user } = useLab();
  const { run } = useAction();
  const { alerts } = useAlerts();
  const [filter, setFilter] = useState("all");
  const [sel, setSel] = useState<number[]>([]);
  const [inc, setInc] = useState({ title: "", severity: "high", notes: "" });
  const shown = alerts.filter((a) => filter === "all" || a.status === filter || a.severity === filter);
  const bySev = useMemo(() => Object.entries(alerts.reduce((m, a) => ({ ...m, [a.severity]: (m[a.severity] ?? 0) + 1 }), {} as Record<string, number>)).map(([name, value]) => ({ name: ru(SEV_RU, name), key: name, value })), [alerts]);
  const byRule = useMemo(() => Object.entries(alerts.reduce((m, a) => ({ ...m, [a.rule]: (m[a.rule] ?? 0) + 1 }), {} as Record<string, number>)).map(([rule, n]) => ({ rule, n })), [alerts]);

  return (
    <div className="space-y-5">
      <PageHeader title="SOC-центр" subtitle="Алерты IDS по реальной телеметрии лаборатории (узлы → сборщик mon-01 → движок обнаружения). Настраивайте правила, разбирайте алерты, блокируйте атаки, открывайте инциденты."
        icon={<Siren className="h-5 w-5" />} accent="azure" />
      <div className="grid gap-5 xl:grid-cols-3">
        <Panel title="Алерты по важности"><div className="h-52"><ResponsiveContainer><PieChart><Pie data={bySev} dataKey="value" nameKey="name" innerRadius={50} outerRadius={80} paddingAngle={3}>{bySev.map((s) => <Cell key={s.key} fill={SEV_COLOR[s.key]} />)}</Pie><Tooltip {...chartTooltip} /></PieChart></ResponsiveContainer></div></Panel>
        <Panel title="Алерты по правилам" className="xl:col-span-2"><div className="h-52"><ResponsiveContainer><BarChart data={byRule}><CartesianGrid stroke="#1e2835" strokeDasharray="3 3" /><XAxis dataKey="rule" stroke="#4b5b70" fontSize={10} /><YAxis stroke="#4b5b70" fontSize={11} allowDecimals={false} /><Tooltip {...chartTooltip} /><Bar dataKey="n" fill="#3b8cff" radius={[4, 4, 0, 0]} /></BarChart></ResponsiveContainer></div></Panel>
      </div>
      <div className="grid gap-5 xl:grid-cols-[1fr_360px]">
        <Panel title="Очередь алертов" icon={<Siren className="h-4 w-4" />} bodyClass="p-0 max-h-[640px] overflow-y-auto"
          right={<select className="input !w-auto !py-1 text-xs" value={filter} onChange={(e) => setFilter(e.target.value)}>{["all", "new", "ack", "resolved", "critical", "high", "medium"].map((f) => <option key={f} value={f}>{ALERT_STATUS_RU[f] ?? SEV_RU[f] ?? f}</option>)}</select>}>
          <AlertTable alerts={shown} selected={sel} onSelect={setSel} />
        </Panel>
        <div className="space-y-5">
          <Panel title="Правила обнаружения" icon={<Radar className="h-4 w-4" />}>
            <div className="space-y-2.5">
              {lab && Object.entries(lab.rules).map(([k, r]) => (
                <div key={k} className="flex items-start gap-3">
                  <Toggle checked={r.enabled} disabled={r.locked || user?.role !== "blue"} onChange={(v) => run("rule", () => api("/api/blue/rules", { body: { rule: k, enabled: v } }), `Правило «${r.title}» ${v ? "включено" : "выключено"}`)} />
                  <div className="min-w-0"><div className="flex items-center gap-2 text-sm text-ink-100">{r.title} <SevBadge sev={r.severity} /></div><div className="text-xs text-ink-400">{r.description}</div></div>
                </div>
              ))}
            </div>
          </Panel>
          <Panel title="Открыть инцидент" icon={<FilePlus2 className="h-4 w-4" />}>
            <div className="space-y-2">
              <input className="input" placeholder="Название инцидента" value={inc.title} onChange={(e) => setInc({ ...inc, title: e.target.value })} />
              <select className="input" value={inc.severity} onChange={(e) => setInc({ ...inc, severity: e.target.value })}>{["low", "medium", "high", "critical"].map((s) => <option key={s} value={s}>{SEV_RU[s]}</option>)}</select>
              <textarea className="input h-20" placeholder="Заметки: масштаб, ущерб, действия…" value={inc.notes} onChange={(e) => setInc({ ...inc, notes: e.target.value })} />
              <div className="text-xs text-ink-400">Выбранные в очереди алерты ({sel.length}) будут привязаны к инциденту.</div>
              <button className="btn-blue w-full" disabled={!inc.title || user?.role !== "blue"} onClick={() => run("inc", () => api("/api/blue/incidents", { body: { ...inc, alert_ids: sel } }), "Инцидент открыт").then(() => { setInc({ title: "", severity: "high", notes: "" }); setSel([]); })}><FilePlus2 className="h-4 w-4" /> Создать инцидент</button>
            </div>
          </Panel>
        </div>
      </div>
    </div>
  );
}
