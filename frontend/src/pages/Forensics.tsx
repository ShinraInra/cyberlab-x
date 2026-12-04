import { useEffect, useState } from "react";
import { Fingerprint, FolderOpen, Search, Save } from "lucide-react";
import { api } from "../lib/api";
import { useAction, useLab } from "../lib/store";
import { fmtDateTime, fmtTime } from "../lib/format";
import type { LabLog } from "../lib/types";
import { Badge, Code, Empty, PageHeader, Panel, Spinner, cx } from "../components/ui";
import { useEvidence } from "./RedPanel";
import { INCIDENT_STATUS_RU, SEV_RU, ru } from "../lib/ru";

export default function Forensics() {
  const { user } = useLab();
  const { run } = useAction();
  const saveEvidence = useEvidence();
  const [q, setQ] = useState({ node: "", type: "", q: "" });
  const [logs, setLogs] = useState<LabLog[]>([]);
  const [loading, setLoading] = useState(false);
  const [sel, setSel] = useState<LabLog | null>(null);
  const [incidents, setIncidents] = useState<any[]>([]);
  const search = () => {
    setLoading(true);
    const p = new URLSearchParams(Object.entries(q).filter(([, v]) => v) as any);
    api<LabLog[]>(`/api/blue/logs?limit=500&${p}`).then(setLogs).catch(() => {}).finally(() => setLoading(false));
  };
  const loadInc = () => api("/api/blue/incidents").then(setIncidents).catch(() => {});
  useEffect(() => { search(); loadInc(); }, []);
  const srcs = Object.entries(logs.reduce((m, l) => ({ ...m, [l.src]: (m[l.src] ?? 0) + 1 }), {} as Record<string, number>)).sort((a, b) => b[1] - a[1]);

  return (
    <div className="space-y-5">
      <PageHeader title="Форензика" subtitle="Ищите в сырой телеметрии узлов, собранной mon-01, восстанавливайте действия атакующего и ведите инциденты." icon={<Fingerprint className="h-5 w-5" />} accent="azure" />
      <Panel>
        <div className="flex flex-wrap gap-2">
          <select className="input !w-36" value={q.node} onChange={(e) => setQ({ ...q, node: e.target.value })}><option value="">все узлы</option>{["web-01", "db-01", "test-01", "hp-01", "mon-01"].map((n) => <option key={n}>{n}</option>)}</select>
          <select className="input !w-40" value={q.type} onChange={(e) => setQ({ ...q, type: e.target.value })}><option value="">все типы</option>{["http_access", "tcp_connect", "auth_attempt", "service_data"].map((n) => <option key={n}>{n}</option>)}</select>
          <input className="input min-w-[220px] flex-1 font-mono" placeholder="поиск: путь, данные запроса, IP источника, логин…" value={q.q} onChange={(e) => setQ({ ...q, q: e.target.value })} onKeyDown={(e) => e.key === "Enter" && search()} />
          <button className="btn-blue" onClick={search}>{loading ? <Spinner /> : <Search className="h-4 w-4" />} Искать</button>
        </div>
      </Panel>
      <div className="grid gap-5 xl:grid-cols-[1fr_380px]">
        <Panel title={`Телеметрия · записей: ${logs.length}`} bodyClass="p-0 max-h-[620px] overflow-y-auto">
          {logs.length ? (
            <table className="tbl"><thead><tr><th>Время</th><th>Узел</th><th>Тип</th><th>Порт</th><th>Описание</th></tr></thead><tbody>
              {logs.map((l) => (
                <tr key={l.id} className={cx("cursor-pointer", sel?.id === l.id && "bg-azure/10")} onClick={() => setSel(l)}>
                  <td className="whitespace-nowrap font-mono text-xs">{fmtTime(l.ts)}</td><td className="font-mono text-xs text-cyan">{l.node}</td>
                  <td className="font-mono text-xs text-ink-300">{l.type}</td><td className="font-mono text-xs">{l.port}</td><td className="break-all font-mono text-xs text-ink-100">{l.summary}</td>
                </tr>))}
            </tbody></table>) : <Empty>Ничего не найдено.</Empty>}
        </Panel>
        <div className="space-y-5">
          <Panel title="Артефакт" icon={<FolderOpen className="h-4 w-4" />} right={sel && user?.role === "blue" && <button className="btn-ghost !py-1 text-xs" onClick={() => saveEvidence(`Log #${sel.id} ${sel.node} ${sel.type}`, "forensics", JSON.stringify(sel, null, 2))}><Save className="h-3.5 w-3.5" /> В доказательства</button>}>
            {sel ? <><div className="mb-2 text-xs text-ink-300">{fmtDateTime(sel.ts)} · источник <span className="font-mono text-white">{sel.src}</span></div><Code>{JSON.stringify(sel.data, null, 2)}</Code></> : <Empty>Выберите запись.</Empty>}
          </Panel>
          <Panel title="Частые источники">{srcs.slice(0, 6).map(([s, n]) => <div key={s} className="flex justify-between font-mono text-xs"><span className="text-ink-100">{s}</span><span className="text-ink-400">{n}</span></div>)}</Panel>
          <Panel title="Инциденты" bodyClass="space-y-2 max-h-[380px] overflow-y-auto">
            {incidents.length ? incidents.map((i) => (
              <div key={i.id} className="rounded-lg border border-ink-700 bg-ink-950/50 p-2.5 text-sm">
                <div className="flex items-center justify-between gap-2"><span className="text-ink-100">#{i.id} {i.title}</span><Badge tone={i.severity === "critical" || i.severity === "high" ? "red" : "amber"}>{ru(SEV_RU, i.severity)}</Badge></div>
                <div className="mt-1 text-xs text-ink-400">алерты: {i.alert_ids.join(", ") || "—"}</div>
                {i.notes && <div className="mt-1 text-xs text-ink-300">{i.notes}</div>}
                {user?.role === "blue" && <select className="input mt-2 !py-1 text-xs" value={i.status} onChange={(e) => run("inc", () => api(`/api/blue/incidents/${i.id}`, { method: "PATCH", body: { status: e.target.value } }), "Инцидент обновлён").then(loadInc)}>
                  {["open", "contained", "closed"].map((s) => <option key={s} value={s}>{ru(INCIDENT_STATUS_RU, s)}</option>)}</select>}
              </div>)) : <Empty>Инцидентов пока нет.</Empty>}
          </Panel>
        </div>
      </div>
    </div>
  );
}
