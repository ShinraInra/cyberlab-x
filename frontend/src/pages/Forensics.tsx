import { useEffect, useState } from "react";
import { Fingerprint, FolderOpen, Search, Save } from "lucide-react";
import { api } from "../lib/api";
import { useAction, useLab } from "../lib/store";
import { fmtDateTime, fmtTime } from "../lib/format";
import type { LabLog } from "../lib/types";
import { Badge, Code, Empty, PageHeader, Panel, Spinner, cx } from "../components/ui";
import { useEvidence } from "./RedPanel";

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
      <PageHeader title="Digital Forensics" subtitle="Search raw host telemetry collected by mon-01, reconstruct attacker activity and manage incidents." icon={<Fingerprint className="h-5 w-5" />} accent="azure" />
      <Panel>
        <div className="flex flex-wrap gap-2">
          <select className="input !w-36" value={q.node} onChange={(e) => setQ({ ...q, node: e.target.value })}><option value="">all hosts</option>{["web-01", "db-01", "test-01", "hp-01", "mon-01"].map((n) => <option key={n}>{n}</option>)}</select>
          <select className="input !w-40" value={q.type} onChange={(e) => setQ({ ...q, type: e.target.value })}><option value="">all types</option>{["http_access", "tcp_connect", "auth_attempt", "service_data"].map((n) => <option key={n}>{n}</option>)}</select>
          <input className="input min-w-[220px] flex-1 font-mono" placeholder="search: path, payload, source ip, username…" value={q.q} onChange={(e) => setQ({ ...q, q: e.target.value })} onKeyDown={(e) => e.key === "Enter" && search()} />
          <button className="btn-blue" onClick={search}>{loading ? <Spinner /> : <Search className="h-4 w-4" />} Search</button>
        </div>
      </Panel>
      <div className="grid gap-5 xl:grid-cols-[1fr_380px]">
        <Panel title={`Telemetry · ${logs.length} records`} bodyClass="p-0 max-h-[620px] overflow-y-auto">
          {logs.length ? (
            <table className="tbl"><thead><tr><th>Time</th><th>Host</th><th>Type</th><th>Port</th><th>Summary</th></tr></thead><tbody>
              {logs.map((l) => (
                <tr key={l.id} className={cx("cursor-pointer", sel?.id === l.id && "bg-azure/10")} onClick={() => setSel(l)}>
                  <td className="whitespace-nowrap font-mono text-xs">{fmtTime(l.ts)}</td><td className="font-mono text-xs text-cyan">{l.node}</td>
                  <td className="font-mono text-xs text-ink-300">{l.type}</td><td className="font-mono text-xs">{l.port}</td><td className="break-all font-mono text-xs text-ink-100">{l.summary}</td>
                </tr>))}
            </tbody></table>) : <Empty>No records match.</Empty>}
        </Panel>
        <div className="space-y-5">
          <Panel title="Artifact" icon={<FolderOpen className="h-4 w-4" />} right={sel && user?.role === "blue" && <button className="btn-ghost !py-1 text-xs" onClick={() => saveEvidence(`Log #${sel.id} ${sel.node} ${sel.type}`, "forensics", JSON.stringify(sel, null, 2))}><Save className="h-3.5 w-3.5" /> Evidence</button>}>
            {sel ? <><div className="mb-2 text-xs text-ink-300">{fmtDateTime(sel.ts)} · src <span className="font-mono text-white">{sel.src}</span></div><Code>{JSON.stringify(sel.data, null, 2)}</Code></> : <Empty>Select a record.</Empty>}
          </Panel>
          <Panel title="Top sources">{srcs.slice(0, 6).map(([s, n]) => <div key={s} className="flex justify-between font-mono text-xs"><span className="text-ink-100">{s}</span><span className="text-ink-400">{n}</span></div>)}</Panel>
          <Panel title="Incidents" bodyClass="space-y-2 max-h-[380px] overflow-y-auto">
            {incidents.length ? incidents.map((i) => (
              <div key={i.id} className="rounded-lg border border-ink-700 bg-ink-950/50 p-2.5 text-sm">
                <div className="flex items-center justify-between gap-2"><span className="text-ink-100">#{i.id} {i.title}</span><Badge tone={i.severity === "critical" || i.severity === "high" ? "red" : "amber"}>{i.severity}</Badge></div>
                <div className="mt-1 text-xs text-ink-400">alerts: {i.alert_ids.join(", ") || "—"}</div>
                {i.notes && <div className="mt-1 text-xs text-ink-300">{i.notes}</div>}
                {user?.role === "blue" && <select className="input mt-2 !py-1 text-xs" value={i.status} onChange={(e) => run("inc", () => api(`/api/blue/incidents/${i.id}`, { method: "PATCH", body: { status: e.target.value } }), "Incident updated").then(loadInc)}>
                  {["open", "contained", "closed"].map((s) => <option key={s}>{s}</option>)}</select>}
              </div>)) : <Empty>No incidents yet.</Empty>}
          </Panel>
        </div>
      </div>
    </div>
  );
}
