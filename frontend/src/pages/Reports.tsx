import { useEffect, useState } from "react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Download, FileText, Trophy } from "lucide-react";
import { api, download } from "../lib/api";
import { useLab, useStream } from "../lib/store";
import { fmtDateTime } from "../lib/format";
import { Badge, Empty, PageHeader, Panel, SevBadge, Stat, cx } from "../components/ui";
import { chartTooltip } from "./Dashboard";

export default function Reports() {
  const { notify } = useLab();
  const [rounds, setRounds] = useState<any[]>([]);
  const [sel, setSel] = useState<number | null>(null);
  const [rep, setRep] = useState<any>(null);
  const load = () => api("/api/lab/rounds").then((r: any[]) => { setRounds(r); if (!sel) { const f = r.find((x) => x.has_report); if (f) setSel(f.id); } }).catch(() => {});
  useEffect(() => { load(); }, []);
  useStream("round", load);
  useEffect(() => { if (sel) api(`/api/reports/${sel}`).then(setRep).catch((e) => { setRep(null); notify("err", e.message); }); }, [sel]);
  const outcomes = rep ? Object.entries(rep.vulnerabilities.reduce((m: any, v: any) => ({ ...m, [v.outcome]: (m[v.outcome] ?? 0) + 1 }), {})).map(([k, n]) => ({ k, n })) : [];

  return (
    <div className="space-y-5">
      <PageHeader title="Security Reports" subtitle="Generated automatically at the end of each round from real lab data. Download as Markdown or JSON." icon={<FileText className="h-5 w-5" />} />
      <div className="grid gap-5 xl:grid-cols-[300px_1fr]">
        <Panel title="Rounds" bodyClass="p-2 max-h-[720px] overflow-y-auto">
          {rounds.length ? rounds.map((r) => (
            <button key={r.id} disabled={!r.has_report} onClick={() => setSel(r.id)}
              className={cx("mb-1 w-full rounded-lg border px-3 py-2 text-left text-sm transition disabled:opacity-50", sel === r.id ? "border-neon/50 bg-neon/5" : "border-transparent hover:bg-ink-800")}>
              <div className="flex items-center justify-between"><span className="font-mono text-white">Round #{r.id}</span>
                <Badge tone={r.status === "running" ? "green" : r.winner === "red" ? "red" : r.winner === "blue" ? "blue" : "neutral"}>{r.status === "running" ? "live" : r.winner}</Badge></div>
              <div className="mt-0.5 font-mono text-xs text-ink-400">{r.difficulty} · <span className="text-threat">{r.red_score}</span> : <span className="text-azure">{r.blue_score}</span></div>
              <div className="text-[11px] text-ink-400">{fmtDateTime(r.started_at)}</div>
            </button>)) : <Empty>No rounds played yet.</Empty>}
        </Panel>
        {rep ? (
          <div className="space-y-5">
            <Panel title={`Round #${rep.round_id} · ${rep.difficulty}`} icon={<Trophy className="h-4 w-4" />}
              right={<div className="flex gap-2">
                <button className="btn-ghost text-xs" onClick={() => download(`/api/reports/${rep.round_id}/download?fmt=md`, `cyberlab-round-${rep.round_id}.md`)}><Download className="h-3.5 w-3.5" /> Markdown</button>
                <button className="btn-ghost text-xs" onClick={() => download(`/api/reports/${rep.round_id}/download?fmt=json`, `cyberlab-round-${rep.round_id}.json`)}><Download className="h-3.5 w-3.5" /> JSON</button></div>}>
              <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
                <Stat label="Winner" value={(rep.winner ?? "-").toUpperCase()} tone={rep.winner === "red" ? "red" : rep.winner === "blue" ? "blue" : "neutral"} sub={rep.reason} />
                <Stat label={`Red · ${rep.players.red ?? "—"}`} value={rep.scores.red} tone="red" />
                <Stat label={`Blue · ${rep.players.blue ?? "—"}`} value={rep.scores.blue} tone="blue" />
                <Stat label="Alerts" value={rep.alerts.total} sub={`${rep.alerts.acknowledged} triaged · ${rep.events_total} events`} />
              </div>
            </Panel>
            <div className="grid gap-5 lg:grid-cols-2">
              <Panel title="Vulnerability outcomes"><div className="h-52"><ResponsiveContainer><BarChart data={outcomes}><CartesianGrid stroke="#1e2835" strokeDasharray="3 3" /><XAxis dataKey="k" stroke="#4b5b70" fontSize={10} /><YAxis stroke="#4b5b70" fontSize={11} allowDecimals={false} /><Tooltip {...chartTooltip} /><Bar dataKey="n" fill="#00f5a0" radius={[4, 4, 0, 0]} /></BarChart></ResponsiveContainer></div></Panel>
              <Panel title="Recommendations"><ul className="space-y-1.5 text-sm text-ink-200">{rep.recommendations.map((r: string, i: number) => <li key={i} className="border-l-2 border-amber/60 pl-2">{r}</li>)}</ul></Panel>
            </div>
            <Panel title="Scenario breakdown" bodyClass="p-0">
              <table className="tbl"><thead><tr><th>Host</th><th>Severity</th><th>Issue</th><th>Outcome</th><th>Blue identified</th></tr></thead><tbody>
                {rep.vulnerabilities.map((v: any) => <tr key={v.key}><td className="font-mono">{v.node}</td><td><SevBadge sev={v.severity} /></td><td>{v.title}</td>
                  <td><Badge tone={v.outcome.startsWith("fixed") ? "green" : v.outcome.startsWith("exploited") ? "red" : "amber"}>{v.outcome}</Badge></td><td>{v.identified_by_blue ? "yes" : "no"}</td></tr>)}
              </tbody></table>
            </Panel>
            <Panel title="Missions">{rep.missions.map((m: any, i: number) => <div key={i} className="flex justify-between border-b border-ink-800 py-1 text-sm"><span><Badge tone={m.team === "red" ? "red" : "blue"}>{m.team}</Badge> {m.title}</span><Badge tone={m.status === "done" ? "green" : m.status === "failed" ? "red" : "neutral"}>{m.status}</Badge></div>)}</Panel>
          </div>
        ) : <Panel><Empty icon={<FileText className="h-6 w-6" />}>Select a finished round to view its report.</Empty></Panel>}
      </div>
    </div>
  );
}
