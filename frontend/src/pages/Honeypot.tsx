import { useEffect, useMemo, useState } from "react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Bug, KeyRound } from "lucide-react";
import { api } from "../lib/api";
import { useLab, useStream } from "../lib/store";
import { fmtTime } from "../lib/format";
import type { LabLog } from "../lib/types";
import { Badge, Dot, Empty, PageHeader, Panel, Stat } from "../components/ui";
import { chartTooltip } from "./Dashboard";

export default function Honeypot() {
  const { lab } = useLab();
  const [logs, setLogs] = useState<LabLog[]>([]);
  useEffect(() => { api<LabLog[]>("/api/blue/logs?honeypot=true&limit=1000").then(setLogs).catch(() => {}); }, []);
  useStream("lablogs", (m) => { const hp = m.logs.filter((l: LabLog) => l.node === "hp-01"); if (hp.length) setLogs((x) => [...hp.reverse(), ...x].slice(0, 1000)); });
  const node = lab?.nodes.find((n) => n.id === "hp-01");
  const creds = logs.filter((l) => l.type === "auth_attempt" || l.type === "service_data");
  const byPort = useMemo(() => Object.entries(logs.filter((l) => l.type === "tcp_connect").reduce((m, l) => ({ ...m, [String(l.port)]: (m[String(l.port)] ?? 0) + 1 }), {} as Record<string, number>)).map(([port, n]) => ({ port, n })), [logs]);
  const sources = new Set(logs.map((l) => l.src));
  return (
    <div className="space-y-5">
      <PageHeader title="Ловушка (honeypot)" subtitle="hp-01 (10.66.0.40) — приманка с поддельными SSH, Telnet и RDP. Настоящих пользователей у неё нет, поэтому любое обращение подозрительно."
        icon={<Bug className="h-5 w-5" />} accent="azure" right={<Badge tone={node?.online ? "green" : "red"}><Dot tone={node?.online ? "green" : "red"} pulse />{node?.online ? "ловушка активна" : "не в сети"}</Badge>} />
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Stat label="Обращений" value={logs.length} tone="amber" />
        <Stat label="Уникальных источников" value={sources.size} />
        <Stat label="Перехвачено вводов" value={creds.length} tone="red" />
        <Stat label="Последнее обращение" value={logs[0] ? fmtTime(logs[0].ts) : "—"} />
      </div>
      <div className="grid gap-5 xl:grid-cols-[1fr_380px]">
        <Panel title="Журнал обращений" bodyClass="max-h-[600px] overflow-y-auto font-mono text-xs">
          {logs.length ? logs.map((l) => (
            <div key={l.id} className="flex gap-3 border-b border-ink-800 py-1.5"><span className="text-ink-400">{fmtTime(l.ts)}</span><span className="w-12 text-purple-300">:{l.port}</span><span className="w-24 text-ink-300">{l.type}</span><span className="break-all text-ink-100">{l.summary}</span></div>
          )) : <Empty icon={<Bug className="h-6 w-6" />}>К ловушке пока никто не обращался.</Empty>}
        </Panel>
        <div className="space-y-5">
          <Panel title="Подключения по службам"><div className="h-48"><ResponsiveContainer><BarChart data={byPort}><CartesianGrid stroke="#1e2835" strokeDasharray="3 3" /><XAxis dataKey="port" stroke="#4b5b70" fontSize={11} /><YAxis stroke="#4b5b70" fontSize={11} allowDecimals={false} /><Tooltip {...chartTooltip} /><Bar dataKey="n" fill="#c084fc" radius={[4, 4, 0, 0]} /></BarChart></ResponsiveContainer></div></Panel>
          <Panel title="Перехваченные пароли и данные" icon={<KeyRound className="h-4 w-4" />} bodyClass="space-y-1.5 max-h-[320px] overflow-y-auto">
            {creds.length ? creds.slice(0, 50).map((l) => <div key={l.id} className="rounded border border-ink-700 bg-ink-950/60 px-2 py-1 font-mono text-[11px] text-amber">{l.summary}</div>) : <Empty>Ничего не перехвачено.</Empty>}
          </Panel>
        </div>
      </div>
    </div>
  );
}
