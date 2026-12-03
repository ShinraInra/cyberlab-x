import { useEffect, useState } from "react";
import { PolarAngleAxis, RadialBar, RadialBarChart, ResponsiveContainer } from "recharts";
import { Activity, ClipboardList, Flame, ScanEye, ShieldHalf, Siren, Target, Wrench } from "lucide-react";
import { api } from "../lib/api";
import { useAction, useLab } from "../lib/store";
import { fmtTime } from "../lib/format";
import { Badge, Empty, PageHeader, Panel, SevBadge, Spinner, cx } from "../components/ui";
import { MissionList } from "./RedPanel";
import { AlertTable, useAlerts } from "./Soc";

export function RemediationList() {
  const { lab, user } = useLab();
  const { run, busy } = useAction();
  const vulns = lab?.vulns ?? [];
  if (!vulns.length) return <Empty icon={<Wrench className="h-6 w-6" />}>No identified issues yet. Audit hosts, triage alerts and run the data-leak investigation to find them.</Empty>;
  return (
    <div className="space-y-2">
      {vulns.map((v) => (
        <div key={v.key} className={cx("rounded-lg border p-3", v.remediated ? "border-neon/30 bg-neon/5" : v.captured ? "border-threat/40 bg-threat/5" : "border-amber/30 bg-amber/5")}>
          <div className="flex flex-wrap items-center gap-2"><SevBadge sev={v.severity} /><span className="font-mono text-xs text-ink-300">{v.node}</span><Badge>{v.category}</Badge>
            {v.captured && <Badge tone="red">exploited</Badge>}{v.remediated && <Badge tone="green">fixed</Badge>}</div>
          <div className="mt-1.5 text-sm font-medium text-white">{v.title}</div>
          <div className="mt-0.5 text-xs text-ink-300">{v.hint}</div>
          <div className="mt-2 flex items-center justify-between gap-2">
            <span className="text-xs text-ink-400">Fix: {v.fix}</span>
            {!v.remediated && user?.role === "blue" && (
              <button className="btn-blue shrink-0 !py-1.5 text-xs" disabled={busy === v.action} onClick={() => run(v.action!, () => api("/api/blue/remediate", { body: { action: v.action } }), (r: any) => `Remediation deployed (+${r.points})`)}>
                {busy === v.action ? <Spinner /> : <Wrench className="h-3.5 w-3.5" />} Deploy fix</button>)}
          </div>
        </div>
      ))}
    </div>
  );
}

export function AuditButtons() {
  const { lab, user } = useLab();
  const { run, busy } = useAction();
  const [last, setLast] = useState<any>(null);
  const [, tick] = useState(0);
  useEffect(() => { const iv = window.setInterval(() => tick((x) => x + 1), 1000); return () => window.clearInterval(iv); }, []);
  return (
    <div>
      <div className="grid grid-cols-2 gap-2">
        {["web-01", "db-01", "test-01", "hp-01"].map((n) => {
          const cd = Math.max(0, Math.ceil((lab?.audit_cooldown?.[n] ?? 0) - Date.now() / 1000));
          return (
            <button key={n} className="btn-ghost justify-between" disabled={!!busy || cd > 0 || user?.role !== "blue"}
              onClick={() => run("audit" + n, () => api("/api/blue/audit", { body: { node: n } }), (r: any) => r.new_issue ? `Issue identified on ${n}` : `${n}: no new issues`).then((r) => r && setLast(r))}>
              <span className="font-mono">{n}</span>{busy === "audit" + n ? <Spinner /> : cd > 0 ? <span className="font-mono text-xs text-ink-400">{cd}s</span> : <ScanEye className="h-4 w-4" />}
            </button>);
        })}
      </div>
      {last && (
        <div className="mt-3 rounded-lg border border-ink-700 bg-ink-950/60 p-3 text-xs">
          <div className="label mb-1">Agent report · {last.node}</div>
          {last.services.map((s: any) => <div key={s.port} className="font-mono text-ink-200">{s.port}/{s.proto} <span className="text-ink-400">{s.banner}</span>{!s.enabled && <span className="text-amber"> [stopped]</span>}</div>)}
          {last.new_issue ? <div className="mt-2 text-amber">⚠ {last.new_issue.title}</div> : <div className="mt-2 text-neon">No new findings on this run.</div>}
        </div>
      )}
    </div>
  );
}

export default function BluePanel() {
  const { lab, liveLogs } = useLab();
  const { alerts } = useAlerts();
  const sec = lab?.security_score ?? 0;
  const newAlerts = alerts.filter((a) => a.status === "new");
  const blockedLeft = Math.max(0, Math.ceil((lab?.attacker_blocked_until ?? 0) - Date.now() / 1000));
  return (
    <div className="space-y-5">
      <PageHeader title="Blue Team Operations" subtitle="Monitor, detect, respond and remediate. Every fix you deploy really reconfigures the lab hosts."
        icon={<ShieldHalf className="h-5 w-5" />} accent="azure"
        right={blockedLeft > 0 && <Badge tone="blue">Containment active · {blockedLeft}s</Badge>} />
      <div className="grid gap-5 xl:grid-cols-[320px_1fr_360px]">
        <div className="space-y-5">
          <Panel title="Security score" icon={<ShieldHalf className="h-4 w-4" />}>
            <div className="relative h-48">
              <ResponsiveContainer><RadialBarChart innerRadius="72%" outerRadius="100%" data={[{ v: sec }]} startAngle={220} endAngle={-40}>
                <PolarAngleAxis type="number" domain={[0, 100]} tick={false} />
                <RadialBar dataKey="v" cornerRadius={8} fill={sec > 70 ? "#00f5a0" : sec > 40 ? "#ffb020" : "#ff3b5c"} background={{ fill: "#161d27" }} />
              </RadialBarChart></ResponsiveContainer>
              <div className="absolute inset-0 grid place-items-center"><div className="text-center"><div className="font-mono text-4xl font-bold text-white">{sec}</div><div className="label">posture</div></div></div>
            </div>
            <p className="text-xs text-ink-400">Weighted: remediation coverage 50% · detection coverage 25% · perimeter (WAF / firewall) 25% · minus compromised hosts and untriaged alerts.</p>
          </Panel>
          <Panel title="Firewall status" icon={<Flame className="h-4 w-4" />}>
            <div className="flex items-center justify-between text-sm"><span className="text-ink-300">WAF (web-01)</span><Badge tone={lab?.waf ? "green" : "neutral"}>{lab?.waf ? "enforcing" : "off"}</Badge></div>
            <div className="mt-2 flex items-center justify-between text-sm"><span className="text-ink-300">Block rules</span><span className="font-mono text-white">{lab?.firewall.length ?? 0}</span></div>
            <div className="mt-2 space-y-1">{lab?.firewall.map((r) => <div key={r.id} className="font-mono text-xs text-ink-300">#{r.id} deny operator-net → {r.node}:{r.port || "ALL"}</div>)}</div>
          </Panel>
          <Panel title="Host audits" icon={<ScanEye className="h-4 w-4" />}><AuditButtons /></Panel>
        </div>

        <div className="space-y-5">
          <Panel title={`Security alerts · ${newAlerts.length} new`} icon={<Siren className="h-4 w-4" />} bodyClass="p-0 max-h-[360px] overflow-y-auto"><AlertTable alerts={alerts.slice(0, 40)} compact /></Panel>
          <Panel title="Suspicious activity · live telemetry" icon={<Activity className="h-4 w-4" />} bodyClass="max-h-[360px] overflow-y-auto font-mono text-xs">
            {liveLogs.length ? liveLogs.slice(0, 120).map((l) => (
              <div key={l.id} className={cx("flex gap-2 border-b border-ink-800 py-1", l.node === "hp-01" && "text-purple-300")}>
                <span className="shrink-0 text-ink-400">{fmtTime(l.ts)}</span><span className="w-16 shrink-0 text-cyan">{l.node}</span><span className="w-24 shrink-0 text-ink-300">{l.type}</span><span className="break-all text-ink-100">{l.summary}</span>
              </div>)) : <Empty>Waiting for telemetry from the lab…</Empty>}
          </Panel>
        </div>

        <div className="space-y-5">
          <Panel title="Vulnerability remediation" icon={<Wrench className="h-4 w-4" />} bodyClass="max-h-[520px] overflow-y-auto"><RemediationList /></Panel>
          <Panel title="Defense missions" icon={<Target className="h-4 w-4" />} bodyClass="max-h-[400px] overflow-y-auto"><MissionList team="blue" /></Panel>
          <Panel title="Incident response" icon={<ClipboardList className="h-4 w-4" />}><IncidentMini /></Panel>
        </div>
      </div>
    </div>
  );
}

function IncidentMini() {
  const [inc, setInc] = useState<any[]>([]);
  useEffect(() => { api("/api/blue/incidents").then(setInc).catch(() => {}); }, []);
  return inc.length ? (
    <div className="space-y-1.5">{inc.slice(0, 6).map((i) => <div key={i.id} className="flex items-center justify-between gap-2 text-sm"><span className="truncate text-ink-100">#{i.id} {i.title}</span><Badge tone={i.status === "closed" ? "green" : i.status === "contained" ? "amber" : "red"}>{i.status}</Badge></div>)}</div>
  ) : <Empty>No incidents. Open one from the SOC Center.</Empty>;
}
