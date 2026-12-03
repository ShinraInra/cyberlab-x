import { useEffect, useState } from "react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Bug, Radar, Save, ScanLine } from "lucide-react";
import { api } from "../lib/api";
import { useAction } from "../lib/store";
import { Badge, Empty, PageHeader, Panel, Spinner, cx } from "../components/ui";
import { chartTooltip } from "./Dashboard";
import { useEvidence } from "./RedPanel";

const KNOWN_OUTDATED: [RegExp, string][] = [
  [/OpenSSH_7\.2p2/, "OpenSSH 7.2p2 — end of life, multiple CVEs (user enumeration, etc.)"],
  [/OpenSSH_5\.3/, "OpenSSH 5.3 — extremely old release"],
  [/vsFTPd 2\.3\.4/i, "vsFTPd 2.3.4 — infamous backdoored release, upgrade immediately"],
  [/9\.6\.1/, "Database 9.6.x — unsupported major version"],
  [/nginx\/1\.10/, "nginx 1.10 — unsupported branch"],
  [/Jetty\(9\.2/, "Jetty 9.2 snapshot — development build exposed"],
];

export default function Scanner() {
  const { run, busy } = useAction();
  const saveEvidence = useEvidence();
  const [node, setNode] = useState("web-01");
  const [nmap, setNmap] = useState(false);
  const [results, setResults] = useState<any[]>([]);
  const [zap, setZap] = useState<any>(null);
  const [zapScan, setZapScan] = useState<any>(null);
  const [zapData, setZapData] = useState<any>(null);

  useEffect(() => { api("/api/red/zap/status").then(setZap).catch(() => {}); }, []);
  useEffect(() => {
    if (!zapScan) return;
    const iv = window.setInterval(() => api(`/api/red/zap/scan/${zapScan.ascan_id}`).then((d) => { setZapData(d); if (d.progress >= 100) window.clearInterval(iv); }).catch(() => {}), 3000);
    return () => window.clearInterval(iv);
  }, [zapScan]);

  const scan = () => run("scan", () => api("/api/red/scan", { body: { node, nmap } })).then((r: any) => r && setResults((x) => [r, ...x].slice(0, 10)));
  const latest = results[0];
  const vulnHits = (latest?.ports ?? []).flatMap((p: any) => KNOWN_OUTDATED.filter(([re]) => re.test(p.banner)).map(([, msg]) => ({ port: p.port, msg, banner: p.banner })));
  const chart = ["open", "filtered", "closed"].map((s) => ({ state: s, count: (latest?.ports ?? []).filter((p: any) => p.state === s).length }));

  return (
    <div className="space-y-5">
      <PageHeader title="Vulnerability Scanner" subtitle="TCP connect / version scanning of lab hosts. Optional nmap engine (-sT -sV) in Docker deployments. Targets are restricted to the lab topology."
        icon={<Radar className="h-5 w-5" />} accent="threat" />
      <Panel>
        <div className="flex flex-wrap items-center gap-3">
          <select className="input !w-48" value={node} onChange={(e) => setNode(e.target.value)}>{["web-01", "db-01", "test-01", "hp-01", "mon-01", "fw-01"].map((n) => <option key={n}>{n}</option>)}</select>
          <label className="flex items-center gap-2 text-sm text-ink-200"><input type="checkbox" checked={nmap} onChange={(e) => setNmap(e.target.checked)} className="accent-neon" /> use nmap engine (if installed)</label>
          <button className="btn-red" disabled={busy === "scan"} onClick={scan}>{busy === "scan" ? <Spinner /> : <ScanLine className="h-4 w-4" />} Launch scan</button>
          <span className="text-xs text-ink-400">Port set: 19 common TCP services. Arbitrary IPs are refused server-side.</span>
        </div>
      </Panel>

      {latest ? (
        <div className="grid gap-5 xl:grid-cols-[1fr_340px]">
          <Panel title={<span>Results · <span className="font-mono">{latest.node} ({latest.ip})</span></span>} icon={<ScanLine className="h-4 w-4" />}
            right={<div className="flex items-center gap-2"><Badge>{latest.engine}</Badge>{latest.duration != null && <Badge>{latest.duration}s</Badge>}
              <button className="btn-ghost !py-1 text-xs" onClick={() => saveEvidence(`Scan ${latest.node}`, latest.engine, JSON.stringify(latest, null, 2))}><Save className="h-3.5 w-3.5" /> Evidence</button></div>} bodyClass="p-0">
            {latest.note && <div className="border-b border-ink-700 px-4 py-2 text-xs text-amber">{latest.note}</div>}
            <table className="tbl"><thead><tr><th>Port</th><th>State</th><th>Service</th><th>Version / banner</th></tr></thead>
              <tbody>{latest.ports.map((p: any) => (
                <tr key={p.port} className={p.state === "closed" ? "opacity-40" : ""}>
                  <td className="font-mono text-white">{p.port}/tcp</td>
                  <td><span className={cx("font-mono text-xs", p.state === "open" ? "text-neon" : p.state === "filtered" ? "text-amber" : "text-ink-400")}>{p.state}</span></td>
                  <td className="font-mono text-ink-200">{p.service}</td><td className="font-mono text-xs text-ink-100">{p.banner}</td>
                </tr>))}</tbody></table>
          </Panel>
          <div className="space-y-5">
            <Panel title="Port states">
              <div className="h-40"><ResponsiveContainer><BarChart data={chart}><CartesianGrid stroke="#1e2835" strokeDasharray="3 3" /><XAxis dataKey="state" stroke="#4b5b70" fontSize={11} /><YAxis stroke="#4b5b70" fontSize={11} allowDecimals={false} /><Tooltip {...chartTooltip} /><Bar dataKey="count" fill="#ff3b5c" radius={[4, 4, 0, 0]} /></BarChart></ResponsiveContainer></div>
            </Panel>
            <Panel title="Version intelligence" icon={<Bug className="h-4 w-4" />}>
              {vulnHits.length ? vulnHits.map((v: any, i: number) => (
                <div key={i} className="mb-2 rounded-lg border border-threat/30 bg-threat/5 p-2.5 text-xs"><div className="font-mono text-threat">{v.port}/tcp · {v.banner}</div><div className="mt-1 text-ink-200">{v.msg}</div></div>
              )) : <Empty>No known-outdated versions matched.</Empty>}
              <p className="mt-2 text-[11px] text-ink-400">Matching is done locally against a small built-in training signature list.</p>
            </Panel>
          </div>
        </div>
      ) : <Panel><Empty icon={<Radar className="h-6 w-6" />}>No scans yet.</Empty></Panel>}

      <Panel title="OWASP ZAP (web-01)" icon={<Bug className="h-4 w-4" />} right={<Badge tone={zap?.status === "online" ? "green" : "neutral"}>{zap?.status ?? "checking…"}</Badge>}>
        {zap?.status === "online" ? (
          <div>
            <button className="btn-red" disabled={busy === "zap"} onClick={() => run("zap", () => api("/api/red/zap/scan", { method: "POST" }), "ZAP spider + active scan started").then(setZapScan)}>
              {busy === "zap" ? <Spinner /> : <Bug className="h-4 w-4" />} Spider + active scan {zap.target}</button>
            {zapData && (<div className="mt-3"><div className="mb-2 text-sm text-ink-200">Active scan progress: <span className="font-mono text-neon">{zapData.progress}%</span> · {zapData.alerts.length} alerts</div>
              <table className="tbl"><thead><tr><th>Risk</th><th>Alert</th><th>URL</th><th>Param</th></tr></thead><tbody>
                {zapData.alerts.slice(0, 100).map((a: any, i: number) => <tr key={i}><td><Badge tone={a.risk === "High" ? "red" : a.risk === "Medium" ? "amber" : "neutral"}>{a.risk}</Badge></td><td>{a.name}</td><td className="font-mono text-xs">{a.url}</td><td className="font-mono text-xs">{a.param}</td></tr>)}
              </tbody></table></div>)}
          </div>
        ) : <p className="text-sm text-ink-300">ZAP is an optional component. Start it with <code className="font-mono text-neon">docker compose --profile zap up -d</code> and set <code className="font-mono">ZAP_API_KEY</code> in <code className="font-mono">.env</code>. Status: {zap?.status}</p>}
      </Panel>
    </div>
  );
}
