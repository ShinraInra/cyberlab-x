import { useEffect, useState } from "react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Bug, Radar, Save, ScanLine } from "lucide-react";
import { api } from "../lib/api";
import { useAction } from "../lib/store";
import { Badge, Empty, PageHeader, Panel, Spinner, cx } from "../components/ui";
import { chartTooltip } from "./Dashboard";
import { useEvidence } from "./RedPanel";

const KNOWN_OUTDATED: [RegExp, string][] = [
  [/OpenSSH_7\.2p2/, "OpenSSH 7.2p2 — поддержка прекращена, много известных уязвимостей (перебор пользователей и др.)"],
  [/OpenSSH_5\.3/, "OpenSSH 5.3 — очень старая версия"],
  [/vsFTPd 2\.3\.4/i, "vsFTPd 2.3.4 — печально известная версия с бэкдором, срочно обновить"],
  [/9\.6\.1/, "База данных 9.6.x — версия больше не поддерживается"],
  [/nginx\/1\.10/, "nginx 1.10 — ветка больше не поддерживается"],
  [/Jetty\(9\.2/, "Jetty 9.2 snapshot — наружу выставлена сборка для разработки"],
];

const STATE_RU: Record<string, string> = { open: "открыт", filtered: "фильтруется", closed: "закрыт" };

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
  const chart = ["open", "filtered", "closed"].map((s) => ({ state: STATE_RU[s], count: (latest?.ports ?? []).filter((p: any) => p.state === s).length }));

  return (
    <div className="space-y-5">
      <PageHeader title="Сканер уязвимостей" subtitle="Сканирование портов и версий служб на узлах лаборатории. В Docker-установке можно включить nmap (-sT -sV). Сканировать можно только узлы лаборатории."
        icon={<Radar className="h-5 w-5" />} accent="threat" />
      <Panel>
        <div className="flex flex-wrap items-center gap-3">
          <select className="input !w-48" value={node} onChange={(e) => setNode(e.target.value)}>{["web-01", "db-01", "test-01", "hp-01", "mon-01", "fw-01"].map((n) => <option key={n}>{n}</option>)}</select>
          <label className="flex items-center gap-2 text-sm text-ink-200"><input type="checkbox" checked={nmap} onChange={(e) => setNmap(e.target.checked)} className="accent-neon" /> использовать nmap (если установлен)</label>
          <button className="btn-red" disabled={busy === "scan"} onClick={scan}>{busy === "scan" ? <Spinner /> : <ScanLine className="h-4 w-4" />} Сканировать</button>
          <span className="text-xs text-ink-400">Проверяются 19 типовых TCP-портов. Произвольные IP-адреса сервер отклоняет.</span>
        </div>
      </Panel>

      {latest ? (
        <div className="grid gap-5 xl:grid-cols-[1fr_340px]">
          <Panel title={<span>Результаты · <span className="font-mono">{latest.node} ({latest.ip})</span></span>} icon={<ScanLine className="h-4 w-4" />}
            right={<div className="flex items-center gap-2"><Badge>{latest.engine}</Badge>{latest.duration != null && <Badge>{latest.duration}s</Badge>}
              <button className="btn-ghost !py-1 text-xs" onClick={() => saveEvidence(`Scan ${latest.node}`, latest.engine, JSON.stringify(latest, null, 2))}><Save className="h-3.5 w-3.5" /> В доказательства</button></div>} bodyClass="p-0">
            {latest.note && <div className="border-b border-ink-700 px-4 py-2 text-xs text-amber">{latest.note}</div>}
            <table className="tbl"><thead><tr><th>Порт</th><th>Состояние</th><th>Служба</th><th>Версия / баннер</th></tr></thead>
              <tbody>{latest.ports.map((p: any) => (
                <tr key={p.port} className={p.state === "closed" ? "opacity-40" : ""}>
                  <td className="font-mono text-white">{p.port}/tcp</td>
                  <td><span className={cx("font-mono text-xs", p.state === "open" ? "text-neon" : p.state === "filtered" ? "text-amber" : "text-ink-400")}>{STATE_RU[p.state] ?? p.state}</span></td>
                  <td className="font-mono text-ink-200">{p.service}</td><td className="font-mono text-xs text-ink-100">{p.banner}</td>
                </tr>))}</tbody></table>
          </Panel>
          <div className="space-y-5">
            <Panel title="Состояния портов">
              <div className="h-40"><ResponsiveContainer><BarChart data={chart}><CartesianGrid stroke="#1e2835" strokeDasharray="3 3" /><XAxis dataKey="state" stroke="#4b5b70" fontSize={11} /><YAxis stroke="#4b5b70" fontSize={11} allowDecimals={false} /><Tooltip {...chartTooltip} /><Bar dataKey="count" fill="#ff3b5c" radius={[4, 4, 0, 0]} /></BarChart></ResponsiveContainer></div>
            </Panel>
            <Panel title="Анализ версий" icon={<Bug className="h-4 w-4" />}>
              {vulnHits.length ? vulnHits.map((v: any, i: number) => (
                <div key={i} className="mb-2 rounded-lg border border-threat/30 bg-threat/5 p-2.5 text-xs"><div className="font-mono text-threat">{v.port}/tcp · {v.banner}</div><div className="mt-1 text-ink-200">{v.msg}</div></div>
              )) : <Empty>Известных устаревших версий не найдено.</Empty>}
              <p className="mt-2 text-[11px] text-ink-400">Сравнение идёт с небольшим встроенным учебным списком сигнатур.</p>
            </Panel>
          </div>
        </div>
      ) : <Panel><Empty icon={<Radar className="h-6 w-6" />}>Сканирований пока не было.</Empty></Panel>}

      <Panel title="OWASP ZAP (web-01)" icon={<Bug className="h-4 w-4" />} right={<Badge tone={zap?.status === "online" ? "green" : "neutral"}>{zap?.status === "online" ? "в сети" : zap?.status ? "не подключён" : "проверка…"}</Badge>}>
        {zap?.status === "online" ? (
          <div>
            <button className="btn-red" disabled={busy === "zap"} onClick={() => run("zap", () => api("/api/red/zap/scan", { method: "POST" }), "ZAP: обход сайта и активное сканирование запущены").then(setZapScan)}>
              {busy === "zap" ? <Spinner /> : <Bug className="h-4 w-4" />} Обход + активное сканирование {zap.target}</button>
            {zapData && (<div className="mt-3"><div className="mb-2 text-sm text-ink-200">Ход сканирования: <span className="font-mono text-neon">{zapData.progress}%</span> · находок: {zapData.alerts.length}</div>
              <table className="tbl"><thead><tr><th>Риск</th><th>Находка</th><th>URL</th><th>Параметр</th></tr></thead><tbody>
                {zapData.alerts.slice(0, 100).map((a: any, i: number) => <tr key={i}><td><Badge tone={a.risk === "High" ? "red" : a.risk === "Medium" ? "amber" : "neutral"}>{a.risk}</Badge></td><td>{a.name}</td><td className="font-mono text-xs">{a.url}</td><td className="font-mono text-xs">{a.param}</td></tr>)}
              </tbody></table></div>)}
          </div>
        ) : <p className="text-sm text-ink-300">ZAP — необязательный компонент. Запустите его командой <code className="font-mono text-neon">docker compose --profile zap up -d</code> и задайте <code className="font-mono">ZAP_API_KEY</code> в <code className="font-mono">.env</code>. Статус: {zap?.status}</p>}
      </Panel>
    </div>
  );
}
