import { useState } from "react";
import { Flame, Plus, Server, ShieldCheck, Trash2 } from "lucide-react";
import { api } from "../lib/api";
import { useAction, useLab } from "../lib/store";
import { Badge, Dot, PageHeader, Panel, Toggle } from "../components/ui";
import { RemediationList } from "./BluePanel";

const SERVICE_NAMES: Record<number, string> = { 21: "FTP", 22: "SSH", 23: "Telnet", 80: "HTTP", 3389: "RDP", 5432: "Database", 8080: "Dev HTTP", 1514: "Agent", 9100: "Collector" };
const CRITICAL = ["web-01:80", "db-01:5432"];

export default function ServerDefense() {
  const { lab, user } = useLab();
  const { run } = useAction();
  const [fw, setFw] = useState({ node: "test-01", port: 21 });
  const isBlue = user?.role === "blue";
  const managed = lab?.nodes.filter((n) => ["web-01", "db-01", "test-01"].includes(n.id)) ?? [];
  return (
    <div className="space-y-5">
      <PageHeader title="Защита серверов" subtitle="Отключайте лишние службы, управляйте межсетевым экраном и применяйте исправления. Изменения сразу применяются на серверах лаборатории и видны обоим игрокам."
        icon={<Server className="h-5 w-5" />} accent="azure" />
      <div className="grid gap-5 lg:grid-cols-3">
        {managed.map((n) => (
          <Panel key={n.id} title={<span className="font-mono">{n.id} <span className="text-ink-400">{n.ip}</span></span>} icon={<Dot tone={n.online ? (n.compromised ? "red" : "green") : "gray"} pulse={n.online} />}
            right={n.compromised ? <Badge tone="red">взломан</Badge> : <Badge>{n.name}</Badge>}>
            <div className="label mb-2">Службы</div>
            {n.ports.map((p) => {
              const id = `${n.id}:${p}`;
              const off = n.services_off.includes(String(p));
              const crit = CRITICAL.includes(id);
              return (
                <div key={p} className="flex items-center justify-between border-b border-ink-800 py-2 text-sm">
                  <div><span className="font-mono text-white">{p}</span> <span className="text-ink-300">{SERVICE_NAMES[p]}</span>{crit && <Badge tone="amber" className="ml-2">критична для бизнеса</Badge>}</div>
                  <Toggle checked={!off} disabled={!isBlue || crit} onChange={(v) => run("svc" + id, () => api("/api/blue/service", { body: { node: n.id, port: p, enabled: v } }), `${id} ${v ? "запущена" : "остановлена"}`)} />
                </div>);
            })}
            <div className="mt-3 flex items-center gap-2 text-xs text-ink-400"><ShieldCheck className="h-3.5 w-3.5" />правил межсетевого экрана: {n.firewall_rules}{n.open_issues ? ` · известных открытых проблем: ${n.open_issues}` : ""}</div>
          </Panel>
        ))}
      </div>
      <div className="grid gap-5 xl:grid-cols-2">
        <Panel title="Межсетевой экран периметра (fw-01)" icon={<Flame className="h-4 w-4" />}>
          <div className="mb-3 flex items-center justify-between rounded-lg border border-ink-700 bg-ink-950/50 p-3">
            <div><div className="text-sm font-medium text-white">WAF — защита веб-приложения</div><div className="text-xs text-ink-400">Блокирует SQL-инъекции и XSS по сигнатурам перед web-01</div></div>
            <Toggle checked={!!lab?.waf} disabled={!isBlue} onChange={(v) => run("waf", () => api("/api/blue/waf", { body: { enabled: v } }), `WAF ${v ? "включён" : "выключен"}`)} />
          </div>
          <div className="flex flex-wrap gap-2">
            <select className="input !w-36" value={fw.node} onChange={(e) => setFw({ node: e.target.value, port: lab?.nodes.find((n) => n.id === e.target.value)?.ports[0] ?? 0 })}>{["web-01", "db-01", "test-01", "hp-01"].map((n) => <option key={n}>{n}</option>)}</select>
            <select className="input !w-36" value={fw.port} onChange={(e) => setFw({ ...fw, port: +e.target.value })}>
              {(lab?.nodes.find((n) => n.id === fw.node)?.ports ?? []).map((p) => <option key={p} value={p}>{p} {SERVICE_NAMES[p]}</option>)}<option value={0}>все порты</option>
            </select>
            <button className="btn-blue" disabled={!isBlue} onClick={() => run("fw", () => api("/api/blue/firewall", { body: fw }), "Правило межсетевого экрана применено")}><Plus className="h-4 w-4" /> Запретить из operator-net</button>
          </div>
          <table className="tbl mt-3"><thead><tr><th>#</th><th>Правило</th><th>Кто</th><th /></tr></thead><tbody>
            {lab?.firewall.map((r) => (
              <tr key={r.id}><td className="font-mono">{r.id}</td><td className="font-mono text-xs">ЗАПРЕТ tcp operator-net → {r.node}:{r.port || "*"}{r.auto && <Badge className="ml-2">исправление</Badge>}</td><td className="text-xs">{r.by}</td>
                <td className="text-right">{isBlue && !r.auto && <button className="text-ink-400 hover:text-threat" onClick={() => run("fwdel", () => api(`/api/blue/firewall/${r.id}`, { method: "DELETE" }), "Правило удалено")}><Trash2 className="h-4 w-4" /></button>}</td></tr>
            ))}
            {!lab?.firewall.length && <tr><td colSpan={4} className="text-center text-ink-400">Политика по умолчанию: разрешить</td></tr>}
          </tbody></table>
          <p className="mt-2 text-xs text-ink-400">Критичные для бизнеса службы (web-01:80, db-01:5432 для приложения) блокировать нельзя — устраняйте причину. Закрыть db-01:5432 от сети операторов можно исправлением <i>restrict_db_network</i>.</p>
        </Panel>
        <Panel title="Что нужно исправить" bodyClass="max-h-[560px] overflow-y-auto"><RemediationList /></Panel>
      </div>
    </div>
  );
}
