import { useState } from "react";
import { Network, Server, Shield } from "lucide-react";
import { useLab } from "../lib/store";
import NetworkMap from "../components/NetworkMap";
import { Badge, Dot, Empty, PageHeader, Panel } from "../components/ui";
import { EventRow } from "./Dashboard";

export default function MapPage() {
  const { lab, events, user } = useLab();
  const [sel, setSel] = useState<string | null>("web-01");
  const node = lab?.nodes.find((n) => n.id === sel);
  const nodeEvents = events.filter((e) => e.node === sel).slice(0, 25);
  return (
    <div className="space-y-5">
      <PageHeader title="Карта сети" subtitle="Схема изолированного учебного полигона. Нажмите на узел, чтобы увидеть подробности; вспышки на линиях показывают действия в реальном времени."
        icon={<Network className="h-5 w-5" />} accent="cyan" />
      <div className="grid gap-5 xl:grid-cols-[1fr_380px]">
        <Panel bodyClass="p-2"><NetworkMap selected={sel} onSelect={setSel} height={620} /></Panel>
        <div className="space-y-5">
          <Panel title={node ? `${node.id} · ${node.name}` : "Узел"} icon={<Server className="h-4 w-4" />}
            right={node && <Badge tone={!node.online ? "red" : node.compromised ? "red" : "green"}><Dot tone={!node.online || node.compromised ? "red" : "green"} pulse={node.online} />{!node.online ? "не в сети" : node.compromised ? "взломан" : "в сети"}</Badge>}>
            {node ? (
              <dl className="grid grid-cols-[110px_1fr] gap-y-2 text-sm">
                <dt className="label pt-0.5">IP-адрес</dt><dd className="font-mono text-white">{node.ip}</dd>
                <dt className="label pt-0.5">Платформа</dt><dd className="text-ink-200">{node.os}</dd>
                <dt className="label pt-0.5">Задержка</dt><dd className="font-mono text-ink-200">{node.latency_ms != null ? `${node.latency_ms} мс (агент)` : "—"}</dd>
                <dt className="label pt-0.5">Службы</dt>
                <dd className="flex flex-wrap gap-1.5">
                  {node.kind === "firewall" ? <span className="text-ink-300">шлюз (без открытых служб)</span> :
                    Object.entries(node.live_ports).map(([p, up]) => <Badge key={p} tone={up ? "green" : "neutral"} className="font-mono">{p}{up ? "" : " ✕"}</Badge>)}
                </dd>
                <dt className="label pt-0.5">Защита</dt>
                <dd className="flex flex-wrap gap-1.5">
                  <Badge tone={node.firewall_rules ? "blue" : "neutral"}><Shield className="h-3 w-3" />правил МЭ: {node.firewall_rules}</Badge>
                  {node.waf !== null && <Badge tone={node.waf ? "blue" : "neutral"}>WAF {node.waf ? "вкл" : "выкл"}</Badge>}
                  {node.kind === "honeypot" && <Badge tone="amber">ловушка</Badge>}
                </dd>
                {user?.role !== "red" && node.open_issues !== undefined && (<>
                  <dt className="label pt-0.5">Известные проблемы</dt>
                  <dd><span className="font-mono text-amber">{node.open_issues}</span> открыто · <span className="font-mono text-neon">{node.fixed_issues}</span> исправлено</dd>
                </>)}
              </dl>
            ) : <Empty>Выберите узел на карте.</Empty>}
          </Panel>
          <Panel title="События узла" bodyClass="max-h-[340px] overflow-y-auto space-y-1">
            {nodeEvents.length ? nodeEvents.map((e) => <EventRow key={e.id} e={e} />) : <Empty>Для этого узла нет видимых событий.</Empty>}
          </Panel>
        </div>
      </div>
    </div>
  );
}
