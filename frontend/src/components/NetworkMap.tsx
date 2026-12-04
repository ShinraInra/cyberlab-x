import { useState } from "react";
import { Bug, Database, FlaskConical, Globe, MonitorDot, Shield, Users } from "lucide-react";
import { useLab, useStream } from "../lib/store";
import type { LabNode } from "../lib/types";
import { cx } from "./ui";

const POS: Record<string, [number, number]> = {
  operator: [90, 280], "fw-01": [290, 280], "web-01": [540, 95], "hp-01": [540, 280], "test-01": [540, 450],
  "db-01": [830, 150], "mon-01": [830, 410],
};
const ICON: Record<string, any> = { firewall: Shield, web: Globe, database: Database, test: FlaskConical, honeypot: Bug, monitoring: MonitorDot };

interface Pulse { id: number; from: string; to: string; color: string }

export default function NetworkMap({ selected, onSelect, height = 520 }: {
  selected?: string | null; onSelect?: (id: string) => void; height?: number;
}) {
  const { lab, user } = useLab();
  const [pulses, setPulses] = useState<Pulse[]>([]);
  const [flash, setFlash] = useState<Record<string, number>>({});

  const addPulse = (node: string | null | undefined, color: string) => {
    if (!node || !POS[node]) return;
    const id = Math.random();
    const path: [string, string][] = node === "fw-01" ? [["operator", "fw-01"]] : [["operator", "fw-01"], ["fw-01", node]];
    path.forEach(([from, to], i) =>
      window.setTimeout(() => {
        setPulses((p) => [...p.slice(-30), { id: id + i, from, to, color }]);
        window.setTimeout(() => setPulses((p) => p.filter((x) => x.id !== id + i)), 900);
      }, i * 450));
    setFlash((f) => ({ ...f, [node]: Date.now() }));
  };
  useStream("event", (m) => {
    const e = m.event;
    addPulse(e.node, e.team === "red" ? "#ff3b5c" : e.team === "blue" ? "#3b8cff" : "#ffb020");
  });
  useStream("lablogs", (m) => {
    const nodes = new Set<string>(m.logs.map((l: any) => l.node));
    nodes.forEach((n) => addPulse(n, "#ff3b5c"));
  });

  if (!lab) return <div style={{ height }} className="grid place-items-center text-ink-400">loading topology…</div>;
  const byId: Record<string, LabNode> = Object.fromEntries(lab.nodes.map((n) => [n.id, n]));
  const links: [string, string][] = [["operator", "fw-01"], ...lab.links];

  return (
    <div className="relative w-full overflow-hidden rounded-lg grid-bg" style={{ height }}>
      <svg viewBox="0 0 1000 560" className="h-full w-full" preserveAspectRatio="xMidYMid meet">
        <defs>
          <radialGradient id="glowG"><stop offset="0%" stopColor="#00f5a0" stopOpacity=".35" /><stop offset="100%" stopColor="#00f5a0" stopOpacity="0" /></radialGradient>
          <radialGradient id="glowR"><stop offset="0%" stopColor="#ff3b5c" stopOpacity=".45" /><stop offset="100%" stopColor="#ff3b5c" stopOpacity="0" /></radialGradient>
        </defs>
        {/* subnet frame */}
        <rect x="200" y="30" width="770" height="500" rx="18" fill="none" stroke="#2a3747" strokeDasharray="4 6" />
        <text x="215" y="52" className="fill-ink-400 font-mono" fontSize="12">УЧЕБНАЯ СЕТЬ 10.66.0.0/24 · внутренняя · без выхода в интернет</text>

        {links.map(([a, b]) => {
          const [x1, y1] = POS[a]; const [x2, y2] = POS[b];
          const n = byId[b];
          const hot = n?.under_attack || n?.compromised;
          const down = (n && !n.online) || (byId[a] && !byId[a].online);
          return (
            <line key={a + b} x1={x1} y1={y1} x2={x2} y2={y2} stroke={down ? "#2a3747" : hot ? "#ff3b5c" : a === "operator" ? "#3b8cff" : "#1f6f57"}
              strokeOpacity={down ? 0.6 : 0.8} strokeWidth={hot ? 2 : 1.4} strokeDasharray="6 4" className={down ? "" : "animate-dash"} />
          );
        })}

        {pulses.map((p) => {
          const [x1, y1] = POS[p.from]; const [x2, y2] = POS[p.to];
          return (
            <circle key={p.id} r="5" fill={p.color} style={{ filter: `drop-shadow(0 0 6px ${p.color})` }}>
              <animate attributeName="cx" from={x1} to={x2} dur="0.45s" fill="freeze" />
              <animate attributeName="cy" from={y1} to={y2} dur="0.45s" fill="freeze" />
            </circle>
          );
        })}

        {/* operator net */}
        <g transform={`translate(${POS.operator[0]},${POS.operator[1]})`}>
          <circle r="34" fill="#0c1016" stroke="#3b8cff" strokeWidth="1.5" />
          <foreignObject x="-12" y="-12" width="24" height="24"><Users className="h-6 w-6 text-azure" /></foreignObject>
          <text y="56" textAnchor="middle" className="fill-ink-100" fontSize="13" fontWeight="600">Игроки</text>
          <text y="72" textAnchor="middle" className="fill-ink-400 font-mono" fontSize="11">players (browser)</text>
        </g>

        {lab.nodes.map((n) => {
          const [x, y] = POS[n.id];
          const Icon = ICON[n.kind] ?? Shield;
          const color = !n.online ? "#4b5b70" : n.compromised ? "#ff3b5c" : n.under_attack ? "#ffb020" : n.kind === "honeypot" ? "#c084fc" : "#00f5a0";
          const flashing = Date.now() - (flash[n.id] ?? 0) < 1200;
          const isSel = selected === n.id;
          const openPorts = Object.entries(n.live_ports || {}).filter(([, v]) => v).map(([p]) => p);
          return (
            <g key={n.id} transform={`translate(${x},${y})`} className="cursor-pointer" onClick={() => onSelect?.(n.id)}>
              {(n.compromised || n.under_attack) && <circle r="60" fill="url(#glowR)" />}
              {!n.compromised && !n.under_attack && n.online && <circle r="56" fill="url(#glowG)" opacity=".5" />}
              {(n.compromised || n.under_attack) && (
                <circle r="38" fill="none" stroke={color} strokeWidth="2">
                  <animate attributeName="r" from="38" to="62" dur="1.6s" repeatCount="indefinite" />
                  <animate attributeName="opacity" from=".9" to="0" dur="1.6s" repeatCount="indefinite" />
                </circle>
              )}
              <circle r="38" fill="#0c1016" stroke={color} strokeWidth={isSel ? 3 : 1.8} />
              {flashing && <circle r="44" fill="none" stroke={color} strokeOpacity=".7" strokeWidth="1" />}
              <foreignObject x="-14" y="-14" width="28" height="28">
                <Icon className="h-7 w-7" style={{ color }} />
              </foreignObject>
              {(n.firewall_rules > 0 || n.waf) && (
                <g transform="translate(26,-30)">
                  <circle r="10" fill="#0c1016" stroke="#3b8cff" />
                  <foreignObject x="-6" y="-6" width="12" height="12"><Shield className="h-3 w-3 text-azure" /></foreignObject>
                </g>
              )}
              {user?.role !== "red" && (n.open_issues ?? 0) > 0 && (
                <g transform="translate(-28,-30)"><circle r="10" fill="#ffb020" /><text y="4" textAnchor="middle" fontSize="11" fontWeight="700" fill="#05070a">{n.open_issues}</text></g>
              )}
              <text y="58" textAnchor="middle" className="fill-white" fontSize="13" fontWeight="600">{n.id}</text>
              <text y="74" textAnchor="middle" className="fill-ink-300 font-mono" fontSize="11">{n.ip}</text>
              <text y="89" textAnchor="middle" className={cx("font-mono", n.online ? "fill-ink-400" : "fill-threat")} fontSize="10">
                {!n.online ? "OFFLINE" : n.compromised ? "COMPROMISED" : n.kind === "firewall" ? (n.waf ? "WAF ON" : "gateway") : openPorts.length ? openPorts.join(" · ") : n.name}
              </text>
            </g>
          );
        })}
      </svg>
      <div className="absolute right-3 top-3 flex flex-wrap gap-3 rounded-md border border-ink-700 bg-ink-950/80 px-3 py-1.5 text-[11px] text-ink-300">
        <span className="flex items-center gap-1.5"><i className="h-2 w-2 rounded-full bg-neon" /> healthy</span>
        <span className="flex items-center gap-1.5"><i className="h-2 w-2 rounded-full bg-amber" /> under attack</span>
        <span className="flex items-center gap-1.5"><i className="h-2 w-2 rounded-full bg-threat" /> compromised</span>
        <span className="flex items-center gap-1.5"><i className="h-2 w-2 rounded-full bg-purple-400" /> decoy</span>
        <span className="flex items-center gap-1.5"><i className="h-2 w-2 rounded-full bg-ink-400" /> offline</span>
        <span className="flex items-center gap-1.5"><Shield className="h-3 w-3 text-azure" /> protected</span>
      </div>
    </div>
  );
}
