import { useEffect, useState } from "react";
import { Area, AreaChart, CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Activity, Crown, Gauge, Play, Radio, Server, ShieldCheck, Square, Trophy, Users } from "lucide-react";
import { api } from "../lib/api";
import { useAction, useLab, useStream } from "../lib/store";
import { fmtTime } from "../lib/format";
import type { LabEvent, User } from "../lib/types";
import NetworkMap from "../components/NetworkMap";
import { Badge, Dot, Empty, PageHeader, Panel, Progress, SevBadge, Stat, TeamBadge, cx } from "../components/ui";

export const chartTooltip = {
  contentStyle: { background: "#090c11", border: "1px solid #1e2835", borderRadius: 8, fontSize: 12 },
  labelStyle: { color: "#aab7c8" },
};

export function EventRow({ e }: { e: LabEvent }) {
  const color = e.team === "red" ? "border-threat" : e.team === "blue" ? "border-azure" : e.team === "lab" ? "border-amber" : "border-ink-500";
  return (
    <div className={cx("animate-fadeIn border-l-2 py-1.5 pl-3", color)}>
      <div className="flex items-center gap-2 text-[11px] text-ink-400">
        <span className="font-mono">{fmtTime(e.ts)}</span>
        <TeamBadge team={e.team} />
        {e.node && <span className="font-mono text-ink-300">{e.node}</span>}
        {e.severity !== "info" && <SevBadge sev={e.severity} />}
      </div>
      <div className="mt-0.5 text-[13px] text-ink-100">{e.title}{e.actor && <span className="text-ink-400"> · {e.actor}</span>}</div>
    </div>
  );
}

export function RoundControl() {
  const { lab, user } = useLab();
  const { run, busy } = useAction();
  const [difficulty, setDifficulty] = useState("normal");
  const [minutes, setMinutes] = useState(30);
  if (lab?.round)
    return (
      <button className="btn-ghost" disabled={busy === "stop"} onClick={() => confirm("End the current round now?") && run("stop", () => api("/api/lab/round/stop", { method: "POST" }), "Round finished")}>
        <Square className="h-4 w-4 text-threat" /> End round
      </button>
    );
  return (
    <div className="flex items-center gap-2">
      <select className="input !w-auto" value={difficulty} onChange={(e) => setDifficulty(e.target.value)}>
        <option value="easy">Easy · 5 issues</option><option value="normal">Normal · 7 issues</option><option value="hard">Hard · 10 issues</option>
      </select>
      <select className="input !w-auto" value={minutes} onChange={(e) => setMinutes(+e.target.value)}>
        {[10, 20, 30, 45, 60, 90].map((m) => <option key={m} value={m}>{m} min</option>)}
      </select>
      <button className="btn-primary" disabled={busy === "start" || user?.role === undefined}
        onClick={() => run("start", () => api("/api/lab/round/start", { body: { difficulty, minutes } }), "Round started — the lab has been re-generated")}>
        <Play className="h-4 w-4" /> Start round
      </button>
    </div>
  );
}

export default function Dashboard() {
  const { lab, events, user, players } = useLab();
  const [stats, setStats] = useState<{ activity: any[]; score_timeline: any[] }>({ activity: [], score_timeline: [] });
  const [board, setBoard] = useState<User[]>([]);
  const load = () => {
    api("/api/lab/stats").then(setStats).catch(() => {});
    api<User[]>("/api/lab/leaderboard").then(setBoard).catch(() => {});
  };
  useEffect(() => { load(); const iv = window.setInterval(load, 15000); return () => window.clearInterval(iv); }, []);
  useStream("score", load);
  useStream("round", load);

  const online = lab?.nodes.filter((n) => n.online).length ?? 0;
  const total = lab?.nodes.length ?? 0;
  const sec = lab?.security_score ?? 0;
  const timeline = stats.score_timeline.map((s) => ({ ...s, t: fmtTime(s.t) }));

  return (
    <div className="space-y-5">
      <PageHeader title="Mission Control" subtitle={`Welcome back, ${user?.display_name}. Shared range state is synchronised live between both operators.`}
        icon={<Gauge className="h-5 w-5" />} right={<RoundControl />} />

      <div className="grid grid-cols-2 gap-3 lg:grid-cols-6">
        <Stat label="Red score" value={lab?.scores.red ?? 0} tone="red" icon={<Activity className="h-4 w-4" />} sub={lab?.round?.players?.red ?? "—"} />
        <Stat label="Blue score" value={lab?.scores.blue ?? 0} tone="blue" icon={<ShieldCheck className="h-4 w-4" />} sub={lab?.round?.players?.blue ?? "—"} />
        <Stat label="Security posture" value={`${sec}%`} tone={sec > 70 ? "green" : sec > 40 ? "amber" : "red"} sub={<Progress value={sec} tone={sec > 70 ? "green" : sec > 40 ? "amber" : "red"} />} />
        <Stat label="Lab nodes" value={`${online}/${total}`} tone={online === total ? "green" : "amber"} icon={<Server className="h-4 w-4" />} sub={`mode: ${lab?.lab_mode ?? "—"}`} />
        <Stat label="Operators online" value={players.length} icon={<Users className="h-4 w-4" />} sub={players.map((p) => p.display_name).join(", ") || "—"} />
        <Stat label="Round" value={lab?.round ? `#${lab.round.id}` : "Lobby"} tone={lab?.round ? "green" : "neutral"} sub={lab?.round ? `${lab.round.difficulty} · ${lab.round.vulns_total} planted issues` : "start a round to score"} />
      </div>

      <div className="grid gap-5 xl:grid-cols-[1.6fr_1fr]">
        <Panel title="Live infrastructure" icon={<Radio className="h-4 w-4" />} bodyClass="p-2" right={<Badge tone="green"><Dot pulse /> streaming</Badge>}>
          <NetworkMap height={430} />
        </Panel>
        <Panel title="Live activity" icon={<Activity className="h-4 w-4" />} bodyClass="max-h-[470px] space-y-1 overflow-y-auto"
          right={<span className="font-mono text-xs text-ink-400">{events.length} events</span>}>
          {events.length ? events.slice(0, 60).map((e) => <EventRow key={e.id} e={e} />) : <Empty>No activity yet. Start a round and begin operations.</Empty>}
        </Panel>
      </div>

      <div className="grid gap-5 xl:grid-cols-2">
        <Panel title="Operations per minute (last 30 min)" icon={<Activity className="h-4 w-4" />}>
          <div className="h-60">
            <ResponsiveContainer>
              <AreaChart data={stats.activity}>
                <defs>
                  {[["r", "#ff3b5c"], ["b", "#3b8cff"], ["l", "#ffb020"]].map(([id, c]) => (
                    <linearGradient key={id} id={`g${id}`} x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor={c} stopOpacity={0.5} /><stop offset="100%" stopColor={c} stopOpacity={0} /></linearGradient>
                  ))}
                </defs>
                <CartesianGrid stroke="#1e2835" strokeDasharray="3 3" />
                <XAxis dataKey="t" stroke="#4b5b70" fontSize={11} interval={4} />
                <YAxis stroke="#4b5b70" fontSize={11} allowDecimals={false} />
                <Tooltip {...chartTooltip} />
                <Area type="monotone" dataKey="red" stroke="#ff3b5c" fill="url(#gr)" strokeWidth={2} />
                <Area type="monotone" dataKey="blue" stroke="#3b8cff" fill="url(#gb)" strokeWidth={2} />
                <Area type="monotone" dataKey="lab" stroke="#ffb020" fill="url(#gl)" strokeWidth={1.5} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </Panel>
        <Panel title="Score race (current round)" icon={<Trophy className="h-4 w-4" />}>
          <div className="h-60">
            {timeline.length > 1 ? (
              <ResponsiveContainer>
                <LineChart data={timeline}>
                  <CartesianGrid stroke="#1e2835" strokeDasharray="3 3" />
                  <XAxis dataKey="t" stroke="#4b5b70" fontSize={11} />
                  <YAxis stroke="#4b5b70" fontSize={11} />
                  <Tooltip {...chartTooltip} />
                  <Line type="stepAfter" dataKey="red" stroke="#ff3b5c" strokeWidth={2.5} dot={false} />
                  <Line type="stepAfter" dataKey="blue" stroke="#3b8cff" strokeWidth={2.5} dot={false} />
                </LineChart>
              </ResponsiveContainer>
            ) : <Empty icon={<Trophy className="h-6 w-6" />}>No points scored in this round yet.</Empty>}
          </div>
        </Panel>
      </div>

      <Panel title="Operator leaderboard" icon={<Crown className="h-4 w-4" />} bodyClass="p-0">
        <table className="tbl">
          <thead><tr><th>#</th><th>Operator</th><th>Team</th><th>Level</th><th>XP</th><th>Rating</th><th>W / L / D</th></tr></thead>
          <tbody>
            {board.map((u, i) => (
              <tr key={u.id}>
                <td className="font-mono text-ink-400">{i + 1}</td>
                <td className="font-medium text-white">{u.display_name} <span className="text-ink-400">@{u.username}</span></td>
                <td><TeamBadge team={u.role} /></td>
                <td className="font-mono">LVL {u.level}</td>
                <td className="font-mono">{u.xp}</td>
                <td className="font-mono text-neon">{u.rating}</td>
                <td className="font-mono">{u.wins} / {u.losses} / {u.draws}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Panel>
    </div>
  );
}
