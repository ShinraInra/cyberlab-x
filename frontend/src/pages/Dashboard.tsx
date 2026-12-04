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
      <button className="btn-ghost" disabled={busy === "stop"} onClick={() => confirm("Завершить текущую игру сейчас?") && run("stop", () => api("/api/lab/round/stop", { method: "POST" }), "Игра завершена")}>
        <Square className="h-4 w-4 text-threat" /> Завершить игру
      </button>
    );
  return (
    <div className="flex items-center gap-2">
      <select className="input !w-auto" value={difficulty} onChange={(e) => setDifficulty(e.target.value)}>
        <option value="easy">Лёгкая · 5 уязвимостей</option><option value="normal">Средняя · 7 уязвимостей</option><option value="hard">Сложная · 10 уязвимостей</option>
      </select>
      <select className="input !w-auto" value={minutes} onChange={(e) => setMinutes(+e.target.value)}>
        {[10, 20, 30, 45, 60, 90].map((m) => <option key={m} value={m}>{m} мин</option>)}
      </select>
      <button className="btn-primary" disabled={busy === "start" || user?.role === undefined}
        onClick={() => run("start", () => api("/api/lab/round/start", { body: { difficulty, minutes } }), "Игра началась — лаборатория создана заново")}>
        <Play className="h-4 w-4" /> Начать игру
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
      <PageHeader title="Панель игры" subtitle={`С возвращением, ${user?.display_name}. Состояние лаборатории синхронизируется между игроками в реальном времени.`}
        icon={<Gauge className="h-5 w-5" />} right={<RoundControl />} />

      <div className="grid grid-cols-2 gap-3 lg:grid-cols-6">
        <Stat label="Очки Red" value={lab?.scores.red ?? 0} tone="red" icon={<Activity className="h-4 w-4" />} sub={lab?.round?.players?.red ?? "—"} />
        <Stat label="Очки Blue" value={lab?.scores.blue ?? 0} tone="blue" icon={<ShieldCheck className="h-4 w-4" />} sub={lab?.round?.players?.blue ?? "—"} />
        <Stat label="Защищённость" value={`${sec}%`} tone={sec > 70 ? "green" : sec > 40 ? "amber" : "red"} sub={<Progress value={sec} tone={sec > 70 ? "green" : sec > 40 ? "amber" : "red"} />} />
        <Stat label="Узлы лаборатории" value={`${online}/${total}`} tone={online === total ? "green" : "amber"} icon={<Server className="h-4 w-4" />} sub={`режим: ${lab?.lab_mode ?? "—"}`} />
        <Stat label="Игроков в сети" value={players.length} icon={<Users className="h-4 w-4" />} sub={players.map((p) => p.display_name).join(", ") || "—"} />
        <Stat label="Игра" value={lab?.round ? `#${lab.round.id}` : "Нет"} tone={lab?.round ? "green" : "neutral"} sub={lab?.round ? `${({ easy: "лёгкая", normal: "средняя", hard: "сложная" } as Record<string, string>)[lab.round.difficulty] ?? lab.round.difficulty} · уязвимостей: ${lab.round.vulns_total}` : "начните игру, чтобы набирать очки"} />
      </div>

      <div className="grid gap-5 xl:grid-cols-[1.6fr_1fr]">
        <Panel title="Инфраструктура в реальном времени" icon={<Radio className="h-4 w-4" />} bodyClass="p-2" right={<Badge tone="green"><Dot pulse /> онлайн</Badge>}>
          <NetworkMap height={430} />
        </Panel>
        <Panel title="Лента событий" icon={<Activity className="h-4 w-4" />} bodyClass="max-h-[470px] space-y-1 overflow-y-auto"
          right={<span className="font-mono text-xs text-ink-400">событий: {events.length}</span>}>
          {events.length ? events.slice(0, 60).map((e) => <EventRow key={e.id} e={e} />) : <Empty>Событий пока нет. Начните игру.</Empty>}
        </Panel>
      </div>

      <div className="grid gap-5 xl:grid-cols-2">
        <Panel title="Действий в минуту (последние 30 мин)" icon={<Activity className="h-4 w-4" />}>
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
                <Area type="monotone" dataKey="red" name="Red" stroke="#ff3b5c" fill="url(#gr)" strokeWidth={2} />
                <Area type="monotone" dataKey="blue" name="Blue" stroke="#3b8cff" fill="url(#gb)" strokeWidth={2} />
                <Area type="monotone" dataKey="lab" name="Лаборатория" stroke="#ffb020" fill="url(#gl)" strokeWidth={1.5} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </Panel>
        <Panel title="Гонка очков (текущая игра)" icon={<Trophy className="h-4 w-4" />}>
          <div className="h-60">
            {timeline.length > 1 ? (
              <ResponsiveContainer>
                <LineChart data={timeline}>
                  <CartesianGrid stroke="#1e2835" strokeDasharray="3 3" />
                  <XAxis dataKey="t" stroke="#4b5b70" fontSize={11} />
                  <YAxis stroke="#4b5b70" fontSize={11} />
                  <Tooltip {...chartTooltip} />
                  <Line type="stepAfter" dataKey="red" name="Red" stroke="#ff3b5c" strokeWidth={2.5} dot={false} />
                  <Line type="stepAfter" dataKey="blue" name="Blue" stroke="#3b8cff" strokeWidth={2.5} dot={false} />
                </LineChart>
              </ResponsiveContainer>
            ) : <Empty icon={<Trophy className="h-6 w-6" />}>В этой игре очков пока нет.</Empty>}
          </div>
        </Panel>
      </div>

      <Panel title="Таблица игроков" icon={<Crown className="h-4 w-4" />} bodyClass="p-0">
        <table className="tbl">
          <thead><tr><th>#</th><th>Игрок</th><th>Команда</th><th>Уровень</th><th>XP</th><th>Рейтинг</th><th>П / П / Н</th></tr></thead>
          <tbody>
            {board.map((u, i) => (
              <tr key={u.id}>
                <td className="font-mono text-ink-400">{i + 1}</td>
                <td className="font-medium text-white">{u.display_name} <span className="text-ink-400">@{u.username}</span></td>
                <td><TeamBadge team={u.role} /></td>
                <td className="font-mono">ур. {u.level}</td>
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
