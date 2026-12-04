import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Bar, BarChart, CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { BarChart3, ClipboardList, History, Medal, ThumbsDown, ThumbsUp, Trophy, UserRound, Users } from "lucide-react";
import { api } from "../lib/api";
import { useLab } from "../lib/store";
import { DIFF_RU, LEVEL_RU, MODE_RU, type AiLevel } from "../lib/game";
import { RESULT_RU, achIcon, type Profile as P } from "../lib/progress";
import { Badge, Empty, PageHeader, Panel, Progress, Spinner, Tip, cx } from "../components/ui";

const TT = { contentStyle: { background: "#0b1220", border: "1px solid #1f2a3d", borderRadius: 8, fontSize: 12 } };

export default function Profile({ data, title }: { data?: P; title?: string }) {
  const [p, setP] = useState<P | null>(data ?? null);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => { if (!data) api<P>("/api/progress/me").then(setP).catch((e) => setErr(e.message)); }, [data]);
  if (err) return <Panel><Empty>{err}</Empty></Panel>;
  if (!p) return <div className="grid h-64 place-items-center"><Spinner className="h-6 w-6 text-neon" /></div>;
  const t = p.totals;
  const own = !data;
  const topicBars = [
    ...p.topics.red.map((x) => ({ name: x.title, "Атака: найдено": x.exploited ?? 0, "Атака: всего": x.seen })),
  ];
  const blueBars = p.topics.blue.map((x) => ({ name: x.title, "Закрыто до взлома": x.fixed_first ?? 0, "Пропущено (взломано)": x.missed ?? 0 }));
  return (
    <div className="space-y-5 animate-fadeIn">
      <PageHeader title={title ?? "Мой профиль"} subtitle={`${p.user.display_name} · @${p.user.username}`} icon={<UserRound />} />

      <section className="grid gap-4 lg:grid-cols-[1.2fr_1fr]">
        <div className="panel p-5">
          <div className="flex flex-wrap items-center gap-4">
            <div className="grid h-16 w-16 place-items-center rounded-2xl border border-neon/40 bg-neon/10 font-mono text-2xl font-black text-neon">{p.rank.level}</div>
            <div className="min-w-0 flex-1">
              <div className="label">Ранг</div>
              <div className="text-2xl font-bold text-white">{p.rank.title}</div>
              <div className="mt-2"><Progress value={p.rank.progress} /></div>
              <div className="mt-1 text-xs text-ink-300">
                {p.rank.next ? <>{p.rank.xp} XP · до ранга «{p.rank.next_title}» осталось {p.rank.next - p.rank.xp} XP</> : <>{p.rank.xp} XP · высший ранг достигнут</>}
              </div>
            </div>
            <Tip text="Рейтинг Эло меняется только в Cyber War между людьми">
              <div className="text-center"><div className="label">Рейтинг</div><div className="font-mono text-2xl font-bold text-white">{p.user.rating}</div></div>
            </Tip>
          </div>
        </div>
        <div className="grid grid-cols-3 gap-3">
          <Mini label="Игр" value={t.games} />
          <Mini label="Победы" value={t.wins} tone="text-neon" />
          <Mini label="Поражения" value={t.losses} tone="text-threat" />
          <Mini label="Флагов" value={t.flags} />
          <Mini label="Уроков" value={`${t.lessons_passed}/${t.lessons_total}`} />
          <Mini label="Достижений" value={`${t.achievements}/${t.achievements_total}`} tone="text-amber" />
        </div>
      </section>

      <div className="grid gap-4 lg:grid-cols-2">
        <Panel title="Сильные и слабые темы" icon={<BarChart3 />}>
          {p.topics.note && <div className="mb-3 rounded-lg border border-amber/30 bg-amber/5 p-3 text-sm text-amber">{p.topics.note}</div>}
          {p.topics.weak.length > 0 && <div className="mb-3 space-y-1.5">
            {p.topics.weak.map((w) => <div key={w} className="flex gap-2 text-sm text-ink-100"><ThumbsDown className="mt-0.5 h-4 w-4 shrink-0 text-threat" />{w}</div>)}
          </div>}
          {p.topics.strong.length > 0 && <div className="space-y-1.5">
            {p.topics.strong.map((w) => <div key={w} className="flex gap-2 text-sm text-ink-100"><ThumbsUp className="mt-0.5 h-4 w-4 shrink-0 text-neon" />{w}</div>)}
          </div>}
          {p.topics.weak.length > 0 && own && <Link to="/learn" className="btn-ghost mt-4 text-xs">Подтянуть слабые темы в учебнике →</Link>}
        </Panel>
        <Panel title="Очки по играм" icon={<Trophy />}>
          {p.graph.length < 2 ? <Empty>График появится после двух сыгранных игр.</Empty> : (
            <div className="h-56">
              <ResponsiveContainer>
                <LineChart data={p.graph} margin={{ left: -20, right: 8, top: 8 }}>
                  <CartesianGrid stroke="#1f2a3d" strokeDasharray="3 3" />
                  <XAxis dataKey="n" stroke="#5b6b85" fontSize={11} />
                  <YAxis stroke="#5b6b85" fontSize={11} />
                  <Tooltip {...TT} labelFormatter={(n) => `Игра ${n}`} />
                  <Line type="monotone" dataKey="score" name="Очки" stroke="#22f5a0" strokeWidth={2} dot={false} />
                  <Line type="stepAfter" dataKey="wins" name="Побед всего" stroke="#3b8cff" strokeWidth={2} dot={false} />
                </LineChart>
              </ResponsiveContainer>
            </div>
          )}
        </Panel>
      </div>

      {(topicBars.length > 0 || blueBars.length > 0) && (
        <div className="grid gap-4 lg:grid-cols-2">
          {topicBars.length > 0 && <Panel title="Атака по темам: найдено из встреченных">
            <TopicChart data={topicBars} keys={[["Атака: всего", "#3a4660"], ["Атака: найдено", "#ff3b5c"]]} />
          </Panel>}
          {blueBars.length > 0 && <Panel title="Защита по темам">
            <TopicChart data={blueBars} keys={[["Закрыто до взлома", "#22f5a0"], ["Пропущено (взломано)", "#ff3b5c"]]} />
          </Panel>}
        </div>
      )}

      <Panel title="Достижения" icon={<Medal />}>
        <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
          {p.achievements.map((a) => (
            <div key={a.key} className={cx("flex gap-3 rounded-xl border p-3", a.unlocked ? "border-amber/40 bg-amber/5" : "border-ink-700 opacity-60")}>
              <div className={cx("grid h-10 w-10 shrink-0 place-items-center rounded-lg", a.unlocked ? "bg-amber/15 text-amber" : "bg-ink-800 text-ink-400")}>{achIcon(a.icon)}</div>
              <div className="min-w-0">
                <div className="font-semibold text-white">{a.title} <span className="font-mono text-[11px] text-ink-400">+{a.xp} XP</span></div>
                <div className="text-xs text-ink-300">{a.desc}</div>
                {a.unlocked && a.ts && <div className="mt-0.5 text-[11px] text-amber">получено {new Date(a.ts).toLocaleDateString("ru-RU")}</div>}
              </div>
            </div>
          ))}
        </div>
      </Panel>

      {own && <MyGroups />}

      <Panel title="История игр" icon={<History />} bodyClass="p-0">
        {p.history.length === 0 ? <Empty>Вы ещё не сыграли ни одной игры.</Empty> : (
          <div className="overflow-x-auto">
            <table className="tbl">
              <thead><tr><th>Дата</th><th>Режим</th><th>Сторона</th><th>Итог</th><th>Счёт</th><th></th></tr></thead>
              <tbody>
                {p.history.map((h) => (
                  <tr key={h.round_id}>
                    <td className="whitespace-nowrap text-xs">{new Date(h.date).toLocaleString("ru-RU", { dateStyle: "short", timeStyle: "short" })}</td>
                    <td>{MODE_RU[h.mode as keyof typeof MODE_RU] ?? h.mode}{h.ai_level ? ` · ИИ ${LEVEL_RU[h.ai_level as AiLevel]}` : ""}<div className="text-[11px] text-ink-400">{DIFF_RU[h.difficulty]}</div></td>
                    <td className={h.side === "red" ? "text-threat" : "text-azure"}>{h.side === "red" ? "атака" : "защита"}</td>
                    <td><Badge tone={h.result === "win" ? "green" : h.result === "loss" ? "red" : "neutral"}>{RESULT_RU[h.result]}</Badge></td>
                    <td className="font-mono">{h.score} : {h.opp_score}</td>
                    <td><Link className="text-xs text-ink-300 hover:text-neon" to={`/result/${h.round_id}`}>разбор →</Link></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
    </div>
  );
}

function Mini({ label, value, tone }: { label: string; value: string | number; tone?: string }) {
  return <div className="panel p-3 text-center"><div className="label">{label}</div><div className={cx("font-mono text-2xl font-bold", tone ?? "text-white")}>{value}</div></div>;
}

function TopicChart({ data, keys }: { data: any[]; keys: [string, string][] }) {
  return (
    <div style={{ height: Math.max(160, data.length * 34) }}>
      <ResponsiveContainer>
        <BarChart data={data} layout="vertical" margin={{ left: 10, right: 10 }}>
          <XAxis type="number" stroke="#5b6b85" fontSize={11} allowDecimals={false} />
          <YAxis type="category" dataKey="name" width={150} stroke="#5b6b85" fontSize={11} />
          <Tooltip {...TT} />
          {keys.map(([k, c]) => <Bar key={k} dataKey={k} fill={c} radius={[0, 4, 4, 0]} />)}
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

interface MyGroup { group: { id: number; name: string; teacher: string }; assignments: { id: number; title: string; kind: string; target: string; target_title: string; note: string; due: string | null; done: boolean; late: boolean }[] }

function MyGroups() {
  const { notify } = useLab();
  const [groups, setGroups] = useState<MyGroup[] | null>(null);
  const [code, setCode] = useState("");
  const load = () => api<MyGroup[]>("/api/progress/assignments").then(setGroups).catch(() => setGroups([]));
  useEffect(() => { load(); }, []);
  const join = async () => {
    try {
      const r = await api<{ group: { name: string } }>("/api/progress/groups/join", { body: { code } });
      notify("ok", `Вы вступили в группу «${r.group.name}»`); setCode(""); load();
    } catch (e: any) { notify("err", e.message); }
  };
  const link = (a: MyGroup["assignments"][number]) => a.kind === "lesson" ? `/learn/${a.target}` : a.kind === "daily" ? "/daily" : "/";
  return (
    <Panel title="Мои учебные группы и задания" icon={<Users />}>
      <form className="mb-4 flex flex-wrap gap-2" onSubmit={(e) => { e.preventDefault(); join(); }}>
        <input className="input max-w-[220px] font-mono uppercase" placeholder="Код группы" value={code} onChange={(e) => setCode(e.target.value)} maxLength={12} aria-label="Код группы от учителя" />
        <button className="btn-ghost" disabled={code.trim().length < 4}>Вступить в группу</button>
        <span className="self-center text-xs text-ink-400">Код выдаёт учитель.</span>
      </form>
      {!groups ? <Spinner /> : groups.length === 0 ? <div className="text-sm text-ink-300">Вы пока не состоите в группах.</div> : groups.map((g) => (
        <div key={g.group.id} className="mb-4">
          <div className="mb-2 text-sm font-semibold text-white">{g.group.name} <span className="font-normal text-ink-400">· учитель {g.group.teacher}</span></div>
          {g.assignments.length === 0 ? <div className="text-xs text-ink-400">Заданий пока нет.</div> : (
            <div className="space-y-1.5">
              {g.assignments.map((a) => (
                <div key={a.id} className="flex flex-wrap items-center gap-2 rounded-lg border border-ink-700 px-3 py-2 text-sm">
                  <ClipboardList className="h-4 w-4 text-ink-300" />
                  <span className="text-white">{a.title}</span>
                  <span className="text-xs text-ink-400">{a.target_title}</span>
                  {a.due && <span className="text-xs text-ink-400">срок: {new Date(a.due).toLocaleDateString("ru-RU")}</span>}
                  <span className="ml-auto" />
                  {a.done ? <Badge tone="green">выполнено{a.late ? " с опозданием" : ""}</Badge> : <>
                    {a.late && <Badge tone="red">просрочено</Badge>}
                    <Link to={link(a)} className="text-xs text-neon hover:underline">выполнить →</Link>
                  </>}
                </div>
              ))}
            </div>
          )}
        </div>
      ))}
    </Panel>
  );
}
