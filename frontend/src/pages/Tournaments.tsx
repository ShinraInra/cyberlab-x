import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Crown, Medal, Play, Plus, Swords, Trophy, Users } from "lucide-react";
import { api } from "../lib/api";
import { useLab, useStream } from "../lib/store";
import { DIFF_RU } from "../lib/game";
import { Badge, Empty, Field, PageHeader, Panel, Spinner, cx } from "../components/ui";

interface Pl { id: number; name: string }
interface Match {
  id: number; stage: number; slot: number; status: string; p1: Pl | null; p2: Pl | null; p1_wins: number; p2_wins: number;
  winner_id: number | null; games: { round_id: number; red_id: number; blue_id: number; winner_id: number | null }[];
  next_red_id: number | null; wins_needed: number;
}
interface T {
  id: number; name: string; status: string; wins_needed: number; series: string; difficulty: string; minutes: number;
  created_by: number; creator: string; winner: string | null; players: Pl[]; stages: number; matches: Match[];
}
interface Season { month: string; current: boolean; months: string[]; rules: string[]; table: { place: number; user: string; user_id: number; rank: string; points: number; games: number; wins: number; flags: number; lessons: number }[] }

const STATUS_RU: Record<string, string> = { open: "регистрация", running: "идёт", finished: "завершён" };
const MONTHS = ["январь", "февраль", "март", "апрель", "май", "июнь", "июль", "август", "сентябрь", "октябрь", "ноябрь", "декабрь"];
const monthName = (m: string) => `${MONTHS[+m.slice(5) - 1]} ${m.slice(0, 4)}`;

export default function Tournaments() {
  const [tab, setTab] = useState<"season" | "tournaments">("season");
  return (
    <div className="space-y-5 animate-fadeIn">
      <PageHeader title="Сезоны и турниры" subtitle="Месячный рейтинг и турниры на выбывание с сериями игр и сменой сторон" icon={<Trophy />} />
      <div className="flex flex-wrap gap-2" role="tablist">
        <button role="tab" aria-selected={tab === "season"} className={tab === "season" ? "btn-primary" : "btn-ghost"} onClick={() => setTab("season")}><Medal className="h-4 w-4" /> Рейтинг сезона</button>
        <button role="tab" aria-selected={tab === "tournaments"} className={tab === "tournaments" ? "btn-primary" : "btn-ghost"} onClick={() => setTab("tournaments")}><Swords className="h-4 w-4" /> Турниры</button>
      </div>
      {tab === "season" ? <SeasonView /> : <TournamentList />}
    </div>
  );
}

function SeasonView() {
  const { user } = useLab();
  const [month, setMonth] = useState<string | undefined>();
  const [s, setS] = useState<Season | null>(null);
  useEffect(() => { api<Season>(`/api/progress/season${month ? `?month=${month}` : ""}`).then(setS).catch(() => {}); }, [month]);
  if (!s) return <Spinner />;
  return (
    <div className="grid grid-cols-[minmax(0,1fr)] gap-4 lg:grid-cols-[minmax(0,1fr)_320px]">
      <Panel title={`Сезон: ${monthName(s.month)}${s.current ? " (текущий)" : ""}`} bodyClass="p-0"
        right={<select className="input !w-auto !py-1 text-xs" value={s.month} onChange={(e) => setMonth(e.target.value)} aria-label="Месяц сезона">
          {s.months.map((m) => <option key={m} value={m}>{monthName(m)}</option>)}</select>}>
        {s.table.length === 0 ? <Empty>В этом месяце ещё нет результатов.</Empty> : (
          <div className="overflow-x-auto">
            <table className="tbl">
              <thead><tr><th>Место</th><th>Игрок</th><th>Очки</th><th>Игр</th><th>Побед</th><th>Флагов</th><th>Уроков</th></tr></thead>
              <tbody>
                {s.table.map((r) => (
                  <tr key={r.user_id} className={r.user_id === user?.id ? "bg-neon/5" : ""}>
                    <td className="font-mono">{r.place <= 3 ? <Crown className={cx("inline h-4 w-4", r.place === 1 ? "text-amber" : "text-ink-300")} /> : r.place}</td>
                    <td><div className="text-white">{r.user}</div><div className="text-[11px] text-ink-400">{r.rank}</div></td>
                    <td className="font-mono font-bold text-neon">{r.points}</td>
                    <td className="font-mono">{r.games}</td><td className="font-mono">{r.wins}</td><td className="font-mono">{r.flags}</td><td className="font-mono">{r.lessons}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
      <Panel title="Как начисляются очки сезона">
        <ul className="space-y-1.5 text-sm text-ink-200">{s.rules.map((r) => <li key={r}>• {r}</li>)}</ul>
        <div className="mt-3 text-xs text-ink-400">Каждый месяц — новый сезон. Прошлые сезоны можно посмотреть в списке месяцев.</div>
      </Panel>
    </div>
  );
}

function TournamentList() {
  const { user, notify } = useLab();
  const [list, setList] = useState<T[] | null>(null);
  const [form, setForm] = useState({ name: "", wins_needed: 2, difficulty: "normal", minutes: 15 });
  const load = () => api<T[]>("/api/tournaments").then(setList).catch(() => setList([]));
  useEffect(() => { load(); }, []);
  useStream("tournament", load);
  const create = async () => {
    try { await api("/api/tournaments", { body: form }); setForm({ ...form, name: "" }); notify("ok", "Турнир создан"); load(); }
    catch (e: any) { notify("err", e.message); }
  };
  if (!list) return <Spinner />;
  return (
    <div className="space-y-4">
      <Panel title="Новый турнир" icon={<Plus />}>
        <div className="grid gap-3 sm:grid-cols-4">
          <Field label="Название"><input className="input" value={form.name} maxLength={80} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="Кубок класса" /></Field>
          <Field label="Серия матча" hint="Стороны меняются после каждой игры">
            <select className="input" value={form.wins_needed} onChange={(e) => setForm({ ...form, wins_needed: +e.target.value })}>
              <option value={2}>до 2 побед (Bo3)</option><option value={3}>до 3 побед (Bo5)</option></select></Field>
          <Field label="Сложность"><select className="input" value={form.difficulty} onChange={(e) => setForm({ ...form, difficulty: e.target.value })}>
            {Object.entries(DIFF_RU).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></Field>
          <Field label={`Длина игры: ${form.minutes} мин`}><input type="range" min={5} max={60} step={5} value={form.minutes} onChange={(e) => setForm({ ...form, minutes: +e.target.value })} className="w-full accent-[#22f5a0]" /></Field>
        </div>
        <button className="btn-primary mt-3" disabled={form.name.trim().length < 3} onClick={create}><Plus className="h-4 w-4" /> Создать</button>
      </Panel>
      {list.length === 0 ? <Panel><Empty>Турниров пока нет — создайте первый.</Empty></Panel> : list.map((t) => <TournamentCard key={t.id} t={t} me={user?.id} reload={load} />)}
    </div>
  );
}

function TournamentCard({ t, me, reload }: { t: T; me?: number; reload: () => void }) {
  const { notify, login, user } = useLab();
  const navigate = useNavigate();
  const joined = t.players.some((p) => p.id === me);
  const act = async (path: string, ok: string) => {
    try { await api(`/api/tournaments/${t.id}/${path}`, { method: "POST" }); notify("ok", ok); reload(); } catch (e: any) { notify("err", e.message); }
  };
  const play = async (m: Match) => {
    try {
      const r = await api<any>(`/api/tournaments/${t.id}/matches/${m.id}/play`, { method: "POST" });
      if (r.token) login(r.token, r.user);
      notify("ok", `Игра серии началась: вы играете за ${r.user.role === "red" ? "Red (атака)" : "Blue (защита)"}`);
      navigate(r.user.role === "red" ? "/red" : "/blue");
    } catch (e: any) { notify("err", e.message); }
  };
  const stages = Array.from({ length: t.stages }, (_, i) => i + 1);
  const stageName = (s: number) => s === t.stages ? "Финал" : s === t.stages - 1 ? "Полуфинал" : `Раунд ${s}`;
  return (
    <Panel title={t.name} icon={<Trophy />} right={<Badge tone={t.status === "running" ? "green" : t.status === "finished" ? "amber" : "blue"}>{STATUS_RU[t.status]}</Badge>}>
      <div className="flex flex-wrap items-center gap-3 text-xs text-ink-300">
        <span>Серия: {t.series}</span><span>· {DIFF_RU[t.difficulty]}</span><span>· {t.minutes} мин на игру</span><span>· создал {t.creator}</span>
        <span className="flex items-center gap-1"><Users className="h-3.5 w-3.5" /> {t.players.length}</span>
      </div>
      {t.winner && <div className="mt-3 flex items-center gap-2 text-lg font-bold text-amber"><Crown className="h-5 w-5" /> Чемпион: {t.winner}</div>}
      {t.status === "open" && (
        <div className="mt-3">
          <div className="text-sm text-ink-200">Участники: {t.players.map((p) => p.name).join(", ") || "пока никого"}</div>
          <div className="mt-2 flex flex-wrap gap-2">
            {!joined ? <button className="btn-ghost" disabled={!user || !["red", "blue"].includes(user.role)} onClick={() => act("join", "Вы в турнире")}>Участвовать</button>
              : <button className="btn-ghost" onClick={() => act("leave", "Вы вышли из турнира")}>Выйти</button>}
            {(t.created_by === me || user?.role === "admin") && <button className="btn-primary" disabled={t.players.length < 2} onClick={() => act("start", "Турнир начался, сетка построена")}>Запустить турнир</button>}
          </div>
        </div>
      )}
      {t.stages > 0 && (
        <div className="mt-4 flex gap-4 overflow-x-auto pb-2">
          {stages.map((s) => (
            <div key={s} className="flex min-w-[230px] flex-col justify-around gap-3">
              <div className="label text-center">{stageName(s)}</div>
              {t.matches.filter((m) => m.stage === s).map((m) => {
                const mine = me !== undefined && (m.p1?.id === me || m.p2?.id === me);
                return (
                  <div key={m.id} className={cx("rounded-xl border p-2.5", mine ? "border-neon/40" : "border-ink-700", m.status === "playing" && "shadow-neon")}>
                    {[["p1", m.p1, m.p1_wins], ["p2", m.p2, m.p2_wins]].map(([k, p, w]: any) => (
                      <div key={k} className={cx("flex items-center justify-between gap-2 text-sm", m.winner_id && p?.id === m.winner_id ? "font-bold text-neon" : "text-ink-100")}>
                        <span className="truncate">{p?.name ?? (m.status === "done" ? "— (свободный проход)" : "ожидается")}</span>
                        <span className="font-mono">{w}</span>
                      </div>
                    ))}
                    {(m.status === "ready" || m.status === "playing") && (
                      <div className="mt-2 border-t border-ink-700 pt-2 text-[11px] text-ink-300">
                        Игра {m.games.length + (m.status === "playing" ? 0 : 1)}: атакует {m.next_red_id === m.p1?.id ? m.p1?.name : m.p2?.name}
                        {m.status === "ready" && mine && <button className="btn-primary mt-2 w-full !py-1.5 text-xs" onClick={() => play(m)}><Play className="h-3.5 w-3.5" /> Начать игру серии</button>}
                        {m.status === "playing" && <div className="mt-1 text-neon">идёт игра…</div>}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          ))}
        </div>
      )}
    </Panel>
  );
}
