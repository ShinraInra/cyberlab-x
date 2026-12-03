import { useCallback, useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { CheckCircle2, Clock, Flag, Globe2, Lightbulb, Medal, SquareTerminal, Trophy, XCircle } from "lucide-react";
import { api } from "../lib/api";
import { useLab, useStream } from "../lib/store";
import { mmss } from "../lib/format";
import { Badge, Empty, PageHeader, Panel, Progress, Spinner, Tip, cx } from "../components/ui";

interface Challenge { key: string; title: string; node: string; category: string; difficulty: string; points: number; hint: string; solved: boolean; solved_at: string | null; attempts: number }
interface CtfState { active: boolean; round_id?: number; session_id?: string; ends_at?: string; started_at?: string; challenges: Challenge[] }

export default function Ctf() {
  const { notify, lab } = useLab();
  const navigate = useNavigate();
  const [st, setSt] = useState<CtfState | null>(null);
  const [board, setBoard] = useState<{ user: string; points: number; solves: number }[]>([]);
  const [hist, setHist] = useState<{ ts: string; title: string; correct: boolean; points: number }[]>([]);
  const [flags, setFlags] = useState<Record<string, string>>({});
  const [hints, setHints] = useState<Record<string, boolean>>({});
  const [busy, setBusy] = useState<string | null>(null);
  const [now, setNow] = useState(Date.now());

  const load = useCallback(() => {
    api<CtfState>("/api/game/ctf/challenges").then(setSt).catch(() => {});
    api("/api/game/ctf/leaderboard").then(setBoard).catch(() => {});
    api("/api/game/ctf/history").then(setHist).catch(() => {});
  }, []);
  useEffect(() => { load(); const iv = window.setInterval(() => setNow(Date.now()), 1000); return () => window.clearInterval(iv); }, [load]);
  useStream("ctf", load);
  useStream("session", load);

  const submit = async (c: Challenge) => {
    const flag = (flags[c.key] ?? "").trim();
    if (!flag) return;
    setBusy(c.key);
    try {
      const r = await api<{ correct: boolean; message: string }>("/api/game/ctf/submit", { body: { challenge: c.key, flag } });
      notify(r.correct ? "ok" : "err", r.message);
      if (r.correct) setFlags((f) => ({ ...f, [c.key]: "" }));
      load();
    } catch (e: any) { notify("err", e.message); }
    finally { setBusy(null); }
  };

  if (!st) return <div className="grid h-64 place-items-center"><Spinner className="h-6 w-6 text-neon" /></div>;
  const offset = lab?.server_time ? new Date(lab.server_time).getTime() - Date.now() : 0;
  const left = st.ends_at ? (new Date(st.ends_at).getTime() - now - offset) / 1000 : null;
  const solved = st.challenges.filter((c) => c.solved).length;

  return (
    <div className="space-y-5 animate-fadeIn">
      <PageHeader title="CTF Arena" subtitle="Найдите флаги CLX{…} внутри учебных серверов и сдайте их за очки и опыт" icon={<Flag />}
        right={st.active && left !== null ? (
          <div className="flex items-center gap-2 rounded-lg border border-ink-600 px-3 py-1.5 font-mono text-lg text-white"><Clock className="h-4 w-4 text-ink-300" />{mmss(Math.max(0, left))}</div>
        ) : undefined} />

      {!st.active ? (
        <Panel>
          <Empty icon={<Flag />}>
            <div className="space-y-3">
              <div>CTF-игра сейчас не идёт.</div>
              <button className="btn-primary" onClick={() => navigate("/")}>Начать CTF на Battle Arena</button>
            </div>
          </Empty>
        </Panel>
      ) : (
        <>
          <div className="panel flex flex-wrap items-center gap-4 p-4">
            <div className="min-w-[200px] flex-1">
              <div className="mb-1 flex justify-between text-sm"><span className="text-ink-200">Решено заданий</span><span className="font-mono text-neon">{solved} / {st.challenges.length}</span></div>
              <Progress value={(solved / Math.max(1, st.challenges.length)) * 100} />
            </div>
            <div className="text-sm text-ink-300">Инструменты для поиска:</div>
            <Link to="/weblab" className="btn-ghost"><Globe2 className="h-4 w-4" /> Web Security Lab</Link>
            <Link to="/terminal" className="btn-ghost"><SquareTerminal className="h-4 w-4" /> Терминал</Link>
          </div>

          <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
            {st.challenges.map((c) => (
              <div key={c.key} className={cx("panel flex flex-col p-4", c.solved && "border-neon/50 shadow-neon")}>
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="font-semibold text-white">{c.title}</div>
                    <div className="mt-0.5 font-mono text-xs text-ink-300">цель: {c.node}</div>
                  </div>
                  {c.solved ? <CheckCircle2 className="h-6 w-6 shrink-0 text-neon" /> : <span className="font-mono text-lg font-bold text-amber">{c.points}</span>}
                </div>
                <div className="mt-2 flex gap-2">
                  <Badge tone={c.difficulty === "легко" ? "green" : "amber"}>{c.difficulty}</Badge>
                  <Badge>{c.category}</Badge>
                  {c.attempts > 0 && !c.solved && <Tip text="Сколько раз вы отправляли флаг для этого задания"><Badge tone="red">попыток: {c.attempts}</Badge></Tip>}
                </div>
                <button className="mt-3 flex items-center gap-1.5 self-start text-xs text-ink-300 hover:text-amber" onClick={() => setHints((h) => ({ ...h, [c.key]: !h[c.key] }))}>
                  <Lightbulb className="h-3.5 w-3.5" /> {hints[c.key] ? "Скрыть подсказку" : "Показать подсказку"}
                </button>
                {hints[c.key] && <div className="mt-2 rounded-lg border border-amber/30 bg-amber/5 p-2.5 text-sm text-ink-200">{c.hint}</div>}
                <div className="mt-auto pt-4">
                  {c.solved ? (
                    <div className="text-sm text-neon">Решено {c.solved_at && new Date(c.solved_at).toLocaleTimeString()}</div>
                  ) : (
                    <form className="flex gap-2" onSubmit={(e) => { e.preventDefault(); submit(c); }}>
                      <input className="input font-mono" placeholder="CLX{................}" value={flags[c.key] ?? ""} aria-label={`Флаг для задания ${c.title}`}
                        onChange={(e) => setFlags((f) => ({ ...f, [c.key]: e.target.value }))} />
                      <button className="btn-primary shrink-0" disabled={busy === c.key || !(flags[c.key] ?? "").trim()}>
                        {busy === c.key ? <Spinner /> : "Сдать"}
                      </button>
                    </form>
                  )}
                </div>
              </div>
            ))}
          </div>
        </>
      )}

      <div className="grid gap-4 lg:grid-cols-2">
        <Panel title="Таблица лидеров CTF" icon={<Trophy />}>
          <table className="tbl">
            <thead><tr><th>#</th><th>Игрок</th><th>Флагов</th><th>Очки</th></tr></thead>
            <tbody>
              {board.map((b, i) => (
                <tr key={b.user}><td className="font-mono text-ink-400">{i + 1}</td><td>{b.user}</td><td className="font-mono">{b.solves}</td><td className="font-mono text-neon">{b.points}</td></tr>
              ))}
              {!board.length && <tr><td colSpan={4} className="text-ink-400">Ещё никто не сдал ни одного флага.</td></tr>}
            </tbody>
          </table>
        </Panel>
        <Panel title="Моя история попыток" icon={<Medal />}>
          <div className="max-h-72 overflow-y-auto">
            {hist.map((h, i) => (
              <div key={i} className="flex items-center gap-3 border-b border-ink-700/60 px-1 py-2 text-sm">
                {h.correct ? <CheckCircle2 className="h-4 w-4 text-neon" /> : <XCircle className="h-4 w-4 text-threat" />}
                <span className="flex-1">{h.title}</span>
                <span className="font-mono text-xs text-ink-300">{new Date(h.ts).toLocaleString()}</span>
                <span className="w-12 text-right font-mono text-xs text-neon">{h.correct ? `+${h.points}` : ""}</span>
              </div>
            ))}
            {!hist.length && <div className="p-2 text-sm text-ink-400">Попыток пока нет.</div>}
          </div>
        </Panel>
      </div>
    </div>
  );
}
