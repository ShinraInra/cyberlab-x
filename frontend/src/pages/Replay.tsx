import { useEffect, useMemo, useRef, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import {
  AlertTriangle, Bot, ChevronsLeft, ChevronsRight, History, Pause, Play, RotateCcw, ShieldCheck, Swords, Trophy,
} from "lucide-react";
import { api } from "../lib/api";
import { DIFF_RU, MODE_RU, fmtDur, type GameSession } from "../lib/game";
import { mmss } from "../lib/format";
import { Empty, PageHeader, Panel, Spinner, Tip, cx } from "../components/ui";

interface Item { ts: string; lane: string; kind: string; severity: string; node: string | null; title: string; actor?: string | null; detail?: string; mistake?: boolean; missed?: boolean; success?: boolean }
interface ReplayData {
  round_id: number; started_at: string; ended_at: string; items: Item[];
  scores: { ts: string; team: string; points: number; reason: string; red: number; blue: number }[];
  result: any;
}
const SPEEDS = [1, 2, 5, 10, 30, 60];
const LANES = [
  { id: "red", label: "Red Team", color: "bg-threat", text: "text-threat" },
  { id: "blue", label: "Blue Team", color: "bg-azure", text: "text-azure" },
  { id: "system", label: "Лаборатория", color: "bg-neon", text: "text-neon" },
];
const laneOf = (l: string) => (l === "red" || l === "blue" ? l : "system");

export default function Replay() {
  const { roundId } = useParams();
  const navigate = useNavigate();
  const [list, setList] = useState<GameSession[] | null>(null);
  useEffect(() => { api<GameSession[]>("/api/game/sessions?limit=100").then(setList).catch(() => setList([])); }, []);
  const finished = (list ?? []).filter((s) => s.status === "finished");

  return (
    <div className="space-y-5 animate-fadeIn">
      <PageHeader title="Attack Replay" subtitle="Пересмотрите любую сыгранную игру: каждое действие атаки и защиты по секундам" icon={<History />} />
      <div className="grid gap-5 xl:grid-cols-[300px_1fr]">
        <Panel title="Записанные игры" bodyClass="p-0">
          {list === null ? <div className="p-4"><Spinner /></div> : !finished.length ? (
            <div className="p-4 text-sm text-ink-400">Пока нет записей. Сыграйте игру на Battle Arena.</div>
          ) : (
            <div className="max-h-[70vh] overflow-y-auto">
              {finished.map((s) => (
                <button key={`${s.id}-${s.round_id}`} onClick={() => navigate(`/replay/${s.round_id}`)}
                  className={cx("block w-full border-b border-ink-700/60 px-4 py-3 text-left transition hover:bg-ink-800/60",
                    String(s.round_id) === roundId && "bg-neon/10")}>
                  <div className="flex items-center justify-between text-sm">
                    <span className="font-semibold text-white">{MODE_RU[s.mode]}</span>
                    <span className="font-mono text-xs"><span className="text-threat">{s.result?.scores.red ?? 0}</span>:<span className="text-azure">{s.result?.scores.blue ?? 0}</span></span>
                  </div>
                  <div className="mt-0.5 truncate text-xs text-ink-300">{s.red ?? "—"} vs {s.blue ?? "—"} · {DIFF_RU[s.difficulty] ?? s.difficulty}</div>
                  <div className="font-mono text-[10px] text-ink-400">{s.created_at && new Date(s.created_at).toLocaleString()}</div>
                </button>
              ))}
            </div>
          )}
        </Panel>
        {roundId ? <Player key={roundId} roundId={roundId} /> : (
          <Panel><Empty icon={<Play />}>Выберите игру слева, чтобы запустить повтор.</Empty></Panel>
        )}
      </div>
    </div>
  );
}

function Player({ roundId }: { roundId: string }) {
  const [data, setData] = useState<ReplayData | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [t, setT] = useState(0);
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState(10);
  const [lanes, setLanes] = useState<Record<string, boolean>>({ red: true, blue: true, system: true });
  const last = useRef<number | null>(null);

  useEffect(() => { api<ReplayData>(`/api/game/replay/${roundId}`).then((d) => { setData(d); setPlaying(true); }).catch((e) => setErr(e.message)); }, [roundId]);
  const start = data ? new Date(data.started_at).getTime() : 0;
  const duration = data ? Math.max(1, (new Date(data.ended_at).getTime() - start) / 1000) : 1;
  const items = useMemo(() => (data?.items ?? []).map((i) => ({ ...i, t: (new Date(i.ts).getTime() - start) / 1000 })), [data, start]);

  useEffect(() => {
    if (!playing) { last.current = null; return; }
    let raf = 0;
    const step = (now: number) => {
      if (last.current !== null) {
        const dt = (now - last.current) / 1000;
        setT((x) => {
          const nx = x + dt * speed;
          if (nx >= duration) { setPlaying(false); return duration; }
          return nx;
        });
      }
      last.current = now;
      raf = requestAnimationFrame(step);
    };
    raf = requestAnimationFrame(step);
    return () => cancelAnimationFrame(raf);
  }, [playing, speed, duration]);

  if (err) return <Panel><Empty icon={<AlertTriangle />}>{err}</Empty></Panel>;
  if (!data) return <Panel><div className="p-6"><Spinner /></div></Panel>;
  const visible = items.filter((i) => lanes[laneOf(i.lane)]);
  const shown = visible.filter((i) => i.t <= t).reverse();
  const sc = [...data.scores].reverse().find((s) => (new Date(s.ts).getTime() - start) / 1000 <= t);
  const res = data.result;
  const vulnAt = (s: number | null) => s !== null && s !== undefined && s <= t;

  return (
    <div className="space-y-4">
      {/* scoreboard */}
      <div className="panel flex flex-wrap items-center gap-4 p-4">
        <div className="flex items-center gap-3">
          <div className="text-right"><div className="label !text-threat">Red</div><div className="font-mono text-3xl font-bold text-threat">{sc?.red ?? 0}</div></div>
          <div className="font-mono text-ink-400">:</div>
          <div><div className="label !text-azure">Blue</div><div className="font-mono text-3xl font-bold text-azure">{sc?.blue ?? 0}</div></div>
        </div>
        <div className="text-sm text-ink-300">
          <div className="text-white">{MODE_RU[res.mode as keyof typeof MODE_RU] ?? res.mode} · игра #{data.round_id}</div>
          <div>{res.players.red ?? "—"} vs {res.players.blue ?? "—"}</div>
        </div>
        <Link to={`/result/${data.round_id}`} className="btn-ghost ml-auto"><Trophy className="h-4 w-4" /> Итоги игры</Link>
      </div>

      {/* transport */}
      <div className="panel p-4">
        <div className="flex flex-wrap items-center gap-2">
          <button className="btn-primary w-28" onClick={() => { if (t >= duration) setT(0); setPlaying(!playing); }}>
            {playing ? <><Pause className="h-4 w-4" /> Пауза</> : <><Play className="h-4 w-4" /> {t > 0 && t < duration ? "Дальше" : "Старт"}</>}
          </button>
          <Tip text="Назад на 30 секунд игры"><button className="btn-ghost" aria-label="Назад" onClick={() => setT((x) => Math.max(0, x - 30))}><ChevronsLeft className="h-4 w-4" /></button></Tip>
          <Tip text="Вперёд на 30 секунд игры"><button className="btn-ghost" aria-label="Вперёд" onClick={() => setT((x) => Math.min(duration, x + 30))}><ChevronsRight className="h-4 w-4" /></button></Tip>
          <Tip text="С начала"><button className="btn-ghost" aria-label="С начала" onClick={() => { setT(0); setPlaying(false); }}><RotateCcw className="h-4 w-4" /></button></Tip>
          <div className="ml-2 flex items-center gap-1 text-xs text-ink-300">
            Скорость:
            {SPEEDS.map((s) => (
              <button key={s} onClick={() => setSpeed(s)} className={cx("rounded px-2 py-1 font-mono", speed === s ? "bg-neon/20 text-neon" : "hover:text-white")}>{s}×</button>
            ))}
          </div>
          <div className="ml-auto font-mono text-sm text-white">{mmss(t)} / {mmss(duration)}</div>
        </div>

        {/* timeline lanes */}
        <div className="relative mt-4 space-y-1.5">
          {LANES.map((l) => (
            <div key={l.id} className="flex items-center gap-2">
              <label className={cx("flex w-28 shrink-0 cursor-pointer items-center gap-1.5 text-xs", l.text)}>
                <input type="checkbox" checked={lanes[l.id]} onChange={(e) => setLanes((x) => ({ ...x, [l.id]: e.target.checked }))} className="accent-current" />
                {l.label}
              </label>
              <div className="relative h-5 flex-1 rounded bg-ink-850">
                {lanes[l.id] && items.filter((i) => laneOf(i.lane) === l.id).map((i, k) => (
                  <button key={k} title={`${mmss(i.t)} · ${i.title}`} onClick={() => setT(i.t)}
                    className={cx("absolute top-1/2 h-3 w-1 -translate-y-1/2 rounded-sm", i.mistake || i.missed ? "bg-amber" : l.color, i.t > t && "opacity-30")}
                    style={{ left: `${(i.t / duration) * 100}%` }} />
                ))}
              </div>
            </div>
          ))}
          <div className="pointer-events-none absolute inset-y-0" style={{ left: `calc(7.5rem + (100% - 7.5rem) * ${t / duration})` }}>
            <div className="h-full w-0.5 bg-white shadow-[0_0_8px_#fff]" />
          </div>
        </div>
        <input type="range" min={0} max={duration} step={0.5} value={t} aria-label="Перемотка"
          onChange={(e) => setT(+e.target.value)} className="mt-3 w-full accent-[#00f5a0]" />
        <div className="mt-1 flex gap-4 text-[11px] text-ink-400">
          <span className="flex items-center gap-1"><span className="h-2 w-2 rounded-sm bg-amber" /> ошибка / пропущенное событие</span>
          <span>Клик по отметке — перейти к событию</span>
        </div>
      </div>

      <div className="grid gap-4 lg:grid-cols-[1fr_340px]">
        <Panel title={`События (${shown.length} из ${visible.length})`} bodyClass="p-0">
          <div className="max-h-[480px] overflow-y-auto">
            {shown.slice(0, 200).map((i, k) => (
              <div key={`${i.ts}-${k}`} className={cx("flex gap-3 border-b border-ink-700/50 px-4 py-2 text-sm", k === 0 && "bg-neon/5 animate-fadeIn")}>
                <span className="w-12 shrink-0 font-mono text-xs text-ink-400">{mmss(i.t)}</span>
                <span className={cx("mt-1 h-2 w-2 shrink-0 rounded-full", LANES.find((l) => l.id === laneOf(i.lane))?.color)} />
                <div className="min-w-0 flex-1">
                  <div className={cx("text-ink-100", (i.mistake || i.missed) && "text-amber")}>
                    {i.kind === "ai_decision" && <Bot className="mr-1 inline h-3.5 w-3.5 text-cyan" />}
                    {(i.mistake || i.missed) && <AlertTriangle className="mr-1 inline h-3.5 w-3.5" />}
                    {i.title}{i.actor ? <span className="text-ink-400"> · {i.actor}</span> : null}
                  </div>
                  {i.detail && <div className="text-xs text-ink-300">{i.detail}</div>}
                </div>
              </div>
            ))}
            {!shown.length && <div className="p-4 text-sm text-ink-400">Нажмите «Старт», чтобы начать воспроизведение.</div>}
          </div>
        </Panel>
        <Panel title="Уязвимости" bodyClass="p-0">
          {res.vulns.map((v: any) => {
            const exploited = vulnAt(v.exploit_after_s), detected = vulnAt(v.detect_after_s), fixed = vulnAt(v.fix_after_s);
            return (
              <div key={v.key} className="border-b border-ink-700/50 px-4 py-2.5 text-sm">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-ink-100">{v.title}</span>
                  <span className="font-mono text-[10px] text-ink-400">{v.node}</span>
                </div>
                <div className="mt-1.5 flex flex-wrap gap-1.5 text-[11px]">
                  <span className={cx("flex items-center gap-1 rounded px-1.5 py-0.5", detected ? "bg-azure/15 text-azure" : "bg-ink-800 text-ink-400")}>
                    <ShieldCheck className="h-3 w-3" /> найдена{v.detect_after_s != null ? ` ${fmtDur(v.detect_after_s)}` : " —"}</span>
                  <span className={cx("flex items-center gap-1 rounded px-1.5 py-0.5", exploited ? "bg-threat/15 text-threat" : "bg-ink-800 text-ink-400")}>
                    <Swords className="h-3 w-3" /> взлом{v.exploit_after_s != null ? ` ${fmtDur(v.exploit_after_s)}` : " —"}</span>
                  <span className={cx("rounded px-1.5 py-0.5", fixed ? "bg-neon/15 text-neon" : "bg-ink-800 text-ink-400")}>
                    исправлена{v.fix_after_s != null ? ` ${fmtDur(v.fix_after_s)}` : " —"}</span>
                </div>
              </div>
            );
          })}
        </Panel>
      </div>
    </div>
  );
}
