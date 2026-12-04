import { useEffect, useState, type ReactNode } from "react";
import { Link, useNavigate } from "react-router-dom";
import {
  Bot, Brain, Clock, Flag, Gauge, HelpCircle, History, Medal, Play, PlayCircle, ShieldHalf, Square, Swords,
  Target, Trophy, Users, X, Zap, CalendarDays, GraduationCap, UserRound,
} from "lucide-react";
import { api } from "../lib/api";
import { useLab, useStream } from "../lib/store";
import {
  DIFF_RU, LEVEL_RU, MODE_RU, type AiLevel, type GameSession, type Mode, type ModesInfo, useCurrentGame,
} from "../lib/game";
import type { User } from "../lib/types";
import { mmss } from "../lib/format";
import { ArenaParticles, BlueEmblem, DigitalWall, ModeArt, RedEmblem } from "../components/ArenaArt";
import { Dot, Spinner, Tip, cx } from "../components/ui";

/* ------------------------------------------------------------------ mode catalogue (texts for beginners) */
interface ModeDef { id: Mode; title: string; ru: string; text: string; level: string; levelTone: "green" | "amber" | "red"; icon: ReactNode; tip: string }
const MODE_DEFS: ModeDef[] = [
  { id: "cyber_war", title: "CYBER WAR", ru: "Два игрока", icon: <Users />, level: "Средне — сложно", levelTone: "amber",
    text: "Вы и друг на двух компьютерах. Один атакует учебные серверы, другой их защищает. Побеждает тот, кто наберёт больше очков.",
    tip: "Нужен второй игрок онлайн. Он открывает тот же сайт со своего компьютера." },
  { id: "pvai", title: "PLAYER VS AI", ru: "Против ИИ", icon: <Bot />, level: "4 уровня ИИ", levelTone: "green",
    text: "Сыграйте против искусственного интеллекта. Выберите сторону и уровень: от «Новичка», который подсказывает, до «Эксперта».",
    tip: "ИИ действует через те же игровые инструменты, что и вы, и только внутри учебной сети." },
  { id: "ctf", title: "CTF ARENA", ru: "Поиск флагов", icon: <Flag />, level: "Лёгко — сложно", levelTone: "green",
    text: "Найдите спрятанные «флаги» — секретные строки вида CLX{…} внутри учебных серверов — и сдайте их за очки и опыт.",
    tip: "Capture The Flag — классический формат соревнований по безопасности." },
  { id: "replay", title: "ATTACK REPLAY", ru: "Повтор матчей", icon: <History />, level: "Для всех", levelTone: "green",
    text: "Пересмотрите прошлые игры как видео: пауза, перемотка, скорость. Видно каждое действие атаки и защиты.",
    tip: "Записываются все сыгранные матчи, включая решения ИИ." },
  { id: "training", title: "TRAINING MODE", ru: "Тренировка", icon: <Target />, level: "Без давления", levelTone: "green",
    text: "Свободная практика без соперника. Изучайте инструменты в своём темпе, ИИ-помощник объяснит находки.",
    tip: "Рейтинг и победы не меняются — можно спокойно экспериментировать." },
];

const LEVEL_INFO: Record<AiLevel, { text: string; icon: ReactNode }> = {
  beginner: { text: "Медленный, ошибается и даёт вам подсказки", icon: <HelpCircle /> },
  intermediate: { text: "Делает несколько дел сразу, анализирует события", icon: <Gauge /> },
  advanced: { text: "Подстраивается под ваши действия, сам выбирает цели", icon: <Brain /> },
  expert: { text: "Быстрый, без ошибок, учитывает прошлые игры", icon: <Zap /> },
};

/* ------------------------------------------------------------------ page */
export default function Arena() {
  const { user, players, lab, notify, login } = useLab();
  const navigate = useNavigate();
  const { game, ai, reload } = useCurrentGame();
  const [info, setInfo] = useState<ModesInfo | null>(null);
  const [clash, setClash] = useState(0);
  const [dialog, setDialog] = useState<Mode | null>(null);
  const [board, setBoard] = useState<User[]>([]);
  const [history, setHistory] = useState<GameSession[]>([]);

  const loadModes = () => api<ModesInfo>("/api/game/modes").then(setInfo).catch(() => {});
  useEffect(() => {
    loadModes();
    api<User[]>("/api/lab/leaderboard").then(setBoard).catch(() => {});
    api<GameSession[]>("/api/game/sessions?limit=6").then(setHistory).catch(() => {});
    const iv = window.setInterval(() => setClash((c) => c + 1), 7000);
    return () => window.clearInterval(iv);
  }, []);
  useEffect(() => { loadModes(); }, [players.length, game?.session?.id, user?.role]);
  const bump = () => setClash((c) => c + 1);
  useStream("alert", bump);
  useStream("score", bump);
  useStream("session", () => { loadModes(); api<GameSession[]>("/api/game/sessions?limit=6").then(setHistory).catch(() => {}); });

  const red = players.find((p) => p.role === "red");
  const blue = players.find((p) => p.role === "blue");
  const sess = game?.session;

  const goToGame = (s: GameSession | null | undefined, side?: string | null) => {
    if (!s) return;
    if (s.mode === "ctf" || s.mode === "daily") navigate("/ctf");
    else navigate(side === "blue" ? "/blue" : side === "red" ? "/red" : "/dashboard");
  };

  const playClick = (m: Mode) => {
    if (m === "replay") { navigate("/replay"); return; }
    if (sess) { goToGame(sess, game?.my_side); return; }
    setDialog(m);
  };

  const start = async (cfg: { side: "red" | "blue"; ai_level: AiLevel; difficulty: string; minutes: number }) => {
    const r = await api<{ session: GameSession; token: string | null; user: User }>("/api/game/sessions",
      { body: { mode: dialog, ...cfg } });
    if (r.token) login(r.token, r.user);
    setDialog(null);
    notify("ok", `${MODE_RU[r.session.mode]}: игра началась!`);
    reload();
    goToGame(r.session, r.session.mode === "ctf" ? "red" : cfg.side);
  };

  const stopGame = async () => {
    if (!sess) return;
    if (!window.confirm("Завершить текущую игру? Результаты будут подсчитаны сразу.")) return;
    try {
      await api("/api/game/current/stop", { method: "POST" });
      navigate(`/result/${sess.round_id}`);
    } catch (e: any) { notify("err", e.message); }
  };

  return (
    <div className="space-y-6 animate-fadeIn">
      {/* ============================================================ HERO */}
      <section className="relative isolate h-[440px] overflow-hidden rounded-2xl border border-ink-600/70 bg-ink-950 sm:h-[480px]">
        <div className="absolute inset-0 -z-10 grid-bg opacity-70" />
        <div className="absolute inset-y-0 left-0 -z-10 w-1/2 bg-[radial-gradient(70%_80%_at_20%_50%,rgba(255,59,92,.30),transparent_70%)]" />
        <div className="absolute inset-y-0 right-0 -z-10 w-1/2 bg-[radial-gradient(70%_80%_at_80%_50%,rgba(59,140,255,.30),transparent_70%)]" />
        <ArenaParticles clash={clash} />
        <DigitalWall flash={clash} />

        <div className="relative z-10 flex h-full flex-col">
          <div className="relative z-20 mx-auto mt-4 rounded-2xl bg-ink-950/70 px-5 py-3 text-center backdrop-blur-md sm:mt-6">
            <div className="font-mono text-[11px] uppercase tracking-[0.5em] text-neon">CYBERLAB X</div>
            <h1 className="mt-1 text-3xl font-black tracking-tight text-white sm:text-5xl">BATTLE ARENA</h1>
            <p className="mx-auto mt-2 max-w-xl text-sm text-ink-200">Атака против защиты на настоящей учебной сети. Выберите режим ниже и начните игру.</p>
          </div>
          <div className="grid flex-1 grid-cols-2 items-center px-2 sm:px-10">
            <Side team="red" name={red?.display_name} me={user?.role === "red"} />
            <Side team="blue" name={blue?.display_name} me={user?.role === "blue"} />
          </div>
        </div>
      </section>

      {/* ============================================================ RESUME */}
      {sess && <ResumeBanner sess={sess} mySide={game?.my_side} ai={ai} endsAt={lab?.round?.ends_at} serverTime={lab?.server_time}
        onResume={() => goToGame(sess, game?.my_side)} onStop={stopGame} />}

      {/* ============================================================ HOW IT WORKS */}
      {!sess && (
        <section className="grid gap-3 sm:grid-cols-3">
          {[
            ["1", "Выберите режим", "С другом, против ИИ, поиск флагов или тренировка."],
            ["2", "Выберите сторону", "Red Team атакует учебные серверы, Blue Team их защищает."],
            ["3", "Играйте и учитесь", "После игры — экран результатов, повтор и советы ИИ."],
          ].map(([n, t, d]) => (
            <div key={n} className="panel flex items-start gap-3 p-4">
              <div className="grid h-9 w-9 shrink-0 place-items-center rounded-full border border-neon/40 bg-neon/10 font-mono font-bold text-neon">{n}</div>
              <div><div className="font-semibold text-white">{t}</div><div className="text-sm text-ink-300">{d}</div></div>
            </div>
          ))}
        </section>
      )}

      <ExtraStrip />

      {/* ============================================================ MODES */}
      <section>
        <div className="mb-3 flex flex-wrap items-end justify-between gap-3">
          <div>
            <div className="label !text-neon">Шаг 1</div>
            <h2 className="text-xl font-bold text-white">Выберите режим игры</h2>
          </div>
          {(user?.role === "admin" || user?.role === "teacher") && <span className="text-xs text-amber">{user.role === "admin" ? "Администратор" : "Учитель"} только наблюдает — для игры войдите аккаунтом игрока.</span>}
        </div>
        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-5" data-tour="modes">
          {MODE_DEFS.map((m) => {
            const st = info?.modes[m.id];
            const resume = sess && m.id !== "replay" && sess.mode === m.id;
            const blocked = (user?.role === "admin" || user?.role === "teacher") && m.id !== "replay";
            const available = !!st?.available && !blocked;
            return (
              <article key={m.id} className={cx("mode-card panel group flex flex-col overflow-hidden",
                available || resume ? "hover:border-neon/50 hover:shadow-neon" : "opacity-80")}>
                <div className="relative h-28 border-b border-ink-700/70 bg-gradient-to-br from-ink-850 to-ink-950 p-3">
                  <ModeArt mode={m.id} />
                  <div className="absolute left-3 top-3 grid h-8 w-8 place-items-center rounded-lg border border-ink-500 bg-ink-900/80 text-neon [&>svg]:h-4 [&>svg]:w-4">{m.icon}</div>
                </div>
                <div className="flex flex-1 flex-col p-4">
                  <div className="flex items-center gap-2">
                    <h3 className="font-mono text-sm font-bold tracking-wider text-white">{m.title}</h3>
                    <Tip text={m.tip}><HelpCircle className="h-3.5 w-3.5 text-ink-400" /></Tip>
                  </div>
                  <div className="text-xs text-ink-300">{m.ru}</div>
                  <p className="mt-2 flex-1 text-sm leading-relaxed text-ink-200">{m.text}</p>
                  <div className="mt-3 flex items-center gap-2 text-xs">
                    <span className={cx("rounded-md border px-2 py-0.5",
                      m.levelTone === "green" ? "border-neon/30 text-neon" : m.levelTone === "amber" ? "border-amber/40 text-amber" : "border-threat/40 text-threat")}>
                      {m.level}
                    </span>
                  </div>
                  <div className="mt-3 flex items-start gap-2 text-xs text-ink-300" aria-live="polite">
                    <span className="mt-1"><Dot tone={resume ? "amber" : available ? "green" : "gray"} pulse={available || !!resume} /></span>
                    <span>{blocked ? "Недоступно администратору" : resume ? "Эта игра идёт сейчас" : st?.status ?? "Проверяем доступность…"}</span>
                  </div>
                  <button onClick={() => playClick(m.id)} disabled={!resume && !available && !(sess && m.id !== "replay")}
                    className={cx("btn mt-4 w-full font-semibold", resume ? "bg-amber/90 text-ink-950 hover:bg-amber" : "btn-primary")}>
                    {resume ? <><PlayCircle className="h-4 w-4" /> Продолжить</> :
                      sess && m.id !== "replay" ? <><PlayCircle className="h-4 w-4" /> К текущей игре</> :
                        m.id === "replay" ? <><Play className="h-4 w-4" /> Смотреть</> : <><Play className="h-4 w-4" /> Играть</>}
                  </button>
                </div>
              </article>
            );
          })}
        </div>
      </section>

      {/* ============================================================ LEADERBOARD + HISTORY */}
      <section className="grid gap-4 lg:grid-cols-2">
        <div className="panel min-w-0">
          <div className="panel-hd"><div className="flex items-center gap-2 font-semibold text-white"><Trophy className="h-4 w-4 text-amber" /> Рейтинг игроков</div></div>
          <div className="divide-y divide-ink-700/60">
            {board.slice(0, 6).map((u, i) => (
              <div key={u.id} className="flex items-center gap-3 px-4 py-2.5 text-sm">
                <span className={cx("w-6 font-mono font-bold", i === 0 ? "text-amber" : "text-ink-400")}>#{i + 1}</span>
                <span className="flex-1 truncate text-ink-100">{u.display_name}</span>
                <Tip text="Уровень растёт с опытом (XP), который дают игры и CTF"><span className="font-mono text-xs text-ink-300">ур. {u.level}</span></Tip>
                <Tip text="Рейтинг Эло меняется только в матчах Cyber War"><span className="font-mono text-xs text-neon">{u.rating}</span></Tip>
                <Tip text="Победы / поражения"><span className="hidden font-mono text-xs text-ink-400 sm:inline">{u.wins} поб. · {u.losses} пор.</span></Tip>
              </div>
            ))}
            {!board.length && <div className="p-4 text-sm text-ink-400">Пока нет игроков в рейтинге.</div>}
          </div>
        </div>
        <div className="panel min-w-0">
          <div className="panel-hd">
            <div className="flex items-center gap-2 font-semibold text-white"><Medal className="h-4 w-4 text-neon" /> Последние игры</div>
            <button className="text-xs text-ink-300 hover:text-neon" onClick={() => navigate("/replay")}>Все записи →</button>
          </div>
          <div className="divide-y divide-ink-700/60">
            {history.filter((h) => h.status === "finished").slice(0, 6).map((h) => (
              <button key={`${h.id}-${h.round_id}`} onClick={() => navigate(`/result/${h.round_id}`)}
                className="flex w-full items-center gap-3 px-4 py-2.5 text-left text-sm hover:bg-ink-800/50">
                <span className="w-28 shrink-0 text-ink-200 sm:w-32">{MODE_RU[h.mode]}</span>
                <span className="hidden flex-1 truncate text-xs text-ink-300 sm:block">{h.red ?? "—"} vs {h.blue ?? "—"}</span>
                <span className="flex-1 sm:hidden" />
                <span className="font-mono text-xs"><span className="text-threat">{h.result?.scores.red ?? 0}</span> : <span className="text-azure">{h.result?.scores.blue ?? 0}</span></span>
                <span className={cx("w-14 text-right font-mono text-[11px] uppercase",
                  h.result?.winner === "red" ? "text-threat" : h.result?.winner === "blue" ? "text-azure" : "text-ink-300")}>{h.result?.winner === "draw" ? "ничья" : h.result?.winner ?? ""}</span>
              </button>
            ))}
            {!history.some((h) => h.status === "finished") && <div className="p-4 text-sm text-ink-400">Сыгранные игры появятся здесь.</div>}
          </div>
        </div>
      </section>

      {dialog && dialog !== "replay" && (
        <StartDialog mode={dialog} info={info} myRole={user?.role} onClose={() => setDialog(null)} onStart={start} />
      )}
    </div>
  );
}

function Side({ team, name, me }: { team: "red" | "blue"; name?: string; me: boolean }) {
  const red = team === "red";
  return (
    <div className={cx("flex flex-col items-center gap-2", red ? "arena-left pr-12 sm:pr-20" : "arena-right pl-12 sm:pl-20")}>
      <div className="arena-float w-28 sm:w-44 lg:w-52">{red ? <RedEmblem /> : <BlueEmblem />}</div>
      <div className={cx("font-mono text-sm font-bold tracking-[0.3em] sm:text-lg", red ? "text-threat" : "text-azure")}>{red ? "RED TEAM" : "BLUE TEAM"}</div>
      <div className="flex items-center gap-1.5 text-xs text-ink-200">
        <Dot tone={name ? (red ? "red" : "blue") : "gray"} pulse={!!name} />
        <span className="max-w-[120px] truncate sm:max-w-none">{name ? `${name}${me ? " (вы)" : ""}` : "свободно"}</span>
      </div>
      <div className="hidden text-center text-xs text-ink-300 sm:block">{red ? "Ищет уязвимости и захватывает флаги" : "Обнаруживает атаки и исправляет уязвимости"}</div>
    </div>
  );
}

function ResumeBanner({ sess, mySide, ai, endsAt, serverTime, onResume, onStop }: {
  sess: GameSession; mySide?: string | null; ai: any; endsAt?: string; serverTime?: string; onResume: () => void; onStop: () => void;
}) {
  const [now, setNow] = useState(Date.now());
  const [offset] = useState(() => (serverTime ? new Date(serverTime).getTime() - Date.now() : 0));
  useEffect(() => { const iv = window.setInterval(() => setNow(Date.now()), 1000); return () => window.clearInterval(iv); }, []);
  const left = endsAt ? (new Date(endsAt).getTime() - now - offset) / 1000 : null;
  return (
    <section className="panel flex flex-wrap items-center gap-4 border-amber/40 p-4 shadow-[0_0_30px_-10px_rgba(255,176,32,.5)]">
      <div className="flex items-center gap-3">
        <Dot tone="amber" pulse />
        <div>
          <div className="label !text-amber">Идёт игра · восстановление сессии</div>
          <div className="text-lg font-semibold text-white">{MODE_RU[sess.mode]} · {DIFF_RU[sess.difficulty] ?? sess.difficulty}
            {mySide && <span className={cx("ml-2 text-sm", mySide === "red" ? "text-threat" : "text-azure")}>вы — {mySide === "red" ? "Red Team" : "Blue Team"}</span>}
          </div>
          {sess.id && <div className="font-mono text-[10px] text-ink-400">session {sess.id}</div>}
        </div>
      </div>
      {ai && (
        <Tip text="Чем занят ИИ-противник прямо сейчас (детали его решений откроются в повторе после игры)">
          <div className="flex items-center gap-2 rounded-lg border border-cyan/30 bg-cyan/5 px-3 py-1.5 text-sm text-cyan">
            <Bot className="h-4 w-4" /> ИИ ({LEVEL_RU[ai.level as AiLevel]}): {ai.phase} · решений: {ai.decisions}
          </div>
        </Tip>
      )}
      <div className="ml-auto flex items-center gap-3">
        {left !== null && <div className="flex items-center gap-1.5 font-mono text-lg text-white"><Clock className="h-4 w-4 text-ink-300" />{mmss(Math.max(0, left))}</div>}
        <button className="btn bg-amber/90 font-semibold text-ink-950 hover:bg-amber" onClick={onResume}><PlayCircle className="h-4 w-4" /> Вернуться в игру</button>
        <button className="btn-ghost" onClick={onStop}><Square className="h-4 w-4" /> Завершить</button>
      </div>
    </section>
  );
}

/* ------------------------------------------------------------------ start dialog */
function StartDialog({ mode, info, myRole, onClose, onStart }: {
  mode: Exclude<Mode, "replay">; info: ModesInfo | null; myRole?: string; onClose: () => void;
  onStart: (cfg: { side: "red" | "blue"; ai_level: AiLevel; difficulty: string; minutes: number }) => Promise<void>;
}) {
  const opp = info?.modes.cyber_war.opponent;
  const defaultSide = mode === "cyber_war" && opp ? (opp.role === "red" ? "blue" : "red") : (myRole === "blue" ? "blue" : "red");
  const [side, setSide] = useState<"red" | "blue">(defaultSide as "red" | "blue");
  const [level, setLevel] = useState<AiLevel>("beginner");
  const [difficulty, setDifficulty] = useState(mode === "training" ? "easy" : "normal");
  const [minutes, setMinutes] = useState(mode === "training" ? 60 : mode === "ctf" ? 30 : 20);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);
  const go = async () => {
    setBusy(true); setErr(null);
    try { await onStart({ side, ai_level: level, difficulty, minutes }); }
    catch (e: any) { setErr(e.message); }
    finally { setBusy(false); }
  };
  const showSide = mode !== "ctf";
  return (
    <div className="fixed inset-0 z-50 grid place-items-center bg-ink-950/80 p-4 backdrop-blur-sm" role="dialog" aria-modal="true" aria-label={`Настройка: ${MODE_RU[mode]}`}
      onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className="panel max-h-[92vh] w-full max-w-2xl overflow-y-auto animate-fadeIn">
        <div className="panel-hd">
          <div>
            <div className="label !text-neon">Шаг 2 · настройка</div>
            <div className="text-lg font-bold text-white">{MODE_RU[mode]}</div>
          </div>
          <button onClick={onClose} className="rounded p-1.5 text-ink-300 hover:bg-ink-800 hover:text-white" aria-label="Закрыть"><X className="h-5 w-5" /></button>
        </div>
        <div className="space-y-5 p-5">
          {showSide && (
            <div>
              <div className="mb-2 flex items-center gap-2 text-sm font-semibold text-white">
                За кого играете?
                <Tip text="Red Team — атакующие: ищут уязвимости. Blue Team — защитники: замечают атаки и исправляют проблемы.">
                  <HelpCircle className="h-4 w-4 text-ink-400" />
                </Tip>
              </div>
              <div className="grid grid-cols-2 gap-3">
                {(["red", "blue"] as const).map((s) => {
                  const taken = mode === "cyber_war" && opp?.role === s;
                  return (
                    <button key={s} disabled={taken} onClick={() => setSide(s)}
                      className={cx("rounded-xl border p-4 text-left transition disabled:opacity-40",
                        side === s ? (s === "red" ? "border-threat bg-threat/10 shadow-threat" : "border-azure bg-azure/10 shadow-azure") : "border-ink-600 hover:border-ink-400")}>
                      <div className={cx("flex items-center gap-2 font-bold", s === "red" ? "text-threat" : "text-azure")}>
                        {s === "red" ? <Swords className="h-5 w-5" /> : <ShieldHalf className="h-5 w-5" />}{s === "red" ? "Red Team" : "Blue Team"}
                      </div>
                      <div className="mt-1 text-xs text-ink-300">{s === "red" ? "Атака: разведка, поиск и эксплуатация уязвимостей" : "Защита: мониторинг, алерты, исправления"}</div>
                      {taken && <div className="mt-1 text-xs text-amber">Сторону занял {opp?.display_name}</div>}
                    </button>
                  );
                })}
              </div>
              {mode === "pvai" && <div className="mt-2 text-xs text-ink-300">ИИ возьмёт противоположную сторону: {side === "red" ? "он будет защищаться" : "он будет атаковать"}.</div>}
              {mode === "cyber_war" && <div className="mt-2 text-xs text-ink-300">{opp ? `Соперник: ${opp.display_name}. Он получит другую сторону.` : "Второй игрок пока не в сети."}</div>}
            </div>
          )}
          {mode === "ctf" && (
            <div className="rounded-lg border border-neon/30 bg-neon/5 p-3 text-sm text-ink-200">
              В CTF вы играете за атакующую сторону: ищете флаги <span className="font-mono text-neon">CLX{"{…}"}</span> внутри учебных серверов и сдаёте их на странице CTF Arena.
            </div>
          )}

          {mode === "pvai" && (
            <div>
              <div className="mb-2 text-sm font-semibold text-white">Уровень ИИ-противника</div>
              <div className="grid gap-2 sm:grid-cols-2">
                {(Object.keys(LEVEL_INFO) as AiLevel[]).map((l) => (
                  <button key={l} onClick={() => setLevel(l)}
                    className={cx("flex items-start gap-3 rounded-xl border p-3 text-left transition",
                      level === l ? "border-neon bg-neon/10 shadow-neon" : "border-ink-600 hover:border-ink-400")}>
                    <span className={cx("mt-0.5 [&>svg]:h-5 [&>svg]:w-5", level === l ? "text-neon" : "text-ink-300")}>{LEVEL_INFO[l].icon}</span>
                    <span><span className="block font-semibold text-white">{LEVEL_RU[l]}</span><span className="text-xs text-ink-300">{LEVEL_INFO[l].text}</span></span>
                  </button>
                ))}
              </div>
            </div>
          )}

          <div className="grid gap-4 sm:grid-cols-2">
            <div>
              <div className="mb-2 flex items-center gap-2 text-sm font-semibold text-white">
                Сложность сценария
                <Tip text={mode === "ctf" ? "Сколько флагов будет спрятано: 3, 5 или 6." : "Сколько уязвимостей будет на серверах: 5, 7 или 10. На сложном уровне очков больше."}>
                  <HelpCircle className="h-4 w-4 text-ink-400" />
                </Tip>
              </div>
              <div className="flex gap-2">
                {["easy", "normal", "hard"].map((d) => (
                  <button key={d} onClick={() => setDifficulty(d)}
                    className={cx("flex-1 rounded-lg border px-2 py-2 text-sm transition", difficulty === d ? "border-neon bg-neon/10 text-white" : "border-ink-600 text-ink-300 hover:border-ink-400")}>
                    {DIFF_RU[d]}
                  </button>
                ))}
              </div>
            </div>
            <div>
              <label className="mb-2 flex items-center justify-between text-sm font-semibold text-white" htmlFor="dur">
                Длительность <span className="font-mono text-neon">{minutes} мин</span>
              </label>
              <input id="dur" type="range" min={5} max={mode === "training" ? 180 : 60} step={5} value={minutes}
                onChange={(e) => setMinutes(+e.target.value)} className="w-full accent-[#00f5a0]" />
            </div>
          </div>

          {err && <div className="rounded-lg border border-threat/40 bg-threat/10 p-3 text-sm text-threat">{err}</div>}
          {myRole && showSide && myRole !== side && (
            <div className="text-xs text-ink-300">Ваша роль сменится на {side === "red" ? "Red" : "Blue"} Team автоматически.</div>
          )}
          <button className="btn-primary w-full py-3 text-base font-bold" disabled={busy || (mode === "cyber_war" && !opp)} onClick={go}>
            {busy ? <Spinner /> : <Play className="h-5 w-5" />} Начать игру
          </button>
        </div>
      </div>
    </div>
  );
}

/* ------------------------------------------------------------------ daily / textbook / season / profile shortcuts */
function ExtraStrip() {
  const [daily, setDaily] = useState<{ title: string; solved: boolean; streak: number; leaderboard: unknown[] } | null>(null);
  const [rank, setRank] = useState<{ title: string; progress: number; next_title: string | null } | null>(null);
  const [lessons, setLessons] = useState<{ progress: { passed: boolean } }[] | null>(null);
  useEffect(() => {
    api<any>("/api/progress/daily").then(setDaily).catch(() => {});
    api<any>("/api/progress/ranks").then((r) => setRank(r.mine)).catch(() => {});
    api<any[]>("/api/progress/lessons").then(setLessons).catch(() => {});
  }, []);
  const passed = lessons?.filter((l) => l.progress.passed).length ?? 0;
  const items = [
    { to: "/daily", icon: <CalendarDays />, title: "Задание дня", text: daily ? `${daily.title}${daily.solved ? " · решено ✓" : ""}` : "…", sub: daily ? `решили сегодня: ${daily.leaderboard.length} · ваша серия: ${daily.streak}` : "" },
    { to: "/learn", icon: <GraduationCap />, title: "Учебник", text: lessons ? `Пройдено уроков: ${passed} из ${lessons.length}` : "…", sub: "урок → тест → практика" },
    { to: "/tournaments", icon: <Trophy />, title: "Сезоны и турниры", text: "Рейтинг месяца и турниры", sub: "серии со сменой сторон" },
    { to: "/profile", icon: <UserRound />, title: "Мой ранг", text: rank ? rank.title : "…", sub: rank?.next_title ? `до «${rank.next_title}»: ${rank.progress}%` : "достижения и статистика" },
  ];
  return (
    <section className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
      {items.map((it) => (
        <Link key={it.to} to={it.to} className="panel group flex min-w-0 items-start gap-3 p-4 transition hover:border-neon/40">
          <div className="grid h-10 w-10 shrink-0 place-items-center rounded-lg border border-neon/30 bg-neon/10 text-neon [&>svg]:h-5 [&>svg]:w-5">{it.icon}</div>
          <div className="min-w-0">
            <div className="label">{it.title}</div>
            <div className="truncate font-semibold text-white group-hover:text-neon">{it.text}</div>
            <div className="truncate text-xs text-ink-400">{it.sub}</div>
          </div>
        </Link>
      ))}
    </section>
  );
}
