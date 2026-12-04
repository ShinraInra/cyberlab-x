import { useEffect, useState, type ReactNode } from "react";
import { Link, NavLink, useLocation } from "react-router-dom";
import {
  Activity, BookOpenCheck, Bug, ChevronLeft, Crosshair, DatabaseZap, FileText, Fingerprint, Gauge, Globe2,
  LogOut, MessagesSquare, Network, Radar, Server, Settings, ShieldCheck, ShieldHalf, Siren, SquareTerminal,
  Swords, Target, TimerReset, UserCog, Wifi, WifiOff, Lock, Flag, History, Bot, Menu, GraduationCap, CalendarDays,
  Trophy, UserRound, School, Volume2, VolumeX, CircleHelp,
} from "lucide-react";
import { onSoundChange, setSoundEnabled, soundEnabled } from "../lib/sound";
import Tour, { tourKey } from "./Tour";
import { useLab } from "../lib/store";
import { mmss } from "../lib/format";
import type { Role } from "../lib/types";
import { Dot, Tip, cx } from "./ui";
import { LEVEL_RU, MODE_RU, type AiLevel, type Mode } from "../lib/game";

interface NavItem { to: string; label: string; icon: ReactNode; roles?: Role[] }
const NAV: { group: string; items: NavItem[] }[] = [
  { group: "Игра", items: [
    { to: "/", label: "Battle Arena", icon: <Swords /> },
    { to: "/dashboard", label: "Панель игры", icon: <Gauge /> },
    { to: "/daily", label: "Задание дня", icon: <CalendarDays /> },
    { to: "/tournaments", label: "Сезоны и турниры", icon: <Trophy /> },
    { to: "/ctf", label: "CTF Arena", icon: <Flag /> },
    { to: "/replay", label: "Attack Replay", icon: <History /> },
    { to: "/assistant", label: "ИИ-помощник", icon: <Bot /> },
  ] },
  { group: "Обучение", items: [
    { to: "/learn", label: "Учебник", icon: <GraduationCap /> },
    { to: "/profile", label: "Мой профиль", icon: <UserRound /> },
    { to: "/teacher", label: "Кабинет учителя", icon: <School />, roles: ["teacher", "admin"] },
  ] },
  { group: "Общее", items: [
    { to: "/map", label: "Карта сети", icon: <Network /> },
    { to: "/missions", label: "Миссии", icon: <Target /> },
    { to: "/terminal", label: "Терминал", icon: <SquareTerminal /> },
    { to: "/chat", label: "Чат команд", icon: <MessagesSquare /> },
  ] },
  { group: "Red Team · атака", items: [
    { to: "/red", label: "Панель Red Team", icon: <Crosshair />, roles: ["red", "admin"] },
    { to: "/scanner", label: "Сканер уязвимостей", icon: <Radar />, roles: ["red", "admin"] },
    { to: "/weblab", label: "Web Security Lab", icon: <Globe2 />, roles: ["red", "admin"] },
  ] },
  { group: "Blue Team · защита", items: [
    { to: "/blue", label: "Панель Blue Team", icon: <ShieldHalf />, roles: ["blue", "admin"] },
    { to: "/soc", label: "SOC-центр", icon: <Siren />, roles: ["blue", "admin"] },
    { to: "/defense", label: "Защита серверов", icon: <Server />, roles: ["blue", "admin"] },
    { to: "/forensics", label: "Форензика", icon: <Fingerprint />, roles: ["blue", "admin"] },
    { to: "/honeypot", label: "Ловушка (honeypot)", icon: <Bug />, roles: ["blue", "admin"] },
    { to: "/leak", label: "Расследование утечек", icon: <DatabaseZap />, roles: ["blue", "admin"] },
  ] },
  { group: "Аналитика", items: [
    { to: "/timeline/attack", label: "Хронология атак", icon: <Crosshair /> },
    { to: "/timeline/defense", label: "Хронология защиты", icon: <ShieldCheck /> },
    { to: "/reports", label: "Отчёты", icon: <FileText /> },
  ] },
  { group: "Система", items: [
    { to: "/settings", label: "Настройки", icon: <Settings /> },
    { to: "/admin", label: "Администрирование", icon: <UserCog />, roles: ["admin"] },
  ] },
];

function useCountdown(endsAt?: string | null, serverTime?: string) {
  const [offset, setOffset] = useState(0);
  const [now, setNow] = useState(Date.now());
  useEffect(() => { if (serverTime) setOffset(new Date(serverTime).getTime() - Date.now()); }, [serverTime]);
  useEffect(() => { const iv = window.setInterval(() => setNow(Date.now()), 1000); return () => window.clearInterval(iv); }, []);
  if (!endsAt) return null;
  return (new Date(endsAt).getTime() - (now + offset)) / 1000;
}

function SoundButton() {
  const [on, setOn] = useState(soundEnabled());
  useEffect(() => onSoundChange(setOn), []);
  return (
    <button data-tour="sound" onClick={() => setSoundEnabled(!on)} className="rounded-lg p-2 text-ink-300 hover:bg-ink-800 hover:text-white"
      title={on ? "Звук включён — выключить" : "Звук выключен — включить"} aria-label={on ? "Выключить звук" : "Включить звук"} aria-pressed={on}>
      {on ? <Volume2 className="h-4 w-4" /> : <VolumeX className="h-4 w-4" />}
    </button>
  );
}

function TopBar({ onMenu, onHelp }: { onMenu: () => void; onHelp: () => void }) {
  const { lab, user, wsStatus, latency, players, logout } = useLab();
  const left = useCountdown(lab?.round?.ends_at, lab?.server_time);
  const red = players.find((p) => p.role === "red");
  const blue = players.find((p) => p.role === "blue");
  const pct = user ? ((user.xp - user.xp_level_start) / Math.max(1, user.xp_next_level - user.xp_level_start)) * 100 : 0;
  return (
    <header className="sticky top-0 z-30 flex h-16 items-center gap-3 border-b border-ink-700/80 bg-ink-950/80 px-3 backdrop-blur-xl sm:gap-4 sm:px-5">
      <button className="rounded-lg p-2 text-ink-200 hover:bg-ink-800 md:hidden" onClick={onMenu} aria-label="Открыть меню"><Menu className="h-5 w-5" /></button>
      {/* round + timer */}
      <div className="flex items-center gap-3">
        {lab?.round ? (
          <>
            <Dot tone="red" pulse />
            <div className="leading-tight">
              <Link to="/" className="label !text-threat hover:underline">
                {MODE_RU[(lab.round.mode ?? "cyber_war") as Mode]} · игра #{lab.round.id}
              </Link>
              <div className={cx("font-mono text-lg font-semibold tabular-nums", left !== null && left < 120 ? "text-threat" : "text-white")}>
                <TimerReset className="mr-1 inline h-4 w-4 -translate-y-0.5 text-ink-300" />{mmss(left ?? 0)}
              </div>
            </div>
          </>
        ) : (
          <div className="leading-tight"><div className="label">Лаборатория</div><Link to="/" className="text-sm font-medium text-ink-200 hover:text-neon">Нет игры · выбрать режим →</Link></div>
        )}
      </div>

      {lab?.round?.ai && (
        <Tip text="Вы играете против искусственного интеллекта">
          <div className="hidden items-center gap-1.5 rounded-md border border-cyan/30 bg-cyan/5 px-2 py-1 text-xs text-cyan xl:flex">
            <Bot className="h-3.5 w-3.5" /> ИИ · {LEVEL_RU[lab.round.ai.level as AiLevel]}
          </div>
        </Tip>
      )}
      {/* score */}
      <div className="mx-auto hidden items-center gap-3 md:flex">
        <div className="flex items-center gap-2 rounded-lg border border-threat/30 bg-threat/5 px-3 py-1.5">
          <span className="label !text-threat">Red</span>
          <span className="font-mono text-lg font-bold tabular-nums text-threat">{lab?.scores.red ?? 0}</span>
        </div>
        <span className="font-mono text-xs text-ink-400">VS</span>
        <div className="flex items-center gap-2 rounded-lg border border-azure/30 bg-azure/5 px-3 py-1.5">
          <span className="font-mono text-lg font-bold tabular-nums text-azure">{lab?.scores.blue ?? 0}</span>
          <span className="label !text-azure">Blue</span>
        </div>
      </div>

      {/* players */}
      <div className="hidden items-center gap-3 lg:flex">
        {[["red", red], ["blue", blue]].map(([team, p]: any) => (
          <div key={team} className="flex items-center gap-2 text-xs" title={p ? `${p.display_name} в сети` : `Игрок ${team} не в сети`}>
            <Dot tone={p ? (team === "red" ? "red" : "blue") : "gray"} pulse={!!p} />
            <span className={p ? "text-ink-100" : "text-ink-400"}>{p ? p.display_name : `${team} — нет`}</span>
          </div>
        ))}
      </div>

      <div className={cx("flex items-center gap-1.5 rounded-md border px-2 py-1 font-mono text-[11px]",
        wsStatus === "online" ? "border-neon/30 text-neon" : wsStatus === "connecting" ? "border-amber/40 text-amber" : "border-threat/40 text-threat")}
        title="Соединение реального времени (WebSocket) и задержка">
        {wsStatus === "online" ? <Wifi className="h-3.5 w-3.5" /> : <WifiOff className="h-3.5 w-3.5" />}
        {wsStatus === "online" ? `${latency ?? "–"} мс` : wsStatus === "connecting" ? "подключение" : "нет связи"}
      </div>
      <SoundButton />
      <button data-tour="help" onClick={onHelp} className="rounded-lg p-2 text-ink-300 hover:bg-ink-800 hover:text-white" title="Показать тур по интерфейсу" aria-label="Помощь: тур по интерфейсу">
        <CircleHelp className="h-4 w-4" />
      </button>

      {user && (
        <div className="flex items-center gap-3 border-l border-ink-700 pl-4">
          <div className="hidden text-right leading-tight sm:block">
            <div className="text-sm font-medium text-white">{user.display_name}</div>
            <div className="flex items-center justify-end gap-2">
              <span className={cx("font-mono text-[10px] uppercase", user.role === "red" ? "text-threat" : user.role === "blue" ? "text-azure" : "text-amber")}>{({ red: "Red · атака", blue: "Blue · защита", admin: "админ", teacher: "учитель" } as Record<string, string>)[user.role] ?? user.role}</span>
              <span className="font-mono text-[10px] text-ink-300">LVL {user.level}</span>
              <div className="h-1 w-14 overflow-hidden rounded bg-ink-700"><div className="h-full bg-neon" style={{ width: `${pct}%` }} /></div>
            </div>
          </div>
          <button onClick={logout} className="rounded-lg p-2 text-ink-300 hover:bg-ink-800 hover:text-white" title="Выйти"><LogOut className="h-4 w-4" /></button>
        </div>
      )}
    </header>
  );
}

export default function Layout({ children }: { children: ReactNode }) {
  const { user, lab } = useLab();
  const [collapsed, setCollapsed] = useState(false);
  const [mobile, setMobile] = useState(false);
  const loc = useLocation();
  const [tour, setTour] = useState(false);
  useEffect(() => { window.scrollTo(0, 0); setMobile(false); }, [loc.pathname]);
  useEffect(() => {
    if (!user) return;
    let seen = "1";
    try { seen = localStorage.getItem(tourKey(user.id)) ?? ""; } catch { /* storage blocked: skip the tour */ }
    if (!seen) setTour(true);
  }, [user?.id]);
  return (
    <div className="flex min-h-screen">
      {mobile && <div className="fixed inset-0 z-40 bg-ink-950/70 md:hidden" onClick={() => setMobile(false)} />}
      <aside className={cx("fixed inset-y-0 left-0 z-50 flex h-screen shrink-0 flex-col border-r border-ink-700/80 bg-ink-950/95 backdrop-blur-xl transition-all md:sticky md:top-0 md:z-40 md:translate-x-0",
        mobile ? "translate-x-0" : "-translate-x-full", collapsed ? "w-64 md:w-[68px]" : "w-64")}>
        <div className="flex h-16 items-center gap-2.5 border-b border-ink-700/80 px-4">
          <div className="grid h-9 w-9 shrink-0 place-items-center rounded-lg border border-neon/40 bg-neon/10 text-neon shadow-neon">
            <Activity className="h-5 w-5" />
          </div>
          {!collapsed && (
            <div className="leading-none">
              <div className="font-mono text-[15px] font-bold tracking-[0.2em] text-white">CYBERLAB<span className="text-neon"> X</span></div>
              <div className="mt-1 text-[10px] uppercase tracking-[0.2em] text-ink-400">Battle Arena · {lab?.lab_mode ?? "…"}</div>
            </div>
          )}
          <button onClick={() => setCollapsed(!collapsed)} className="ml-auto hidden rounded p-1 text-ink-400 hover:text-white md:block" aria-label="Свернуть меню">
            <ChevronLeft className={cx("h-4 w-4 transition", collapsed && "rotate-180")} />
          </button>
        </div>
        <nav className="flex-1 overflow-y-auto px-2.5 py-3">
          {NAV.map((g) => (
            <div key={g.group} className="mb-4">
              {!collapsed && <div className="label mb-1.5 px-2.5 !text-ink-400">{g.group}</div>}
              {g.items.map((it) => {
                const locked = it.roles && user && !it.roles.includes(user.role);
                return (
                  <NavLink key={it.to} to={it.to} end={it.to === "/"} title={it.label} data-tour={it.to}
                    className={({ isActive }) => cx(
                      "group relative mb-0.5 flex items-center gap-3 rounded-lg px-2.5 py-2 text-[13px] transition",
                      isActive ? "bg-gradient-to-r from-neon/15 to-transparent text-white" : "text-ink-300 hover:bg-ink-800/70 hover:text-ink-100",
                      locked && "opacity-45")}>
                    {({ isActive }) => (
                      <>
                        {isActive && <span className="absolute left-0 top-1/2 h-5 w-0.5 -translate-y-1/2 rounded bg-neon shadow-neon" />}
                        <span className={cx("[&>svg]:h-[18px] [&>svg]:w-[18px]", isActive ? "text-neon" : "")}>{it.icon}</span>
                        {!collapsed && <span className="flex-1 truncate">{it.label}</span>}
                        {!collapsed && locked && <Lock className="h-3 w-3" />}
                      </>
                    )}
                  </NavLink>
                );
              })}
            </div>
          ))}
        </nav>
        {!collapsed && (
          <div className="border-t border-ink-700/80 p-3 text-[11px] text-ink-400">
            <div className="flex items-center gap-2"><BookOpenCheck className="h-3.5 w-3.5 text-neon" /> Изолированная учебная сеть</div>
            <div className="mt-1 font-mono">10.66.0.0/24 · внешние цели запрещены</div>
          </div>
        )}
      </aside>
      <div className="flex min-w-0 flex-1 flex-col">
        <TopBar onMenu={() => setMobile(true)} onHelp={() => setTour(true)} />
        <Tour open={tour} onClose={() => setTour(false)} />
        <main className="mx-auto w-full max-w-[1600px] flex-1 p-4 sm:p-5">{children}</main>
      </div>
    </div>
  );
}
