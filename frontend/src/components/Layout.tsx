import { useEffect, useState, type ReactNode } from "react";
import { NavLink, useLocation } from "react-router-dom";
import {
  Activity, BookOpenCheck, Bug, ChevronLeft, Crosshair, DatabaseZap, FileText, Fingerprint, Gauge, Globe2,
  LogOut, MessagesSquare, Network, Radar, Server, Settings, ShieldCheck, ShieldHalf, Siren, SquareTerminal,
  Swords, Target, TimerReset, UserCog, Wifi, WifiOff, Lock,
} from "lucide-react";
import { useLab } from "../lib/store";
import { mmss } from "../lib/format";
import type { Role } from "../lib/types";
import { Dot, cx } from "./ui";

interface NavItem { to: string; label: string; icon: ReactNode; roles?: Role[] }
const NAV: { group: string; items: NavItem[] }[] = [
  { group: "Command", items: [
    { to: "/", label: "Dashboard", icon: <Gauge /> },
    { to: "/map", label: "Live Network Map", icon: <Network /> },
    { to: "/missions", label: "Missions", icon: <Target /> },
    { to: "/terminal", label: "Browser Terminal", icon: <SquareTerminal /> },
    { to: "/chat", label: "Team Chat", icon: <MessagesSquare /> },
  ] },
  { group: "Red Team", items: [
    { to: "/red", label: "Red Team Panel", icon: <Swords />, roles: ["red", "admin"] },
    { to: "/scanner", label: "Vulnerability Scanner", icon: <Radar />, roles: ["red", "admin"] },
    { to: "/weblab", label: "Web Security Lab", icon: <Globe2 />, roles: ["red", "admin"] },
  ] },
  { group: "Blue Team", items: [
    { to: "/blue", label: "Blue Team Panel", icon: <ShieldHalf />, roles: ["blue", "admin"] },
    { to: "/soc", label: "SOC Center", icon: <Siren />, roles: ["blue", "admin"] },
    { to: "/defense", label: "Server Defense", icon: <Server />, roles: ["blue", "admin"] },
    { to: "/forensics", label: "Digital Forensics", icon: <Fingerprint />, roles: ["blue", "admin"] },
    { to: "/honeypot", label: "Honeypot Monitor", icon: <Bug />, roles: ["blue", "admin"] },
    { to: "/leak", label: "Data Leak Investigation", icon: <DatabaseZap />, roles: ["blue", "admin"] },
  ] },
  { group: "Intelligence", items: [
    { to: "/timeline/attack", label: "Attack Timeline", icon: <Crosshair /> },
    { to: "/timeline/defense", label: "Defense Timeline", icon: <ShieldCheck /> },
    { to: "/reports", label: "Security Reports", icon: <FileText /> },
  ] },
  { group: "System", items: [
    { to: "/settings", label: "Settings", icon: <Settings /> },
    { to: "/admin", label: "Admin Panel", icon: <UserCog />, roles: ["admin"] },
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

function TopBar() {
  const { lab, user, wsStatus, latency, players, logout } = useLab();
  const left = useCountdown(lab?.round?.ends_at, lab?.server_time);
  const red = players.find((p) => p.role === "red");
  const blue = players.find((p) => p.role === "blue");
  const pct = user ? ((user.xp - user.xp_level_start) / Math.max(1, user.xp_next_level - user.xp_level_start)) * 100 : 0;
  return (
    <header className="sticky top-0 z-30 flex h-16 items-center gap-4 border-b border-ink-700/80 bg-ink-950/80 px-5 backdrop-blur-xl">
      {/* round + timer */}
      <div className="flex items-center gap-3">
        {lab?.round ? (
          <>
            <Dot tone="red" pulse />
            <div className="leading-tight">
              <div className="label !text-threat">Round #{lab.round.id} live · {lab.round.difficulty}</div>
              <div className={cx("font-mono text-lg font-semibold tabular-nums", left !== null && left < 120 ? "text-threat" : "text-white")}>
                <TimerReset className="mr-1 inline h-4 w-4 -translate-y-0.5 text-ink-300" />{mmss(left ?? 0)}
              </div>
            </div>
          </>
        ) : (
          <div className="leading-tight"><div className="label">Lab status</div><div className="text-sm font-medium text-ink-200">Lobby · no active round</div></div>
        )}
      </div>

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
          <div key={team} className="flex items-center gap-2 text-xs" title={p ? `${p.display_name} online` : `${team} player offline`}>
            <Dot tone={p ? (team === "red" ? "red" : "blue") : "gray"} pulse={!!p} />
            <span className={p ? "text-ink-100" : "text-ink-400"}>{p ? p.display_name : `${team} offline`}</span>
          </div>
        ))}
      </div>

      <div className={cx("flex items-center gap-1.5 rounded-md border px-2 py-1 font-mono text-[11px]",
        wsStatus === "online" ? "border-neon/30 text-neon" : wsStatus === "connecting" ? "border-amber/40 text-amber" : "border-threat/40 text-threat")}
        title="Real-time WebSocket link">
        {wsStatus === "online" ? <Wifi className="h-3.5 w-3.5" /> : <WifiOff className="h-3.5 w-3.5" />}
        {wsStatus === "online" ? `${latency ?? "–"}ms` : wsStatus}
      </div>

      {user && (
        <div className="flex items-center gap-3 border-l border-ink-700 pl-4">
          <div className="hidden text-right leading-tight sm:block">
            <div className="text-sm font-medium text-white">{user.display_name}</div>
            <div className="flex items-center justify-end gap-2">
              <span className={cx("font-mono text-[10px] uppercase", user.role === "red" ? "text-threat" : user.role === "blue" ? "text-azure" : "text-amber")}>{user.role}</span>
              <span className="font-mono text-[10px] text-ink-300">LVL {user.level}</span>
              <div className="h-1 w-14 overflow-hidden rounded bg-ink-700"><div className="h-full bg-neon" style={{ width: `${pct}%` }} /></div>
            </div>
          </div>
          <button onClick={logout} className="rounded-lg p-2 text-ink-300 hover:bg-ink-800 hover:text-white" title="Log out"><LogOut className="h-4 w-4" /></button>
        </div>
      )}
    </header>
  );
}

export default function Layout({ children }: { children: ReactNode }) {
  const { user, lab } = useLab();
  const [collapsed, setCollapsed] = useState(false);
  const loc = useLocation();
  useEffect(() => { window.scrollTo(0, 0); }, [loc.pathname]);
  return (
    <div className="flex min-h-screen">
      <aside className={cx("sticky top-0 z-40 flex h-screen shrink-0 flex-col border-r border-ink-700/80 bg-ink-950/90 backdrop-blur-xl transition-all", collapsed ? "w-[68px]" : "w-64")}>
        <div className="flex h-16 items-center gap-2.5 border-b border-ink-700/80 px-4">
          <div className="grid h-9 w-9 shrink-0 place-items-center rounded-lg border border-neon/40 bg-neon/10 text-neon shadow-neon">
            <Activity className="h-5 w-5" />
          </div>
          {!collapsed && (
            <div className="leading-none">
              <div className="font-mono text-[15px] font-bold tracking-[0.2em] text-white">CYBERLAB<span className="text-neon"> X</span></div>
              <div className="mt-1 text-[10px] uppercase tracking-[0.2em] text-ink-400">Cyber Range · {lab?.lab_mode ?? "…"}</div>
            </div>
          )}
          <button onClick={() => setCollapsed(!collapsed)} className="ml-auto rounded p-1 text-ink-400 hover:text-white">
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
                  <NavLink key={it.to} to={it.to} end={it.to === "/"} title={it.label}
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
            <div className="flex items-center gap-2"><BookOpenCheck className="h-3.5 w-3.5 text-neon" /> Isolated training range</div>
            <div className="mt-1 font-mono">10.66.0.0/24 · no external targets</div>
          </div>
        )}
      </aside>
      <div className="flex min-w-0 flex-1 flex-col">
        <TopBar />
        <main className="mx-auto w-full max-w-[1600px] flex-1 p-5">{children}</main>
      </div>
    </div>
  );
}
