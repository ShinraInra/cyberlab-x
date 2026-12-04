import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { api, getToken, setToken, setUnauthorizedHandler } from "./api";
import { play } from "./sound";
import type { Alert, ChatMsg, LabEvent, LabLog, LabState, Player, User } from "./types";

/* ------------------------------------------------------------------ toasts */
export interface Toast { id: number; kind: "ok" | "err" | "info" | "alert"; text: string }

/* ------------------------------------------------------------------ context */
type WsStatus = "connecting" | "online" | "offline";

interface Ctx {
  user: User | null;
  booting: boolean;
  login: (token: string, user: User) => void;
  logout: () => Promise<void>;
  setUser: (u: User) => void;
  lab: LabState | null;
  refresh: () => void;
  wsStatus: WsStatus;
  latency: number | null;
  events: LabEvent[];
  liveAlerts: Alert[];
  liveLogs: LabLog[];
  chat: ChatMsg[];
  sendChat: (channel: string, text: string) => boolean;
  players: Player[];
  toasts: Toast[];
  notify: (kind: Toast["kind"], text: string) => void;
  dismiss: (id: number) => void;
  bus: EventTarget;
}

const LabCtx = createContext<Ctx | null>(null);

export function useLab(): Ctx {
  const c = useContext(LabCtx);
  if (!c) throw new Error("LabProvider missing");
  return c;
}

/** subscribe to raw websocket messages of a given type */
export function useStream(type: string, handler: (msg: any) => void) {
  const { bus } = useLab();
  const ref = useRef(handler);
  ref.current = handler;
  useEffect(() => {
    const fn = (e: Event) => ref.current((e as CustomEvent).detail);
    bus.addEventListener(type, fn);
    return () => bus.removeEventListener(type, fn);
  }, [bus, type]);
}

export function LabProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [booting, setBooting] = useState(true);
  const [lab, setLab] = useState<LabState | null>(null);
  const [wsStatus, setWsStatus] = useState<WsStatus>("offline");
  const [latency, setLatency] = useState<number | null>(null);
  const [events, setEvents] = useState<LabEvent[]>([]);
  const [liveAlerts, setLiveAlerts] = useState<Alert[]>([]);
  const [liveLogs, setLiveLogs] = useState<LabLog[]>([]);
  const [chat, setChat] = useState<ChatMsg[]>([]);
  const [players, setPlayers] = useState<Player[]>([]);
  const [toasts, setToasts] = useState<Toast[]>([]);
  const bus = useMemo(() => new EventTarget(), []);
  const wsRef = useRef<WebSocket | null>(null);
  const refreshTimer = useRef<number | null>(null);
  const toastId = useRef(1);

  const notify = useCallback((kind: Toast["kind"], text: string) => {
    const id = toastId.current++;
    setToasts((t) => [...t.slice(-4), { id, kind, text }]);
    window.setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), kind === "err" ? 7000 : 4500);
  }, []);
  const dismiss = useCallback((id: number) => setToasts((t) => t.filter((x) => x.id !== id)), []);

  const clearSession = useCallback(() => {
    setToken(null);
    setUser(null);
    setLab(null);
    wsRef.current?.close();
  }, []);

  useEffect(() => { setUnauthorizedHandler(() => { clearSession(); }); }, [clearSession]);

  // restore session
  useEffect(() => {
    if (!getToken()) { setBooting(false); return; }
    api<User>("/api/auth/me").then(setUser).catch(() => setToken(null)).finally(() => setBooting(false));
  }, []);

  const refreshNow = useCallback(() => {
    api<LabState>("/api/lab/state").then((s) => { setLab(s); if (wsRef.current?.readyState !== 1) setPlayers(s.players); }).catch(() => {});
  }, []);
  const refresh = useCallback(() => {
    if (refreshTimer.current) window.clearTimeout(refreshTimer.current);
    refreshTimer.current = window.setTimeout(refreshNow, 150);
  }, [refreshNow]);

  // initial data when logged in
  useEffect(() => {
    if (!user) return;
    refreshNow();
    api<LabEvent[]>("/api/lab/events?limit=300").then(setEvents).catch(() => {});
    api<ChatMsg[]>("/api/chat/all").then((all) => {
      if (user.role === "admin") return setChat(all);
      api<ChatMsg[]>(`/api/chat/${user.role}`).then((team) =>
        setChat([...all, ...team].sort((a, b) => a.id - b.id))).catch(() => setChat(all));
    }).catch(() => {});
    if (user.role === "blue" || user.role === "admin")
      api<LabLog[]>("/api/blue/logs?limit=200").then(setLiveLogs).catch(() => {});
    const iv = window.setInterval(refreshNow, 15000);
    return () => window.clearInterval(iv);
  }, [user?.id, user?.role, refreshNow]);

  // websocket with reconnect
  useEffect(() => {
    if (!user) return;
    let stopped = false;
    let retry = 0;
    let pingIv: number | undefined;
    const connect = () => {
      const token = getToken();
      if (!token || stopped) return;
      setWsStatus("connecting");
      const proto = location.protocol === "https:" ? "wss" : "ws";
      const ws = new WebSocket(`${proto}://${location.host}/ws?token=${encodeURIComponent(token)}`);
      wsRef.current = ws;
      ws.onopen = () => {
        retry = 0;
        setWsStatus("online");
        pingIv = window.setInterval(() => ws.readyState === 1 && ws.send(JSON.stringify({ type: "ping", ts: performance.now() })), 10000);
        ws.send(JSON.stringify({ type: "ping", ts: performance.now() }));
      };
      ws.onmessage = (e) => {
        let msg: any;
        try { msg = JSON.parse(e.data); } catch { return; }
        bus.dispatchEvent(new CustomEvent(msg.type, { detail: msg }));
        switch (msg.type) {
          case "pong": setLatency(Math.round(performance.now() - msg.ts)); break;
          case "hello": case "presence": setPlayers(msg.players); break;
          case "event":
            setEvents((ev) => [msg.event, ...ev].slice(0, 500));
            if (["round", "compromise", "containment"].includes(msg.event.kind)) notify("info", msg.event.title);
            if (msg.event.kind === "mission") notify("ok", msg.event.title);
            if (msg.event.kind === "ids_alert") notify("alert", msg.event.title);
            if (msg.event.kind === "compromise") play("compromise");
            break;
          case "token":
            // the server changed this player's team (e.g. side swap in a tournament series)
            setToken(msg.token); setUser(msg.user); notify("info", msg.reason ?? "Ваша роль изменилась");
            break;
          case "achievement":
            play("achievement"); notify("ok", `🏆 Достижение «${msg.title}» (+${msg.xp} XP): ${msg.desc}`);
            break;
          case "ctf": play("flag"); break;
          case "alert": play("alert"); setLiveAlerts((a) => [msg.alert, ...a].slice(0, 300)); notify("alert", `${msg.alert.severity.toUpperCase()}: ${msg.alert.title}`); break;
          case "lablogs": setLiveLogs((l) => [...msg.logs.slice().reverse(), ...l].slice(0, 800)); break;
          case "chat": setChat((c) => [...c, msg.message].slice(-500)); break;
          case "score":
            setLab((s) => (s ? { ...s, scores: msg.scores } : s));
            refresh();
            break;
          case "health":
            setLab((s) => (s ? { ...s, nodes: s.nodes.map((n) => ({ ...n, online: msg.nodes[n.id]?.online ?? n.online, latency_ms: msg.nodes[n.id]?.latency_ms, live_ports: msg.nodes[n.id]?.ports ?? n.live_ports })) } : s));
            break;
          case "state_changed": case "round": case "missions_changed": case "alert_update": refresh(); break;
        }
      };
      ws.onclose = (e) => {
        window.clearInterval(pingIv);
        setWsStatus("offline");
        if (e.code === 4401) { clearSession(); return; }
        if (!stopped) window.setTimeout(connect, Math.min(10000, 800 * 2 ** retry++));
      };
    };
    connect();
    return () => { stopped = true; window.clearInterval(pingIv); wsRef.current?.close(); };
  }, [user?.id, user?.role, bus, notify, refresh, clearSession]);

  const sendChat = useCallback((channel: string, text: string) => {
    const ws = wsRef.current;
    if (!ws || ws.readyState !== 1) return false;
    ws.send(JSON.stringify({ type: "chat", channel, text }));
    return true;
  }, []);

  const login = useCallback((token: string, u: User) => { setToken(token); setUser(u); }, []);
  const logout = useCallback(async () => {
    try { await api("/api/auth/logout", { method: "POST" }); } catch { /* ignore */ }
    clearSession();
  }, [clearSession]);

  const value: Ctx = { user, booting, login, logout, setUser, lab, refresh, wsStatus, latency, events, liveAlerts,
    liveLogs, chat, sendChat, players, toasts, notify, dismiss, bus };
  return <LabCtx.Provider value={value}>{children}</LabCtx.Provider>;
}

/** helper: run an API action with toast feedback */
export function useAction() {
  const { notify, refresh } = useLab();
  const [busy, setBusy] = useState<string | null>(null);
  const run = useCallback(async <T,>(key: string, fn: () => Promise<T>, okMsg?: string | ((r: T) => string)): Promise<T | undefined> => {
    setBusy(key);
    try {
      const r = await fn();
      if (okMsg) notify("ok", typeof okMsg === "function" ? okMsg(r) : okMsg);
      refresh();
      return r;
    } catch (e: any) {
      notify("err", e?.message ?? String(e));
      return undefined;
    } finally {
      setBusy(null);
    }
  }, [notify, refresh]);
  return { busy, run };
}
