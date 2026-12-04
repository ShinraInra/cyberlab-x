import { useCallback, useEffect, useState } from "react";
import { api } from "./api";
import { useLab, useStream } from "./store";

export type Mode = "cyber_war" | "pvai" | "ctf" | "replay" | "training";
export type AiLevel = "beginner" | "intermediate" | "advanced" | "expert";

export interface ModeStatus { available: boolean; status: string; opponent?: { display_name: string; role: string } | null }
export interface ModesInfo { running: boolean; can_play: boolean; modes: Record<Mode, ModeStatus>; ai_levels: Record<AiLevel, string> }

export interface GameSession {
  id: string | null; mode: Exclude<Mode, "replay"> | "daily"; status: string; round_id: number; difficulty: string; minutes?: number;
  ai_side?: string | null; ai_level?: AiLevel | null; red?: string | null; blue?: string | null;
  red_user_id?: number | null; blue_user_id?: number | null; created_at?: string; ended_at?: string | null;
  result?: { winner: string; scores: { red: number; blue: number }; reason?: string } | null;
}
export interface AiStatus { side: string; level: AiLevel; label: string; phase: string; decisions: number }
export interface CurrentGame { session: GameSession | null; my_side?: "red" | "blue" | null; ai?: AiStatus | null; ends_at?: string }

export const MODE_RU: Record<Mode | "daily", string> = {
  cyber_war: "Кибервойна", pvai: "Игрок против ИИ", ctf: "CTF Arena", replay: "Attack Replay", training: "Тренировка",
  daily: "Задание дня",
};
export const LEVEL_RU: Record<AiLevel, string> = { beginner: "Новичок", intermediate: "Средний", advanced: "Продвинутый", expert: "Эксперт" };
export const DIFF_RU: Record<string, string> = { easy: "Лёгкая", normal: "Средняя", hard: "Сложная" };
export const SIDE_RU: Record<string, string> = { red: "Red Team · атака", blue: "Blue Team · защита" };

export function fmtDur(s: number | null | undefined): string {
  if (s === null || s === undefined) return "—";
  const m = Math.floor(s / 60);
  return m ? `${m} мин ${s % 60} с` : `${s} с`;
}

/** Current game of the lab (session restore after reload / reconnect) + live AI status. */
export function useCurrentGame() {
  const { user } = useLab();
  const [game, setGame] = useState<CurrentGame | null>(null);
  const [ai, setAi] = useState<AiStatus | null>(null);
  const load = useCallback(() => {
    api<CurrentGame>("/api/game/current").then((g) => { setGame(g); setAi(g.ai ?? null); }).catch(() => {});
  }, []);
  useEffect(() => { if (user) load(); }, [user?.id, user?.role, load]);
  useStream("session", load);
  useStream("round", load);
  useStream("hello", load); // websocket (re)connected -> resync
  useStream("ai_status", (m) => setAi((a) => ({ ...(a ?? { label: "" }), ...m } as AiStatus)));
  return { game, ai: game?.session ? ai : null, reload: load };
}
