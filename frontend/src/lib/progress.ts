import {
  Award, Bot, BookOpen, Calendar, Crown, Droplet, EyeOff, Flag, Flame, GraduationCap, Medal, Shield, Trophy, Wrench,
} from "lucide-react";
import type { ReactNode } from "react";
import { createElement } from "react";

const ICONS: Record<string, any> = {
  droplet: Droplet, "eye-off": EyeOff, shield: Shield, trophy: Trophy, bot: Bot, wrench: Wrench, medal: Medal,
  flag: Flag, calendar: Calendar, flame: Flame, book: BookOpen, graduation: GraduationCap, crown: Crown,
};
export function achIcon(name: string, className = "h-5 w-5"): ReactNode {
  return createElement(ICONS[name] ?? Award, { className });
}

export interface Rank { level: number; title: string; xp: number; from: number; next: number | null; next_title: string | null; progress: number }
export interface Ach { key: string; title: string; desc: string; xp: number; icon: string; unlocked: boolean; ts: string | null }
export interface TopicRow { category: string; title: string; seen: number; exploited?: number; fixed_first?: number; missed?: number; detected?: number }
export interface HistoryItem { round_id: number; mode: string; side: "red" | "blue"; result: "win" | "loss" | "draw" | "solo"; score: number; opp_score: number; date: string; ai_level: string | null; difficulty: string }
export interface Profile {
  user: { id: number; display_name: string; username: string; role: string; rating: number; created_at: string };
  rank: Rank;
  totals: { games: number; wins: number; losses: number; draws: number; by_mode: Record<string, number>; flags: number; lessons_passed: number; lessons_total: number; achievements: number; achievements_total: number };
  achievements: Ach[];
  topics: { red: TopicRow[]; blue: TopicRow[]; strong: string[]; weak: string[]; enough_data: boolean; note: string | null };
  graph: { n: number; date: string; score: number; wins: number }[];
  history: HistoryItem[];
}
export const RESULT_RU: Record<string, string> = { win: "победа", loss: "поражение", draw: "ничья", solo: "соло" };
