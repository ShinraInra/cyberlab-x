import { useEffect, useState } from "react";
import { Target, Trophy } from "lucide-react";
import { api } from "../lib/api";
import { useLab, useStream } from "../lib/store";
import type { Mission } from "../lib/types";
import { Badge, Empty, PageHeader, Panel, Progress, cx } from "../components/ui";
import { RoundControl } from "./Dashboard";

const DIFF_TONE: Record<string, any> = { easy: "green", medium: "amber", hard: "red" };

export default function Missions() {
  const { user, lab } = useLab();
  const [ms, setMs] = useState<Mission[]>([]);
  const load = () => api<Mission[]>("/api/lab/missions").then(setMs).catch(() => {});
  useEffect(() => { load(); }, []);
  useStream("missions_changed", load);
  useStream("round", load);
  const teams = user?.role === "admin" ? ["red", "blue"] : [user?.role ?? "red"];
  return (
    <div className="space-y-5">
      <PageHeader title="Миссии" subtitle="Задачи создаются случайно для каждой игры по её сценарию. Выполнение отслеживается автоматически."
        icon={<Target className="h-5 w-5" />} right={<RoundControl />} />
      {!lab?.round && <Panel><Empty icon={<Trophy className="h-6 w-6" />}>Игра не идёт. Начните игру, чтобы получить новый сценарий и набор задач.</Empty></Panel>}
      {lab?.round && teams.map((team) => {
        const list = ms.filter((m) => m.team === team);
        const done = list.filter((m) => m.status === "done").length;
        return (
          <Panel key={team} title={<span className={team === "red" ? "text-threat" : "text-azure"}>{team.toUpperCase()} TEAM · выполнено {done}/{list.length}</span>}
            right={<div className="w-48"><Progress value={(done / Math.max(1, list.length)) * 100} tone={team === "red" ? "red" : "blue"} /></div>}>
            <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
              {list.map((m) => (
                <div key={m.id} className={cx("rounded-xl border p-4 transition", m.status === "done" ? "border-neon/40 bg-neon/5" : m.status === "failed" ? "border-threat/30 opacity-50" : "border-ink-600 bg-ink-850/60 hover:border-ink-400")}>
                  <div className="flex items-center justify-between"><Badge tone={DIFF_TONE[m.difficulty] ?? "neutral"}>{({ easy: "лёгкая", medium: "средняя", hard: "сложная" } as Record<string, string>)[m.difficulty] ?? m.difficulty}</Badge><span className="font-mono text-sm text-amber">+{m.points} XP</span></div>
                  <div className="mt-2 font-medium text-white">{m.title}</div>
                  <div className="mt-1 text-sm text-ink-300">{m.description}</div>
                  <div className="mt-3"><Badge tone={m.status === "done" ? "green" : m.status === "failed" ? "red" : "neutral"}>{m.status === "open" ? "в процессе" : m.status === "done" ? "выполнено" : "провалено"}</Badge></div>
                </div>
              ))}
            </div>
          </Panel>
        );
      })}
    </div>
  );
}
