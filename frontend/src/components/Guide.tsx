import { useCallback, useEffect, useState } from "react";
import { CheckCircle2, ChevronDown, ChevronUp, Circle, Compass, X } from "lucide-react";
import { api } from "../lib/api";
import { useLab, useStream } from "../lib/store";
import { play } from "../lib/sound";
import { cx } from "./ui";

interface G { round_id: number | null; side: "red" | "blue" | null; steps: { key: string; title: string; how: string; done: boolean }[] }

/** "First steps" checklist: first attack for Red, first defense for Blue. Steps are ticked by the server from real actions. */
export default function Guide() {
  const { user, lab } = useLab();
  const [g, setG] = useState<G | null>(null);
  const [open, setOpen] = useState(true);
  const hiddenKey = user ? `clx-guide-hidden-${user.id}-${lab?.round?.id}` : "";
  const [hidden, setHidden] = useState(false);
  const load = useCallback(() => { api<G>("/api/progress/guide").then((x) => setG((old) => {
    if (old && x.steps.filter((s) => s.done).length > old.steps.filter((s) => s.done).length) play("click");
    return x;
  })).catch(() => {}); }, []);
  useEffect(() => { try { setHidden(localStorage.getItem(hiddenKey) === "1"); } catch { setHidden(false); } }, [hiddenKey]);
  useEffect(() => { if (lab?.round) load(); else setG(null); }, [lab?.round?.id, user?.role, load]);
  useStream("event", load);
  useStream("alert_update", load);
  if (!g || !g.round_id || !g.side || hidden) return null;
  const done = g.steps.filter((s) => s.done).length;
  const all = done === g.steps.length;
  const current = g.steps.find((s) => !s.done);
  return (
    <aside className="fixed bottom-4 right-4 z-40 w-[min(340px,calc(100vw-32px))] rounded-xl border border-neon/30 bg-ink-900/95 shadow-neon backdrop-blur" aria-label="Первые шаги">
      <div className="flex items-center gap-2 px-3 py-2">
        <Compass className="h-4 w-4 text-neon" />
        <button className="flex-1 text-left text-sm font-semibold text-white" onClick={() => setOpen(!open)}>
          {g.side === "red" ? "Первая атака" : "Первая защита"} · {done}/{g.steps.length}
        </button>
        <button className="text-ink-400 hover:text-white" onClick={() => setOpen(!open)} aria-label={open ? "Свернуть" : "Развернуть"}>{open ? <ChevronDown className="h-4 w-4" /> : <ChevronUp className="h-4 w-4" />}</button>
        <button className="text-ink-400 hover:text-white" aria-label="Скрыть подсказки" onClick={() => { try { localStorage.setItem(hiddenKey, "1"); } catch { /* ignore */ } setHidden(true); }}><X className="h-4 w-4" /></button>
      </div>
      {open && (
        <div className="space-y-2 border-t border-ink-700 px-3 py-2.5">
          {all && <div className="rounded-lg bg-neon/10 p-2 text-sm text-neon">Отлично! Все первые шаги выполнены — дальше действуйте самостоятельно.</div>}
          {g.steps.map((s) => (
            <div key={s.key} className={cx("flex gap-2 text-sm", s.done ? "text-ink-400" : "text-ink-100")}>
              {s.done ? <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-neon" /> : <Circle className="mt-0.5 h-4 w-4 shrink-0 text-ink-500" />}
              <div>
                <div className={cx(s.done && "line-through")}>{s.title}</div>
                {s === current && <div className="mt-0.5 text-xs text-ink-300">{s.how}</div>}
              </div>
            </div>
          ))}
        </div>
      )}
    </aside>
  );
}
