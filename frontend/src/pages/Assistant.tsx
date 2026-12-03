import { useEffect, useRef, useState } from "react";
import { Bot, Send, ShieldCheck, Sparkles, Bug, FileSearch, User as UserIcon } from "lucide-react";
import { api } from "../lib/api";
import { useLab } from "../lib/store";
import { PageHeader, Spinner, cx } from "../components/ui";

interface Answer {
  answer: string; enough_data?: boolean; disclaimer?: string;
  items?: (string | { key: string; title: string; node: string; severity: string; status?: string; what: string; risk: string; detect: string; fix: string[]; harden: string })[];
  sections?: { title: string; lines: string[] }[];
}
interface Msg { from: "me" | "ai"; text?: string; data?: Answer }

const QUICK = [
  { q: "Объясни найденные уязвимости", icon: <Bug className="h-4 w-4" /> },
  { q: "Проанализируй журналы и подозрительную активность", icon: <FileSearch className="h-4 w-4" /> },
  { q: "Как усилить защиту?", icon: <ShieldCheck className="h-4 w-4" /> },
  { q: "Что такое SQL-инъекция?", icon: <Sparkles className="h-4 w-4" /> },
];

export default function Assistant() {
  const { lab } = useLab();
  const [msgs, setMsgs] = useState<Msg[]>([{ from: "ai", text: "Привет! Я ИИ-помощник CYBERLAB X. Объясняю уязвимости, разбираю журналы и подсказываю, как безопасно исправить проблемы. Я опираюсь только на реальные данные вашей игры и честно скажу, если данных не хватает." }]);
  const [q, setQ] = useState("");
  const [busy, setBusy] = useState(false);
  const end = useRef<HTMLDivElement>(null);
  useEffect(() => { end.current?.scrollIntoView({ behavior: "smooth", block: "end" }); }, [msgs]);

  const ask = async (question: string) => {
    if (!question.trim() || busy) return;
    setMsgs((m) => [...m, { from: "me", text: question }]);
    setQ("");
    setBusy(true);
    try {
      const data = await api<Answer>("/api/game/assistant/ask", { body: { question } });
      setMsgs((m) => [...m, { from: "ai", data }]);
    } catch (e: any) {
      setMsgs((m) => [...m, { from: "ai", text: `Ошибка: ${e.message}` }]);
    } finally { setBusy(false); }
  };

  return (
    <div className="flex h-[calc(100vh-7.5rem)] flex-col gap-4 animate-fadeIn">
      <PageHeader title="ИИ-помощник по безопасности" subtitle={lab?.round ? `Анализирую текущую игру #${lab.round.id}` : "Нет активной игры: могу объяснить общие темы"} icon={<Bot />} />
      <div className="flex flex-wrap gap-2">
        {QUICK.map((x) => (
          <button key={x.q} className="btn-ghost text-xs" onClick={() => ask(x.q)} disabled={busy}>{x.icon}{x.q}</button>
        ))}
      </div>
      <div className="panel flex-1 overflow-y-auto p-4" aria-live="polite">
        <div className="space-y-4">
          {msgs.map((m, i) => (
            <div key={i} className={cx("flex gap-3", m.from === "me" && "flex-row-reverse")}>
              <div className={cx("grid h-8 w-8 shrink-0 place-items-center rounded-full border", m.from === "me" ? "border-ink-500 text-ink-200" : "border-cyan/40 bg-cyan/10 text-cyan")}>
                {m.from === "me" ? <UserIcon className="h-4 w-4" /> : <Bot className="h-4 w-4" />}
              </div>
              <div className={cx("max-w-[85%] rounded-xl px-4 py-3 text-sm leading-relaxed", m.from === "me" ? "bg-neon/10 text-white" : "border border-ink-600 bg-ink-850 text-ink-100")}>
                {m.text}
                {m.data && <AnswerView a={m.data} />}
              </div>
            </div>
          ))}
          {busy && <div className="flex items-center gap-2 text-sm text-ink-300"><Spinner /> Анализирую данные лаборатории…</div>}
          <div ref={end} />
        </div>
      </div>
      <form className="flex gap-2" onSubmit={(e) => { e.preventDefault(); ask(q); }}>
        <input className="input" placeholder="Спросите, например: «почему сработал алерт?» или «как исправить XSS?»" value={q} onChange={(e) => setQ(e.target.value)} maxLength={500} aria-label="Вопрос помощнику" />
        <button className="btn-primary" disabled={busy || !q.trim()}><Send className="h-4 w-4" /> Спросить</button>
      </form>
    </div>
  );
}

function AnswerView({ a }: { a: Answer }) {
  return (
    <div className="space-y-3">
      <div className={cx(a.enough_data === false && "text-amber")}>{a.answer}</div>
      {a.sections?.map((s) => (
        <div key={s.title}>
          <div className="mb-1 font-semibold text-white">{s.title}</div>
          <ul className="space-y-1">{s.lines.map((l, i) => <li key={i} className="text-ink-200">• {l}</li>)}</ul>
        </div>
      ))}
      {a.items?.map((it, i) => typeof it === "string" ? (
        <div key={i} className="text-ink-200">• {it}</div>
      ) : (
        <div key={it.key} className="rounded-lg border border-ink-600 bg-ink-900 p-3">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-semibold text-white">{it.title}</span>
            <span className="font-mono text-[11px] text-ink-400">{it.node} · важность: {it.severity}</span>
            {it.status && <span className="rounded bg-ink-700 px-1.5 text-[11px] text-ink-200">{it.status}</span>}
          </div>
          <p className="mt-1.5"><b className="text-ink-200">Что это:</b> {it.what}</p>
          <p className="mt-1"><b className="text-ink-200">Чем опасно:</b> {it.risk}</p>
          <p className="mt-1"><b className="text-ink-200">Как заметить:</b> {it.detect}</p>
          <div className="mt-1"><b className="text-neon">Как безопасно исправить:</b>
            <ol className="ml-5 list-decimal">{it.fix.map((f) => <li key={f}>{f}</li>)}</ol>
          </div>
          <p className="mt-1 text-xs text-ink-300">Совет: {it.harden}</p>
        </div>
      ))}
      {a.disclaimer && <div className="text-[11px] text-ink-400">{a.disclaimer}</div>}
    </div>
  );
}
