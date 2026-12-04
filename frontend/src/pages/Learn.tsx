import { useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { ArrowLeft, BookOpen, CheckCircle2, Circle, Crosshair, FlaskConical, GraduationCap, ShieldCheck, XCircle } from "lucide-react";
import { api } from "../lib/api";
import { useLab } from "../lib/store";
import { play } from "../lib/sound";
import { Badge, Empty, PageHeader, Panel, Progress, Spinner, cx } from "../components/ui";

interface LP { passed: boolean; best_score: number; total: number; attempts: number; practiced: boolean }
interface Card { key: string; title: string; node: string; category: string; category_ru: string; difficulty: string; severity: string; progress: LP }
interface Lesson extends Card {
  what: string; risk: string; detect: string; fix: string[]; harden: string; red_hint: string; blue_hint: string;
  quiz: { id: string; question: string; options: string[] }[]; pass_score: number;
}

export function LearnList() {
  const [list, setList] = useState<Card[] | null>(null);
  useEffect(() => { api<Card[]>("/api/progress/lessons").then(setList).catch(() => setList([])); }, []);
  if (!list) return <div className="grid h-64 place-items-center"><Spinner className="h-6 w-6 text-neon" /></div>;
  const passed = list.filter((l) => l.progress.passed).length;
  return (
    <div className="space-y-5 animate-fadeIn">
      <PageHeader title="Учебник" subtitle="Урок → тест → практика в настоящей учебной лаборатории" icon={<GraduationCap />} />
      <div className="panel flex flex-wrap items-center gap-4 p-4">
        <div className="min-w-[200px] flex-1">
          <div className="text-sm text-ink-200">Пройдено уроков: <b className="text-white">{passed} из {list.length}</b></div>
          <div className="mt-2"><Progress value={(100 * passed) / Math.max(1, list.length)} /></div>
        </div>
        <div className="text-xs text-ink-300">За каждый сданный тест +40 XP. Тест считается сданным при 4 правильных ответах из 5.</div>
      </div>
      <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
        {list.map((l, i) => (
          <Link key={l.key} to={`/learn/${l.key}`} className="panel group flex flex-col p-4 transition hover:border-neon/40">
            <div className="flex items-center gap-2">
              <span className="font-mono text-xs text-ink-400">Урок {i + 1}</span>
              <Badge tone={l.difficulty === "легко" ? "green" : "amber"}>{l.difficulty}</Badge>
              <span className="ml-auto">{l.progress.passed ? <CheckCircle2 className="h-5 w-5 text-neon" /> : <Circle className="h-5 w-5 text-ink-500" />}</span>
            </div>
            <div className="mt-2 font-semibold text-white group-hover:text-neon">{l.title}</div>
            <div className="mt-1 text-xs text-ink-300">Тема: {l.category_ru} · сервер {l.node}</div>
            <div className="mt-3 flex gap-2 text-[11px]">
              <span className={l.progress.passed ? "text-neon" : "text-ink-400"}>тест {l.progress.passed ? `сдан (${l.progress.best_score}/${l.progress.total})` : l.progress.attempts ? `не сдан, попыток: ${l.progress.attempts}` : "не начат"}</span>
              <span className={l.progress.practiced ? "text-neon" : "text-ink-400"}>· практика {l.progress.practiced ? "выполнена" : "не выполнена"}</span>
            </div>
          </Link>
        ))}
      </div>
    </div>
  );
}

export function LearnLesson() {
  const { key } = useParams();
  const navigate = useNavigate();
  const { notify, login } = useLab();
  const [l, setL] = useState<Lesson | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [answers, setAnswers] = useState<Record<string, number>>({});
  const [res, setRes] = useState<any>(null);
  const [busy, setBusy] = useState(false);
  const load = () => api<Lesson>(`/api/progress/lessons/${key}`).then(setL).catch((e) => setErr(e.message));
  useEffect(() => { setRes(null); setAnswers({}); load(); }, [key]);
  if (err) return <Panel><Empty>{err}</Empty></Panel>;
  if (!l) return <div className="grid h-64 place-items-center"><Spinner className="h-6 w-6 text-neon" /></div>;

  const submit = async () => {
    setBusy(true);
    try {
      const r = await api<any>(`/api/progress/lessons/${key}/quiz`, { body: { answers } });
      setRes(r); play(r.passed ? "achievement" : "click"); load();
    } catch (e: any) { notify("err", e.message); } finally { setBusy(false); }
  };
  const practice = async () => {
    setBusy(true);
    try {
      const r = await api<any>(`/api/progress/lessons/${key}/practice`, { method: "POST" });
      if (r.token) login(r.token, r.user);
      notify("ok", "Практика началась: в лаборатории включена только эта уязвимость");
      navigate("/red");
    } catch (e: any) { notify("err", e.message); } finally { setBusy(false); }
  };
  const detail = (id: string) => res?.details?.find((d: any) => d.id === id);

  return (
    <div className="space-y-5 animate-fadeIn">
      <Link to="/learn" className="inline-flex items-center gap-1 text-sm text-ink-300 hover:text-neon"><ArrowLeft className="h-4 w-4" /> Все уроки</Link>
      <PageHeader title={l.title} subtitle={`Тема: ${l.category_ru} · сервер ${l.node} · сложность: ${l.difficulty}`} icon={<BookOpen />}
        right={l.progress.passed ? <Badge tone="green">тест сдан</Badge> : undefined} />
      <div className="grid gap-4 lg:grid-cols-2">
        <Panel title="1. Теория">
          <div className="space-y-3 text-sm leading-relaxed text-ink-100">
            <p><b className="text-white">Что это.</b> {l.what}</p>
            <p><b className="text-white">Чем опасно.</b> {l.risk}</p>
            <p><b className="text-white">Как заметить.</b> {l.detect}</p>
            <div><b className="text-neon">Как правильно исправить:</b>
              <ol className="ml-5 mt-1 list-decimal space-y-0.5">{l.fix.map((f) => <li key={f}>{f}</li>)}</ol></div>
            <p className="text-ink-300">Совет: {l.harden}</p>
          </div>
        </Panel>
        <div className="space-y-4">
          <Panel title="Подсказки для практики">
            <div className="space-y-2 text-sm">
              <div className="flex gap-2"><Crosshair className="mt-0.5 h-4 w-4 shrink-0 text-threat" /><span><b className="text-threat">Атакующему:</b> {l.red_hint}</span></div>
              <div className="flex gap-2"><ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-azure" /><span><b className="text-azure">Защитнику:</b> {l.blue_hint}</span></div>
            </div>
          </Panel>
          <Panel title="3. Практика в лаборатории" icon={<FlaskConical />}>
            <p className="text-sm text-ink-200">Запустится тренировка на 15 минут: в изолированной учебной сети будет включена только эта уязвимость. Найдите её и сдайте флаг или доказательство.</p>
            <button className="btn-primary mt-3" onClick={practice} disabled={busy}><FlaskConical className="h-4 w-4" /> Начать практику</button>
            {l.progress.practiced && <div className="mt-2 text-xs text-neon">Практика по этому уроку уже выполнена.</div>}
            {!l.progress.passed && <div className="mt-2 text-xs text-ink-400">Рекомендуем сначала сдать тест.</div>}
          </Panel>
        </div>
      </div>

      <Panel title={`2. Тест (нужно ${l.pass_score} из ${l.quiz.length})`}>
        <div className="space-y-5">
          {l.quiz.map((q, qi) => {
            const d = detail(q.id);
            return (
              <fieldset key={q.id}>
                <legend className="mb-2 flex items-center gap-2 text-sm font-semibold text-white">
                  {d && (d.correct ? <CheckCircle2 className="h-4 w-4 text-neon" /> : <XCircle className="h-4 w-4 text-threat" />)}
                  {qi + 1}. {q.question}
                </legend>
                <div className="grid gap-2">
                  {q.options.map((o, i) => (
                    <label key={i} className={cx("flex cursor-pointer gap-2 rounded-lg border px-3 py-2 text-sm transition",
                      answers[q.id] === i ? "border-neon/60 bg-neon/5 text-white" : "border-ink-700 text-ink-200 hover:border-ink-500",
                      d && d.right_option === i && "!border-neon")}>
                      <input type="radio" name={q.id} className="mt-1 accent-[#22f5a0]" checked={answers[q.id] === i}
                        onChange={() => { setAnswers((a) => ({ ...a, [q.id]: i })); setRes(null); }} />
                      <span>{o}</span>
                    </label>
                  ))}
                </div>
              </fieldset>
            );
          })}
        </div>
        <div className="mt-5 flex flex-wrap items-center gap-3">
          <button className="btn-primary" onClick={submit} disabled={busy || Object.keys(answers).length < l.quiz.length}>Проверить ответы</button>
          {Object.keys(answers).length < l.quiz.length && <span className="text-xs text-ink-400">Ответьте на все вопросы</span>}
          {res && <span className={cx("text-sm font-semibold", res.passed ? "text-neon" : "text-amber")}>{res.score} из {res.total}. {res.message}</span>}
        </div>
      </Panel>
    </div>
  );
}
