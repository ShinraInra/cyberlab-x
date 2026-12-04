import { useCallback, useEffect, useLayoutEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { ChevronLeft, ChevronRight, X } from "lucide-react";
import { useLab } from "../lib/store";

/** Interactive first-login tour: highlights real interface elements one by one. */
interface Step { target?: string; title: string; text: string; route?: string }
const STEPS: Step[] = [
  { title: "Добро пожаловать в CYBERLAB X!", text: "Это учебный полигон: одна команда атакует изолированную учебную сеть, другая её защищает. Покажем главное за минуту — подсвеченные элементы можно сразу нажимать после тура." },
  { target: '[data-tour="/"]', route: "/", title: "Battle Arena — выбор режима", text: "Отсюда начинается любая игра: Кибервойна с другом, бой против ИИ, CTF, тренировка и просмотр повторов." },
  { target: '[data-tour="modes"]', route: "/", title: "Режимы", text: "Новичкам советуем «Тренировку» или «Игрок против ИИ» с уровнем «Новичок» — ИИ подсказывает и иногда ошибается." },
  { target: '[data-tour="/learn"]', title: "Учебник", text: "Короткие уроки по каждой уязвимости, тест из 5 вопросов и практика в лаборатории с одной включённой уязвимостью." },
  { target: '[data-tour="/daily"]', title: "Задание дня", text: "Каждый день новый флаг для всех игроков и своя таблица лидеров по времени." },
  { target: '[data-tour="/tournaments"]', title: "Сезоны и турниры", text: "Месячный рейтинг и турниры на выбывание: серии до 2–3 побед со сменой сторон." },
  { target: '[data-tour="/profile"]', title: "Профиль", text: "Ранг от «Стажёра» до «Элиты», достижения, графики и подсказки о сильных и слабых темах." },
  { target: '[data-tour="sound"]', title: "Звук", text: "Сигналы тревоги, взлома и победы. Можно выключить в любой момент." },
  { target: '[data-tour="help"]', title: "Помощь всегда рядом", text: "Эта кнопка снова запустит тур. Во время игры справа внизу появится чек-лист «Первые шаги» — он сам отмечает выполненные действия." },
];

export function tourKey(uid: number) { return `clx-tour-done-${uid}`; }

export default function Tour({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { user } = useLab();
  const navigate = useNavigate();
  const [i, setI] = useState(0);
  const [rect, setRect] = useState<DOMRect | null>(null);
  const step = STEPS[i];

  const measure = useCallback(() => {
    if (!step?.target) return setRect(null);
    const el = document.querySelector(step.target) as HTMLElement | null;
    if (!el || el.offsetParent === null) return setRect(null); // hidden (e.g. collapsed mobile menu) -> centred card
    el.scrollIntoView({ block: "nearest", behavior: "smooth" });
    setRect(el.getBoundingClientRect());
  }, [step]);

  useEffect(() => { if (open) setI(0); }, [open]);
  useEffect(() => { if (open && step?.route) navigate(step.route); }, [open, i]); // eslint-disable-line react-hooks/exhaustive-deps
  useLayoutEffect(() => {
    if (!open) return;
    const t = window.setTimeout(measure, 120);
    window.addEventListener("resize", measure);
    return () => { window.clearTimeout(t); window.removeEventListener("resize", measure); };
  }, [open, i, measure]);
  useEffect(() => {
    if (!open) return;
    const key = (e: KeyboardEvent) => { if (e.key === "Escape") finish(); if (e.key === "ArrowRight") next(); if (e.key === "ArrowLeft") setI((x) => Math.max(0, x - 1)); };
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  });

  if (!open || !step) return null;
  const finish = () => { try { if (user) localStorage.setItem(tourKey(user.id), "1"); } catch { /* ignore */ } onClose(); };
  const next = () => (i + 1 < STEPS.length ? setI(i + 1) : finish());
  const pad = 6;
  const card: React.CSSProperties = rect
    ? { position: "fixed", top: Math.min(window.innerHeight - 230, rect.bottom + 12), left: Math.max(12, Math.min(window.innerWidth - 352, rect.left)), width: 340 }
    : { position: "fixed", top: "50%", left: "50%", transform: "translate(-50%,-50%)", width: "min(420px, calc(100vw - 32px))" };
  if (rect && rect.right + 360 < window.innerWidth && rect.height > 120) { card.top = Math.max(12, rect.top); card.left = rect.right + 14; }
  return (
    <div className="fixed inset-0 z-[100]" role="dialog" aria-modal="true" aria-label="Знакомство с интерфейсом">
      {rect ? (
        <div className="pointer-events-none fixed rounded-xl border-2 border-neon shadow-[0_0_0_9999px_rgba(2,6,14,0.72)] transition-all duration-300"
          style={{ top: rect.top - pad, left: rect.left - pad, width: rect.width + pad * 2, height: rect.height + pad * 2 }} />
      ) : <div className="fixed inset-0 bg-ink-950/75" />}
      <div style={card} className="panel border-neon/40 p-4 shadow-neon">
        <div className="flex items-start gap-2">
          <div className="label !text-neon">Шаг {i + 1} из {STEPS.length}</div>
          <button className="ml-auto text-ink-400 hover:text-white" onClick={finish} aria-label="Закрыть тур"><X className="h-4 w-4" /></button>
        </div>
        <div className="mt-1 text-lg font-bold text-white">{step.title}</div>
        <p className="mt-1 text-sm text-ink-200">{step.text}</p>
        <div className="mt-4 flex items-center gap-2">
          <button className="btn-ghost !py-1.5 text-xs" onClick={finish}>Пропустить</button>
          <span className="ml-auto" />
          {i > 0 && <button className="btn-ghost !px-2 !py-1.5" onClick={() => setI(i - 1)} aria-label="Назад"><ChevronLeft className="h-4 w-4" /></button>}
          <button className="btn-primary !py-1.5" onClick={next}>{i + 1 < STEPS.length ? <>Далее <ChevronRight className="h-4 w-4" /></> : "Начать играть"}</button>
        </div>
      </div>
    </div>
  );
}
