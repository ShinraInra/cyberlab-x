import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { CalendarDays, Flame, Play, Timer, Trophy } from "lucide-react";
import { api } from "../lib/api";
import { useLab, useStream } from "../lib/store";
import { fmtDur } from "../lib/game";
import { Badge, Empty, PageHeader, Panel, Spinner } from "../components/ui";

interface Daily {
  date: string; key: string; title: string; node: string; hint: string; solved: boolean; my: { seconds: number } | null;
  streak: number; leaderboard: { user: string; user_id: number; seconds: number }[]; running: boolean; minutes: number;
}

export default function DailyPage() {
  const { notify, login, user } = useLab();
  const navigate = useNavigate();
  const [d, setD] = useState<Daily | null>(null);
  const [busy, setBusy] = useState(false);
  const load = () => api<Daily>("/api/progress/daily").then(setD).catch(() => {});
  useEffect(() => { load(); }, []);
  useStream("ctf", load);
  useStream("session", load);
  if (!d) return <div className="grid h-64 place-items-center"><Spinner className="h-6 w-6 text-neon" /></div>;
  const start = async () => {
    setBusy(true);
    try {
      const r = await api<any>("/api/progress/daily/start", { method: "POST" });
      if (r.token) login(r.token, r.user);
      notify("ok", "Задание дня началось — таймер запущен");
      navigate("/ctf");
    } catch (e: any) { notify("err", e.message); } finally { setBusy(false); }
  };
  return (
    <div className="space-y-5 animate-fadeIn">
      <PageHeader title="Задание дня" subtitle={`${new Date(d.date).toLocaleDateString("ru-RU", { day: "numeric", month: "long" })} · одно задание для всех, новое каждый день`} icon={<CalendarDays />} />
      <div className="grid gap-4 lg:grid-cols-[1.3fr_1fr]">
        <Panel title="Сегодняшняя цель">
          <div className="text-xl font-bold text-white">{d.title}</div>
          <div className="mt-1 text-sm text-ink-300">Сервер: <span className="font-mono">{d.node}</span> · время: {d.minutes} минут</div>
          <p className="mt-3 text-sm text-ink-200"><b className="text-white">Подсказка:</b> {d.hint}</p>
          <p className="mt-2 text-xs text-ink-400">Найдите флаг формата CLX{"{…}"} и сдайте его. В таблицу попадает время от старта до правильного флага (лучшая попытка за день).</p>
          <div className="mt-4 flex flex-wrap items-center gap-3">
            {d.running ? <button className="btn-primary" onClick={() => navigate("/ctf")}><Play className="h-4 w-4" /> Вернуться к заданию</button>
              : <button className="btn-primary" onClick={start} disabled={busy || !user || !["red", "blue"].includes(user.role)}><Play className="h-4 w-4" /> {d.solved ? "Пройти ещё раз" : "Начать"}</button>}
            {d.solved && d.my && <Badge tone="green">решено за {fmtDur(d.my.seconds)}</Badge>}
            <span className="flex items-center gap-1 text-sm text-amber"><Flame className="h-4 w-4" /> серия: {d.streak} {d.streak === 1 ? "день" : d.streak >= 2 && d.streak <= 4 ? "дня" : "дней"}</span>
          </div>
        </Panel>
        <Panel title="Таблица дня" icon={<Trophy />} bodyClass="p-0">
          {d.leaderboard.length === 0 ? <Empty>Сегодня задание ещё никто не решил. Будьте первым!</Empty> : (
            <table className="tbl">
              <thead><tr><th>#</th><th>Игрок</th><th><Timer className="inline h-3.5 w-3.5" /> Время</th></tr></thead>
              <tbody>
                {d.leaderboard.map((r, i) => (
                  <tr key={r.user_id} className={r.user_id === user?.id ? "bg-neon/5" : ""}>
                    <td className="font-mono">{i + 1}</td><td className="text-white">{r.user}</td><td className="font-mono">{fmtDur(r.seconds)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Panel>
      </div>
    </div>
  );
}
