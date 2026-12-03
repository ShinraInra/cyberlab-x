import { useEffect, useState, type ReactNode } from "react";
import { Link, useParams } from "react-router-dom";
import {
  AlertTriangle, Bot, Bug, CheckCircle2, Clock, Crown, History, Lightbulb, RotateCcw, ShieldCheck, Swords, Timer, Trophy,
} from "lucide-react";
import { api } from "../lib/api";
import { useLab } from "../lib/store";
import { DIFF_RU, LEVEL_RU, MODE_RU, fmtDur, type AiLevel } from "../lib/game";
import { Empty, Panel, Spinner, Tip, cx } from "../components/ui";

export default function Result() {
  const { roundId } = useParams();
  const { user } = useLab();
  const [r, setR] = useState<any>(null);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => { api(`/api/game/result/${roundId}`).then(setR).catch((e) => setErr(e.message)); }, [roundId]);
  if (err) return <Panel><Empty icon={<AlertTriangle />}>{err}</Empty></Panel>;
  if (!r) return <div className="grid h-64 place-items-center"><Spinner className="h-6 w-6 text-neon" /></div>;

  const s = r.summary;
  const winnerName = r.winner === "red" ? r.players.red : r.winner === "blue" ? r.players.blue : null;
  const iWon = user && ((r.winner === "red" && r.players.red === user.display_name) || (r.winner === "blue" && r.players.blue === user.display_name));
  const tone = r.winner === "red" ? "text-threat" : r.winner === "blue" ? "text-azure" : "text-amber";
  const ctf = r.mode === "ctf";

  return (
    <div className="space-y-5 animate-fadeIn">
      {/* banner */}
      <section className={cx("relative overflow-hidden rounded-2xl border p-6 text-center sm:p-10",
        r.winner === "red" ? "border-threat/50 bg-[radial-gradient(60%_100%_at_50%_0%,rgba(255,59,92,.25),transparent)]" :
          r.winner === "blue" ? "border-azure/50 bg-[radial-gradient(60%_100%_at_50%_0%,rgba(59,140,255,.25),transparent)]" :
            "border-amber/40 bg-[radial-gradient(60%_100%_at_50%_0%,rgba(255,176,32,.18),transparent)]")}>
        <div className="label">{MODE_RU[r.mode as keyof typeof MODE_RU]} · {DIFF_RU[r.difficulty] ?? r.difficulty} · игра #{r.round_id}</div>
        <Crown className={cx("mx-auto mt-3 h-10 w-10", tone)} />
        <h1 className={cx("arena-vs mt-2 text-3xl font-black sm:text-5xl", tone)}>
          {ctf ? "CTF завершён" : r.winner === "draw" ? "НИЧЬЯ" : `ПОБЕДА ${r.winner === "red" ? "RED TEAM" : "BLUE TEAM"}`}
        </h1>
        {!ctf && winnerName && <div className="mt-1 text-ink-200">{winnerName}{iWon ? " — это вы! 🎉" : ""}</div>}
        <div className="mt-6 flex items-center justify-center gap-6">
          <ScoreBox team="red" name={r.players.red} score={r.scores.red} grade={r.grades.red} />
          <div className="font-mono text-2xl text-ink-400">VS</div>
          <ScoreBox team="blue" name={r.players.blue} score={r.scores.blue} grade={r.grades.blue} />
        </div>
        <div className="mt-4 text-xs text-ink-300">Длительность: {fmtDur(r.duration_s)}{r.reason ? ` · причина окончания: ${r.reason}` : ""}</div>
        <div className="mt-5 flex flex-wrap justify-center gap-2">
          <Link to={`/replay/${r.round_id}`} className="btn-primary"><History className="h-4 w-4" /> Смотреть повтор</Link>
          <Link to="/" className="btn-ghost"><RotateCcw className="h-4 w-4" /> Сыграть ещё</Link>
          <Link to="/assistant" className="btn-ghost"><Bot className="h-4 w-4" /> Спросить ИИ-помощника</Link>
        </div>
      </section>

      {/* key numbers */}
      <section className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <Metric icon={<Bug />} label="Уязвимостей в игре" value={s.total} tip="Сколько слабых мест было заложено в сценарий" />
        <Metric icon={<Swords />} label="Взломано" value={s.exploited} tone="red" tip="Уязвимости, которые атакующий подтвердил (захватил флаг или доказательство)" />
        <Metric icon={<ShieldCheck />} label="Исправлено" value={s.fixed} tone="blue" tip={`Из них до взлома: ${s.fixed_before_exploit}`} />
        <Metric icon={<AlertTriangle />} label="Пропущено событий" value={s.missed_alerts + s.undetected_exploits} tone="amber"
          tip={`Неразобранных алертов: ${s.missed_alerts}; взломов, которые защита не заметила: ${s.undetected_exploits}`} />
        <Metric icon={<Clock />} label="Первая тревога" value={fmtDur(s.first_alert_s)} tip="Через сколько после старта система обнаружения впервые заметила атаку" />
        <Metric icon={<Timer />} label="Среднее время обнаружения" value={fmtDur(s.avg_detect_s)} tip="От старта игры до момента, когда защита выявила уязвимость" />
        <Metric icon={<CheckCircle2 />} label="Среднее время устранения" value={fmtDur(s.avg_fix_after_detect_s)} tip="От обнаружения уязвимости до её исправления" />
        <Metric icon={<Trophy />} label="Алертов разобрано" value={`${s.alerts_acked} / ${s.alerts}`} tip={`Среднее время реакции: ${fmtDur(s.avg_ack_s)}`} />
      </section>

      {r.ai && (
        <div className="panel flex flex-wrap items-center gap-4 p-4 text-sm">
          <Bot className="h-5 w-5 text-cyan" />
          <span className="text-white">ИИ-противник ({r.ai.side === "red" ? "атака" : "защита"}, {LEVEL_RU[r.ai.level as AiLevel]})</span>
          <span className="text-ink-300">решений: {r.ai.decisions}</span>
          <span className="text-neon">успешных: {r.ai.successful}</span>
          <span className="text-amber">ошибок: {r.ai.mistakes}</span>
          <Link to={`/replay/${r.round_id}`} className="ml-auto text-xs text-ink-300 hover:text-neon">Каждое решение ИИ — в повторе →</Link>
        </div>
      )}
      {r.ctf && (
        <div className="panel flex flex-wrap items-center gap-4 p-4 text-sm">
          <span className="text-white">CTF: найдено флагов {r.ctf.solved} из {r.ctf.challenges}</span>
          <span className="text-ink-300">попыток: {r.ctf.attempts}</span>
          <span className="text-neon">очков: {r.ctf.points}</span>
        </div>
      )}

      <div className="grid gap-4 lg:grid-cols-[1fr_380px]">
        <Panel title="Что произошло с каждой уязвимостью" bodyClass="p-0">
          <div className="overflow-x-auto">
            <table className="tbl">
              <thead><tr><th>Уязвимость</th><th>Хост</th><th>Найдена защитой</th><th>Взломана</th><th>Исправлена</th></tr></thead>
              <tbody>
                {r.vulns.map((v: any) => (
                  <tr key={v.key}>
                    <td><div className="text-ink-100">{v.title}</div><div className="text-[11px] text-ink-400">важность: {v.severity_ru}</div></td>
                    <td className="font-mono text-xs">{v.node}</td>
                    <td className={v.identified ? "text-azure" : "text-ink-400"}>{v.identified ? fmtDur(v.detect_after_s) : "нет"}</td>
                    <td className={v.captured ? "text-threat" : "text-ink-400"}>{v.captured ? fmtDur(v.exploit_after_s) : "нет"}</td>
                    <td className={v.remediated ? "text-neon" : "text-ink-400"}>{v.remediated ? fmtDur(v.fix_after_s) : "нет"}
                      {v.fixed_before_exploit && <span className="ml-1 text-[10px] text-neon">(до взлома)</span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
        <div className="space-y-4">
          <Panel title="Рекомендации ИИ-помощника" icon={<Lightbulb />}>
            <ul className="space-y-2 text-sm">
              {r.recommendations.map((x: string, i: number) => (
                <li key={i} className="flex gap-2"><span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-neon" /><span className="text-ink-200">{x}</span></li>
              ))}
            </ul>
            <div className="mt-3 text-[11px] text-ink-400">Составлено по реальным данным этой игры.</div>
          </Panel>
          {r.missed.length > 0 && (
            <Panel title="Пропущенные алерты" icon={<AlertTriangle />}>
              <div className="space-y-1.5 text-sm">
                {r.missed.slice(0, 8).map((a: any) => (
                  <div key={a.id} className="flex justify-between gap-2"><span className="text-amber">{a.title}</span><span className="font-mono text-xs text-ink-400">{a.node}</span></div>
                ))}
              </div>
            </Panel>
          )}
        </div>
      </div>
    </div>
  );
}

function ScoreBox({ team, name, score, grade }: { team: "red" | "blue"; name: string | null; score: number; grade: { score: number; grade: string } }) {
  const red = team === "red";
  return (
    <div className={cx("min-w-[130px] rounded-xl border px-5 py-3", red ? "border-threat/40 bg-threat/5" : "border-azure/40 bg-azure/5")}>
      <div className={cx("label", red ? "!text-threat" : "!text-azure")}>{red ? "Red Team" : "Blue Team"}</div>
      <div className="truncate text-xs text-ink-300">{name ?? "—"}</div>
      <div className={cx("font-mono text-4xl font-black", red ? "text-threat" : "text-azure")}>{score}</div>
      <Tip text={red ? "Оценка атаки: доля взломанных уязвимостей" : "Оценка защиты: исправления до взлома, обнаружение и разбор алертов"}>
        <span className="text-xs text-ink-200">оценка <b className="font-mono text-white">{grade.grade}</b> ({grade.score}/100)</span>
      </Tip>
    </div>
  );
}

function Metric({ icon, label, value, tip, tone }: { icon: ReactNode; label: string; value: ReactNode; tip: string; tone?: "red" | "blue" | "amber" }) {
  return (
    <Tip text={tip} className="block">
      <div className="panel w-full p-4">
        <div className={cx("flex items-center gap-2 text-xs text-ink-300 [&>svg]:h-4 [&>svg]:w-4",
          tone === "red" ? "[&>svg]:text-threat" : tone === "blue" ? "[&>svg]:text-azure" : tone === "amber" ? "[&>svg]:text-amber" : "[&>svg]:text-neon")}>{icon}{label}</div>
        <div className="mt-1 font-mono text-2xl font-bold text-white">{value}</div>
      </div>
    </Tip>
  );
}
