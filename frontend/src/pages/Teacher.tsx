import { useEffect, useState } from "react";
import { ClipboardList, Copy, Plus, School, Trash2, UserMinus, Users } from "lucide-react";
import { api } from "../lib/api";
import { useLab } from "../lib/store";
import type { Profile as P } from "../lib/progress";
import { Badge, Empty, Field, PageHeader, Panel, Spinner, cx } from "../components/ui";
import Profile from "./Profile";

interface Group { id: number; name: string; code: string; members: number; assignments: number }
interface Assignment { id: number; title: string; kind: string; target: string; target_title: string; note: string; due: string | null }
interface Student {
  user_id: number; name: string; username: string; rank: { title: string; xp: number }; done: number; last_game: string | null;
  totals: { games: number; wins: number; lessons_passed: number; lessons_total: number; flags: number };
  weak: string[]; strong: string[]; assignments: Record<string, { done: boolean; late: boolean }>;
}
interface Detail { group: { id: number; name: string; code: string }; assignments: Assignment[]; students: Student[]; lessons: { key: string; title: string }[]; game_targets: Record<string, string> }

const KIND_RU: Record<string, string> = { lesson: "Урок + тест", daily: "Задание дня", game: "Сыграть игру" };

export default function Teacher() {
  const { notify } = useLab();
  const [groups, setGroups] = useState<Group[] | null>(null);
  const [sel, setSel] = useState<number | null>(null);
  const [name, setName] = useState("");
  const load = () => api<Group[]>("/api/teacher/groups").then((g) => { setGroups(g); if (!sel && g.length) setSel(g[0].id); }).catch(() => setGroups([]));
  useEffect(() => { load(); }, []);
  const create = async () => {
    try { const g = await api<Group>("/api/teacher/groups", { body: { name } }); setName(""); setSel(g.id); notify("ok", `Группа создана. Код для учеников: ${g.code}`); load(); }
    catch (e: any) { notify("err", e.message); }
  };
  return (
    <div className="space-y-5 animate-fadeIn">
      <PageHeader title="Кабинет учителя" subtitle="Группы, задания и прогресс каждого ученика по реальным играм и тестам" icon={<School />} />
      <div className="grid grid-cols-[minmax(0,1fr)] gap-4 lg:grid-cols-[280px_minmax(0,1fr)]">
        <Panel title="Мои группы" icon={<Users />}>
          <form className="mb-3 flex gap-2" onSubmit={(e) => { e.preventDefault(); create(); }}>
            <input className="input" placeholder="Название, напр. 10-Б" value={name} onChange={(e) => setName(e.target.value)} maxLength={80} aria-label="Название группы" />
            <button className="btn-primary !px-3" disabled={name.trim().length < 2} aria-label="Создать группу"><Plus className="h-4 w-4" /></button>
          </form>
          {!groups ? <Spinner /> : groups.length === 0 ? <div className="text-sm text-ink-300">Создайте первую группу, затем раздайте ученикам её код.</div> : (
            <div className="space-y-1">
              {groups.map((g) => (
                <button key={g.id} onClick={() => setSel(g.id)} className={cx("w-full rounded-lg px-3 py-2 text-left text-sm", sel === g.id ? "bg-neon/10 text-white" : "text-ink-200 hover:bg-ink-800")}>
                  <div className="font-medium">{g.name}</div>
                  <div className="text-[11px] text-ink-400">учеников: {g.members} · заданий: {g.assignments}</div>
                </button>
              ))}
            </div>
          )}
        </Panel>
        {sel ? <GroupView key={sel} id={sel} onChanged={load} onDeleted={() => { setSel(null); load(); }} /> : <Panel><Empty>Выберите или создайте группу.</Empty></Panel>}
      </div>
    </div>
  );
}

function GroupView({ id, onChanged, onDeleted }: { id: number; onChanged: () => void; onDeleted: () => void }) {
  const { notify } = useLab();
  const [d, setD] = useState<Detail | null>(null);
  const [student, setStudent] = useState<P | null>(null);
  const [f, setF] = useState({ title: "", kind: "lesson", target: "", note: "", due_days: 7 });
  const load = () => api<Detail>(`/api/teacher/groups/${id}`).then((x) => { setD(x); if (!f.target && x.lessons[0]) setF((v) => ({ ...v, target: x.lessons[0].key })); }).catch((e) => notify("err", e.message));
  useEffect(() => { load(); }, [id]);
  if (!d) return <Spinner />;
  const add = async () => {
    try { await api(`/api/teacher/groups/${id}/assignments`, { body: f }); notify("ok", "Задание выдано группе"); setF({ ...f, title: "", note: "" }); load(); onChanged(); }
    catch (e: any) { notify("err", e.message); }
  };
  const del = async (path: string, msg: string) => {
    if (!confirm(msg)) return;
    try { await api(`/api/teacher/groups/${id}${path}`, { method: "DELETE" }); load(); onChanged(); } catch (e: any) { notify("err", e.message); }
  };
  const openStudent = (uid: number) => api<P>(`/api/teacher/students/${uid}`).then(setStudent).catch((e) => notify("err", e.message));
  if (student) return (
    <div><button className="btn-ghost mb-3" onClick={() => setStudent(null)}>← Назад к группе</button>
      <Profile data={student} title={`Ученик: ${student.user.display_name}`} /></div>
  );
  return (
    <div className="min-w-0 space-y-4">
      <Panel title={d.group.name} right={<button className="btn-ghost !py-1 text-xs text-threat" onClick={async () => {
        if (!confirm("Удалить группу вместе с заданиями?")) return;
        try { await api(`/api/teacher/groups/${id}`, { method: "DELETE" }); onDeleted(); } catch (e: any) { notify("err", e.message); }
      }}><Trash2 className="h-3.5 w-3.5" /> Удалить</button>}>
        <div className="flex flex-wrap items-center gap-3 text-sm">
          <span className="text-ink-200">Код для вступления:</span>
          <code className="rounded-lg border border-neon/40 bg-neon/10 px-3 py-1 font-mono text-lg tracking-widest text-neon">{d.group.code}</code>
          <button className="btn-ghost !py-1 text-xs" onClick={() => { navigator.clipboard?.writeText(d.group.code); notify("ok", "Код скопирован"); }}><Copy className="h-3.5 w-3.5" /> Копировать</button>
          <span className="text-xs text-ink-400">Ученик вводит код в разделе «Профиль».</span>
        </div>
      </Panel>

      <Panel title="Выдать задание" icon={<ClipboardList />}>
        <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
          <Field label="Название"><input className="input" value={f.title} maxLength={120} onChange={(e) => setF({ ...f, title: e.target.value })} placeholder="Изучить SQL-инъекции" /></Field>
          <Field label="Тип"><select className="input" value={f.kind} onChange={(e) => setF({ ...f, kind: e.target.value, target: e.target.value === "lesson" ? d.lessons[0]?.key ?? "" : e.target.value === "game" ? "pvai" : "" })}>
            {Object.entries(KIND_RU).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></Field>
          {f.kind !== "daily" && <Field label={f.kind === "lesson" ? "Урок" : "Режим"}>
            <select className="input" value={f.target} onChange={(e) => setF({ ...f, target: e.target.value })}>
              {f.kind === "lesson" ? d.lessons.map((l) => <option key={l.key} value={l.key}>{l.title}</option>)
                : Object.entries(d.game_targets).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
            </select></Field>}
          <Field label="Срок (дней)"><input type="number" className="input" min={1} max={90} value={f.due_days} onChange={(e) => setF({ ...f, due_days: +e.target.value })} /></Field>
        </div>
        <div className="mt-3" /><Field label="Комментарий для учеников"><input className="input" value={f.note} maxLength={500} onChange={(e) => setF({ ...f, note: e.target.value })} /></Field>
        <button className="btn-primary mt-3" disabled={f.title.trim().length < 2} onClick={add}><Plus className="h-4 w-4" /> Выдать</button>
        <div className="mt-2 text-xs text-ink-400">Выполнение проверяется автоматически по реальным данным: сданный тест урока, решённое задание дня или завершённая игра выбранного режима после выдачи задания.</div>
      </Panel>

      <Panel title={`Прогресс учеников (${d.students.length})`} bodyClass="p-0">
        {d.students.length === 0 ? <Empty>В группе пока нет учеников. Раздайте код группы.</Empty> : (
          <div className="overflow-x-auto">
            <table className="tbl">
              <thead><tr><th>Ученик</th><th>Ранг</th><th>Игр / побед</th><th>Уроки</th>
                {d.assignments.map((a) => <th key={a.id} title={`${KIND_RU[a.kind]}: ${a.target_title}`} className="max-w-[120px] truncate">{a.title}</th>)}
                <th>Слабые темы</th><th></th></tr></thead>
              <tbody>
                {d.students.map((s) => (
                  <tr key={s.user_id}>
                    <td><button className="text-left text-white hover:text-neon" onClick={() => openStudent(s.user_id)}>{s.name}</button><div className="text-[11px] text-ink-400">@{s.username}</div></td>
                    <td className="text-xs">{s.rank.title}<div className="font-mono text-ink-400">{s.rank.xp} XP</div></td>
                    <td className="font-mono">{s.totals.games} / {s.totals.wins}</td>
                    <td className="font-mono">{s.totals.lessons_passed}/{s.totals.lessons_total}</td>
                    {d.assignments.map((a) => {
                      const st = s.assignments[a.id];
                      return <td key={a.id}>{st?.done ? <Badge tone="green">✓{st.late ? " поздно" : ""}</Badge> : st?.late ? <Badge tone="red">просрочено</Badge> : <span className="text-ink-500">—</span>}</td>;
                    })}
                    <td className="max-w-[260px] text-xs text-ink-300">{s.weak.slice(0, 2).join("; ") || (s.totals.games ? "не выявлены" : "нет игр")}</td>
                    <td><button className="text-ink-400 hover:text-threat" title="Убрать из группы" onClick={() => del(`/members/${s.user_id}`, `Убрать ${s.name} из группы?`)}><UserMinus className="h-4 w-4" /></button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      {d.assignments.length > 0 && (
        <Panel title="Задания группы">
          <div className="space-y-1.5">
            {d.assignments.map((a) => {
              const done = d.students.filter((s) => s.assignments[a.id]?.done).length;
              return (
                <div key={a.id} className="flex flex-wrap items-center gap-2 rounded-lg border border-ink-700 px-3 py-2 text-sm">
                  <span className="text-white">{a.title}</span><span className="text-xs text-ink-400">{KIND_RU[a.kind]} · {a.target_title}</span>
                  {a.due && <span className="text-xs text-ink-400">до {new Date(a.due).toLocaleDateString("ru-RU")}</span>}
                  <span className="ml-auto font-mono text-xs text-ink-200">выполнили {done}/{d.students.length}</span>
                  <button className="text-ink-400 hover:text-threat" title="Удалить задание" onClick={() => del(`/assignments/${a.id}`, "Удалить задание?")}><Trash2 className="h-4 w-4" /></button>
                </div>
              );
            })}
          </div>
        </Panel>
      )}
    </div>
  );
}
