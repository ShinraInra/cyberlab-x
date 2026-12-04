import { useEffect, useState } from "react";
import { Archive, ClipboardCheck, FileSearch, Flag, KeyRound, Radar, Save, ScanSearch, Swords, Target, Trash2 } from "lucide-react";
import { api } from "../lib/api";
import { useAction, useLab, useStream } from "../lib/store";
import { fmtTime } from "../lib/format";
import type { Mission } from "../lib/types";
import { CATEGORY_RU } from "../lib/ru";
import { Badge, Code, Empty, NODE_OPTIONS, PageHeader, Panel, SevBadge, Spinner, cx } from "../components/ui";

export const CATEGORIES = ["sqli", "xss", "authz", "secret-leak", "outdated", "weak-auth", "exposure", "permissions"];

export function useEvidence() {
  const { run } = useAction();
  return (title: string, source: string, content: string) =>
    run("evidence", () => api("/api/evidence", { body: { title, source, content: content.slice(0, 20000) } }), "Сохранено в хранилище доказательств");
}

const DIFF_LABEL: Record<string, string> = { easy: "лёгкая", medium: "средняя", normal: "средняя", hard: "сложная" };
const FINDING_RU: Record<string, string> = { accepted: "принято", duplicate: "повтор", rejected: "отклонено" };

export function MissionList({ team }: { team?: string }) {
  const [ms, setMs] = useState<Mission[]>([]);
  const load = () => api<Mission[]>("/api/lab/missions").then((m) => setMs(team ? m.filter((x) => x.team === team) : m)).catch(() => {});
  useEffect(() => { load(); }, []);
  useStream("missions_changed", load);
  useStream("round", load);
  if (!ms.length) return <Empty icon={<Target className="h-6 w-6" />}>Нет активных миссий — начните игру.</Empty>;
  return (
    <ul className="space-y-2">
      {ms.map((m) => (
        <li key={m.id} className={cx("rounded-lg border px-3 py-2", m.status === "done" ? "border-neon/30 bg-neon/5" : m.status === "failed" ? "border-threat/30 bg-threat/5 opacity-60" : "border-ink-700 bg-ink-850/60")}>
          <div className="flex items-center justify-between gap-2">
            <span className={cx("text-sm font-medium", m.status === "done" ? "text-neon line-through decoration-neon/40" : "text-ink-100")}>{m.title}</span>
            <span className="font-mono text-xs text-amber">+{m.points}</span>
          </div>
          <div className="mt-0.5 text-xs text-ink-300">{m.description}</div>
          <div className="mt-1 flex gap-1.5"><Badge>{DIFF_LABEL[m.difficulty] ?? m.difficulty}</Badge>{m.status !== "open" && <Badge tone={m.status === "done" ? "green" : "red"}>{m.status === "done" ? "выполнено" : "провалено"}</Badge>}</div>
        </li>
      ))}
    </ul>
  );
}

export default function RedPanel() {
  const { lab } = useLab();
  const { run, busy } = useAction();
  const saveEvidence = useEvidence();
  const [hosts, setHosts] = useState<any[]>([]);
  const [inventory, setInventory] = useState<Record<string, any>>({});
  const [anNode, setAnNode] = useState("web-01");
  const [checks, setChecks] = useState<any[]>([]);
  const [cred, setCred] = useState({ node: "db-01", service: "db", username: "postgres", password: "" });
  const [credOut, setCredOut] = useState<any>(null);
  const [finding, setFinding] = useState({ node: "web-01", category: "sqli", evidence: "" });
  const [findings, setFindings] = useState<any[]>([]);
  const [evidence, setEvidence] = useState<any[]>([]);

  const loadFindings = () => api("/api/red/findings").then(setFindings).catch(() => {});
  const loadEvidence = () => api("/api/evidence").then(setEvidence).catch(() => {});
  useEffect(() => { loadFindings(); loadEvidence(); }, []);
  useStream("event", (m) => { if (m.event.kind === "evidence") loadEvidence(); if (m.event.kind === "finding") loadFindings(); });

  const blocked = (lab?.attacker_blocked_until ?? 0) * 1000 > Date.now();

  return (
    <div className="space-y-5">
      <PageHeader title="Red Team · атака" subtitle="Разрешённое тестирование учебного полигона. Все инструменты работают только по целям лаборатории через шлюз fw-01."
        icon={<Swords className="h-5 w-5" />} accent="threat"
        right={blocked ? <Badge tone="red">Ваш трафик блокирует межсетевой экран Blue Team</Badge> : <Badge tone="green">Шлюз: подключён</Badge>} />

      <div className="grid gap-5 xl:grid-cols-[1fr_360px]">
        <div className="space-y-5">
          <Panel title="Обнаружение узлов" icon={<Radar className="h-4 w-4" />}
            right={<button className="btn-red" disabled={busy === "disc"} onClick={() => run("disc", () => api("/api/red/discover", { method: "POST" }), (r: any) => `Найдено узлов: ${r.hosts.length}`).then((r: any) => r && setHosts(r.hosts))}>
              {busy === "disc" ? <Spinner /> : <Radar className="h-4 w-4" />} Обнаружить узлы в 10.66.0.0/24</button>}>
            {hosts.length ? (
              <table className="tbl"><thead><tr><th>IP</th><th>Узел</th><th>Отвечающие порты</th><th></th></tr></thead>
                <tbody>{hosts.map((h) => (
                  <tr key={h.ip}><td className="font-mono text-white">{h.ip}</td><td className="font-mono">{h.node ?? "неизвестно"}</td>
                    <td className="font-mono text-ink-300">{h.open.join(", ") || h.via}</td>
                    <td className="text-right">{h.node && h.node !== "fw-01" && <button className="btn-ghost !py-1 text-xs" disabled={!!busy}
                      onClick={() => run("scan" + h.node, () => api("/api/red/scan", { body: { node: h.node } })).then((r) => r && setInventory((i) => ({ ...i, [h.node]: r })))}>
                      {busy === "scan" + h.node ? <Spinner /> : <ScanSearch className="h-3.5 w-3.5" />} Сканировать</button>}</td></tr>
                ))}</tbody></table>
            ) : <Empty>Запустите обнаружение, чтобы найти работающие узлы. Каждый запрос создаёт настоящую телеметрию, которую видит Blue Team.</Empty>}
          </Panel>

          <Panel title="Службы на узлах" icon={<ScanSearch className="h-4 w-4" />}>
            {Object.keys(inventory).length ? (
              <div className="grid gap-3 md:grid-cols-2">
                {Object.entries(inventory).map(([node, r]: any) => (
                  <div key={node} className="rounded-lg border border-ink-700 bg-ink-950/50 p-3">
                    <div className="mb-2 flex items-center justify-between"><span className="font-mono text-sm text-white">{node} <span className="text-ink-400">{r.ip}</span></span>
                      <button className="text-ink-400 hover:text-neon" title="Сохранить как доказательство" onClick={() => saveEvidence(`Службы узла ${node}`, r.engine, JSON.stringify(r.ports.filter((p: any) => p.state !== "closed"), null, 2))}><Save className="h-4 w-4" /></button></div>
                    {r.ports.filter((p: any) => p.state !== "closed").map((p: any) => (
                      <div key={p.port} className="flex gap-2 font-mono text-xs"><span className={p.state === "open" ? "text-neon" : "text-amber"}>{p.port}/{p.state}</span><span className="text-ink-300">{p.service}</span><span className="truncate text-ink-100">{p.banner}</span></div>
                    ))}
                  </div>
                ))}
              </div>
            ) : <Empty>Просканируйте узлы из таблицы выше или в «Сканере уязвимостей».</Empty>}
          </Panel>

          <div className="grid gap-5 lg:grid-cols-2">
            <Panel title="Анализ конфигурации" icon={<FileSearch className="h-4 w-4" />}>
              <div className="flex gap-2">
                <select className="input" value={anNode} onChange={(e) => setAnNode(e.target.value)}>{["web-01", "test-01", "db-01", "hp-01"].map((n) => <option key={n}>{n}</option>)}</select>
                <button className="btn-red shrink-0" disabled={busy === "an"} onClick={() => run("an", () => api("/api/red/analyze", { body: { node: anNode } })).then((r: any) => r && setChecks(r.checks))}>
                  {busy === "an" ? <Spinner /> : <FileSearch className="h-4 w-4" />} Анализировать</button>
              </div>
              <div className="mt-3 space-y-1.5">
                {checks.map((c, i) => (
                  <div key={i} className="rounded border border-ink-700 bg-ink-950/50 px-2.5 py-1.5 text-xs">
                    <div className="flex justify-between gap-2"><span className="text-ink-100">{c.check}</span>
                      <span className={cx("font-mono", /EXPOSED|MISSING|ALLOWED/.test(c.result) ? "text-threat" : "text-ink-300")}>{c.result}</span></div>
                    <div className="font-mono text-ink-400">{c.target}{c.status ? ` · HTTP ${c.status}` : ""}</div>
                    {c.snippet && <pre className="mt-1 whitespace-pre-wrap break-all text-[11px] text-amber">{c.snippet}</pre>}
                  </div>
                ))}
              </div>
            </Panel>

            <Panel title="Проверка паролей" icon={<KeyRound className="h-4 w-4" />}>
              <div className="grid grid-cols-2 gap-2">
                <select className="input col-span-2" value={cred.service} onChange={(e) => setCred({ ...cred, service: e.target.value, node: e.target.value === "db" ? "db-01" : "test-01", username: e.target.value === "db" ? "postgres" : "anonymous" })}>
                  <option value="db">db-01 · база данных (5432)</option><option value="ftp">test-01 · FTP (21)</option>
                </select>
                <input className="input" placeholder="логин" value={cred.username} onChange={(e) => setCred({ ...cred, username: e.target.value })} />
                <input className="input" placeholder="пароль" value={cred.password} onChange={(e) => setCred({ ...cred, password: e.target.value })} />
                <button className="btn-red col-span-2" disabled={busy === "cred"} onClick={() => run("cred", () => api("/api/red/login-test", { body: cred })).then(setCredOut)}>
                  {busy === "cred" ? <Spinner /> : <KeyRound className="h-4 w-4" />} Проверить вход</button>
              </div>
              {credOut && <div className="mt-3"><Badge tone={credOut.success ? "green" : "neutral"}>{credOut.success ? "ВХОД ВЫПОЛНЕН" : "вход не удался"}</Badge>
                <Code className="mt-2">{credOut.transcript}</Code>
                {credOut.success && <button className="btn-ghost mt-2 text-xs" onClick={() => saveEvidence(`Login ${cred.service}://${cred.username}@${cred.node}`, "credential-test", credOut.transcript)}><Save className="h-3.5 w-3.5" /> Сохранить доказательство</button>}</div>}
            </Panel>
          </div>

          <Panel title="Сдать находку" icon={<Flag className="h-4 w-4" />}>
            <div className="grid gap-2 md:grid-cols-[140px_160px_1fr_auto]">
              <select className="input" value={finding.node} onChange={(e) => setFinding({ ...finding, node: e.target.value })}>{NODE_OPTIONS.map((n) => <option key={n}>{n}</option>)}</select>
              <select className="input" value={finding.category} onChange={(e) => setFinding({ ...finding, category: e.target.value })}>{CATEGORIES.map((c) => <option key={c} value={c}>{CATEGORY_RU[c] ?? c}</option>)}</select>
              <input className="input font-mono" placeholder="доказательство: найденный флаг CLX{...} или описание проверенной проблемы" value={finding.evidence} onChange={(e) => setFinding({ ...finding, evidence: e.target.value })} />
              <button className="btn-red" disabled={busy === "find" || !finding.evidence} onClick={() => run("find", () => api("/api/red/findings", { body: finding }), (r: any) => `[${r.status.toUpperCase()}] ${r.message}`).then(() => { loadFindings(); })}>
                <Flag className="h-4 w-4" /> Сдать</button>
            </div>
            <p className="mt-2 text-xs text-ink-400">Флаги (CLX{"{…}"}) нужно действительно извлечь из цели. Проблемы без флага (XSS, устаревшее ПО, открытый сервис) засчитываются, только если лаборатория зафиксировала, что ваш инструмент их проверил.</p>
            <table className="tbl mt-3"><thead><tr><th>Время</th><th>Цель</th><th>Категория</th><th>Статус</th><th>Очки</th><th>Сообщение</th></tr></thead>
              <tbody>{findings.map((f) => (
                <tr key={f.id}><td className="font-mono text-xs">{fmtTime(f.created_at)}</td><td className="font-mono">{f.node}</td><td>{CATEGORY_RU[f.category] ?? f.category}</td>
                  <td><Badge tone={f.status === "accepted" ? "green" : f.status === "duplicate" ? "amber" : "red"}>{FINDING_RU[f.status] ?? f.status}</Badge></td>
                  <td className="font-mono text-neon">{f.points ? `+${f.points}` : "—"}</td><td className="text-xs text-ink-300">{f.message}</td></tr>
              ))}</tbody></table>
          </Panel>
        </div>

        <div className="space-y-5">
          <Panel title="Задачи миссии" icon={<Target className="h-4 w-4" />} bodyClass="max-h-[520px] overflow-y-auto"><MissionList team="red" /></Panel>
          <Panel title="Захвачено" icon={<ClipboardCheck className="h-4 w-4" />}>
            {lab?.vulns.length ? lab.vulns.map((v) => (
              <div key={v.key} className="mb-2 rounded-lg border border-threat/30 bg-threat/5 px-3 py-2 text-sm">
                <div className="flex items-center gap-2"><SevBadge sev={v.severity} /><span className="font-mono text-xs text-ink-300">{v.node}</span>{v.remediated && <Badge tone="blue">исправлено</Badge>}</div>
                <div className="mt-1 text-ink-100">{v.title}</div>
              </div>
            )) : <Empty>Пока ничего не захвачено.</Empty>}
          </Panel>
          <Panel title="Хранилище доказательств" icon={<Archive className="h-4 w-4" />} bodyClass="max-h-[420px] overflow-y-auto space-y-2">
            {evidence.length ? evidence.map((e) => (
              <details key={e.id} className="rounded-lg border border-ink-700 bg-ink-950/50 px-3 py-2">
                <summary className="flex cursor-pointer items-center justify-between gap-2 text-sm text-ink-100"><span className="truncate">{e.title}</span>
                  <button className="text-ink-400 hover:text-threat" onClick={(ev) => { ev.preventDefault(); run("del", () => api(`/api/evidence/${e.id}`, { method: "DELETE" })).then(loadEvidence); }}><Trash2 className="h-3.5 w-3.5" /></button></summary>
                <div className="mt-1 font-mono text-[10px] text-ink-400">{e.source} · {fmtTime(e.created_at)}</div>
                <Code className="mt-2 max-h-48">{e.content}</Code>
              </details>
            )) : <Empty>Сохраняйте сюда результаты инструментов, чтобы собрать доказательства.</Empty>}
          </Panel>
        </div>
      </div>
    </div>
  );
}
