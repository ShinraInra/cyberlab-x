import { useEffect, useState } from "react";
import { Crosshair, ShieldCheck } from "lucide-react";
import { kindRu } from "../lib/ru";
import { api } from "../lib/api";
import { useLab, useStream } from "../lib/store";
import { fmtDateTime } from "../lib/format";
import type { Alert, LabEvent } from "../lib/types";
import { Badge, Empty, PageHeader, Panel, SevBadge, cx } from "../components/ui";

type Item = { id: string; ts: string; title: string; node: string | null; severity: string; who: string | null; tag: string };

export default function Timeline({ kind }: { kind: "attack" | "defense" }) {
  const { user, lab } = useLab();
  const [items, setItems] = useState<Item[]>([]);
  const [scope, setScope] = useState<"round" | "all">("round");
  const load = async () => {
    const rid = scope === "round" && lab?.round ? `&round_id=${lab.round.id}` : "";
    const team = kind === "attack" ? "red" : "blue";
    const evs = await api<LabEvent[]>(`/api/lab/events?team=${team}&limit=500${rid}`).catch(() => [] as LabEvent[]);
    let out: Item[] = evs.map((e) => ({ id: "e" + e.id, ts: e.ts, title: e.title, node: e.node, severity: e.severity, who: e.actor, tag: e.kind }));
    if (kind === "attack" && user?.role !== "red") {
      const al = await api<Alert[]>(`/api/blue/alerts?limit=500${scope === "round" ? "&current_round=true" : ""}`).catch(() => [] as Alert[]);
      out = out.concat(al.map((a) => ({ id: "a" + a.id, ts: a.ts, title: a.title, node: a.node, severity: a.severity, who: a.details?.src ?? null, tag: "detected:" + a.rule })));
    }
    setItems(out.sort((a, b) => b.ts.localeCompare(a.ts)));
  };
  useEffect(() => { load(); }, [kind, scope, lab?.round?.id]);
  useStream("event", () => load());
  const red = kind === "attack";
  return (
    <div className="space-y-5">
      <PageHeader title={red ? "Хронология атак" : "Хронология защиты"} accent={red ? "threat" : "azure"}
        subtitle={red ? (user?.role === "red" ? "Ваши атакующие действия по порядку." : "Действия атакующего глазами защиты: срабатывания IDS (и сами действия Red, если «туман войны» выключен).")
          : "Действия защиты: аудит, разбор алертов, межсетевой экран, исправления, инциденты."}
        icon={red ? <Crosshair className="h-5 w-5" /> : <ShieldCheck className="h-5 w-5" />}
        right={<select className="input !w-auto" value={scope} onChange={(e) => setScope(e.target.value as any)}><option value="round">текущая игра</option><option value="all">вся история</option></select>} />
      <Panel>
        {items.length ? (
          <ol className="relative ml-3 border-l border-ink-600">
            {items.map((it) => (
              <li key={it.id} className="mb-4 ml-6 animate-fadeIn">
                <span className={cx("absolute -left-[7px] mt-1.5 h-3 w-3 rounded-full border-2 border-ink-950", red ? (it.tag.startsWith("detected") ? "bg-amber" : "bg-threat") : "bg-azure")} />
                <div className="flex flex-wrap items-center gap-2 text-xs text-ink-400"><span className="font-mono">{fmtDateTime(it.ts)}</span>
                  <Badge className="font-mono">{kindRu(it.tag)}</Badge>{it.node && <span className="font-mono text-ink-300">{it.node}</span>}{it.severity !== "info" && <SevBadge sev={it.severity} />}</div>
                <div className="mt-0.5 text-sm text-ink-100">{it.title}{it.who && <span className="text-ink-400"> · {it.who}</span>}</div>
              </li>
            ))}
          </ol>
        ) : <Empty>Для вашей роли записей нет{lab?.fog_of_war ? " (включён «туман войны»)" : ""}.</Empty>}
      </Panel>
    </div>
  );
}
