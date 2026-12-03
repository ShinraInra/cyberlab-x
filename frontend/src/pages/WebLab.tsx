import { useState } from "react";
import { BookOpen, Globe2, Plus, Save, Send, ShieldAlert, Trash2 } from "lucide-react";
import { api } from "../lib/api";
import { useAction } from "../lib/store";
import { Badge, Code, Empty, PageHeader, Panel, Spinner, cx } from "../components/ui";
import { useEvidence } from "./RedPanel";

const LIBRARY = [
  { group: "Recon", items: [{ label: "robots.txt", path: "/robots.txt", params: {} }, { label: "Home page", path: "/", params: {} }, { label: "Dev files (test-01)", path: "/files", params: {}, node: "test-01" }] },
  { group: "SQL injection", items: [
    { label: "Quote probe (error-based)", path: "/search", params: { q: "laptop'" } },
    { label: "Tautology", path: "/search", params: { q: "' OR 1=1--" } },
    { label: "Enumerate tables", path: "/search", params: { q: "x' UNION SELECT 1, name, sql FROM sqlite_master--" } },
  ] },
  { group: "XSS", items: [{ label: "Reflection probe", path: "/greet", params: { name: "cyberlab<b>x</b>" } }, { label: "Script payload", path: "/greet", params: { name: "<script>alert(document.domain)</script>" } }] },
  { group: "Access control", items: [{ label: "Own profile (#2)", path: "/api/profile/2", params: {} }, { label: "Other profile (#3)", path: "/api/profile/3", params: {} }] },
];

export default function WebLab() {
  const { run, busy } = useAction();
  const saveEvidence = useEvidence();
  const [node, setNode] = useState("web-01");
  const [path, setPath] = useState("/search");
  const [params, setParams] = useState<[string, string][]>([["q", "laptop"]]);
  const [res, setRes] = useState<any>(null);
  const [history, setHistory] = useState<any[]>([]);
  const [tab, setTab] = useState<"body" | "headers">("body");

  const send = () => run("send", () => api("/api/red/web", { body: { node, path, params: Object.fromEntries(params.filter(([k]) => k)) } }))
    .then((r: any) => { if (r) { setRes(r); setHistory((h) => [{ node, path, params: [...params], status: r.status, waf: r.waf_blocked }, ...h].slice(0, 20)); } });

  return (
    <div className="space-y-5">
      <PageHeader title="Web Security Lab" subtitle="Craft HTTP requests against the training web applications (web-01:80, test-01:8080). The host is fixed — only path and query parameters are yours."
        icon={<Globe2 className="h-5 w-5" />} accent="threat" />
      <div className="grid gap-5 xl:grid-cols-[1fr_320px]">
        <div className="space-y-5">
          <Panel title="Request builder" icon={<Send className="h-4 w-4" />}>
            <div className="flex flex-wrap gap-2">
              <span className="btn-ghost pointer-events-none font-mono">GET</span>
              <select className="input !w-48 font-mono" value={node} onChange={(e) => setNode(e.target.value)}><option value="web-01">http://10.66.0.10</option><option value="test-01">http://10.66.0.30:8080</option></select>
              <input className="input min-w-[200px] flex-1 font-mono" value={path} onChange={(e) => setPath(e.target.value)} placeholder="/path" />
              <button className="btn-red" disabled={busy === "send"} onClick={send}>{busy === "send" ? <Spinner /> : <Send className="h-4 w-4" />} Send</button>
            </div>
            <div className="mt-3 space-y-2">
              <div className="label">Query parameters</div>
              {params.map(([k, v], i) => (
                <div key={i} className="flex gap-2">
                  <input className="input !w-40 font-mono" value={k} placeholder="name" onChange={(e) => setParams(params.map((p, j) => (j === i ? [e.target.value, p[1]] : p)))} />
                  <input className="input flex-1 font-mono" value={v} placeholder="value" onChange={(e) => setParams(params.map((p, j) => (j === i ? [p[0], e.target.value] : p)))} />
                  <button className="btn-ghost" onClick={() => setParams(params.filter((_, j) => j !== i))}><Trash2 className="h-4 w-4" /></button>
                </div>
              ))}
              <button className="btn-ghost text-xs" onClick={() => setParams([...params, ["", ""]])}><Plus className="h-3.5 w-3.5" /> Add parameter</button>
            </div>
          </Panel>

          <Panel title="Response" right={res && <div className="flex items-center gap-2">
            <Badge tone={res.status < 300 ? "green" : res.status < 500 ? "amber" : "red"} className="font-mono">HTTP {res.status}</Badge>
            {res.waf_blocked && <Badge tone="blue"><ShieldAlert className="h-3 w-3" /> WAF</Badge>}
            <Badge className="font-mono">{res.elapsed_ms} ms</Badge>
            <button className="btn-ghost !py-1 text-xs" onClick={() => saveEvidence(`HTTP ${res.status} ${res.url ?? path}`, "web-lab", `${res.url}\n\nHTTP ${res.status}\n${Object.entries(res.headers).map(([k, v]) => `${k}: ${v}`).join("\n")}\n\n${res.body}`)}><Save className="h-3.5 w-3.5" /> Evidence</button></div>}>
            {res ? (<>
              {res.url && <div className="mb-2 break-all font-mono text-xs text-ink-400">{res.url}</div>}
              {res.note && <div className="mb-2 rounded border border-neon/40 bg-neon/10 px-3 py-2 text-sm text-neon">{res.note}</div>}
              <div className="mb-2 flex gap-1">{(["body", "headers"] as const).map((t) => <button key={t} onClick={() => setTab(t)} className={cx("rounded px-2.5 py-1 text-xs", tab === t ? "bg-ink-700 text-white" : "text-ink-300")}>{t}</button>)}</div>
              <Code>{tab === "body" ? res.body : Object.entries(res.headers).map(([k, v]) => `${k}: ${v}`).join("\n")}</Code>
              <p className="mt-2 text-[11px] text-ink-400">Responses are shown as raw text and never rendered — injected scripts cannot run in your browser.</p>
            </>) : <Empty>Send a request to see the raw response.</Empty>}
          </Panel>
        </div>

        <div className="space-y-5">
          <Panel title="Payload library" icon={<BookOpen className="h-4 w-4" />}>
            {LIBRARY.map((g) => (
              <div key={g.group} className="mb-3">
                <div className="label mb-1">{g.group}</div>
                {g.items.map((it: any) => (
                  <button key={it.label} className="mb-1 block w-full rounded-md border border-ink-700 bg-ink-950/40 px-2.5 py-1.5 text-left text-xs text-ink-200 hover:border-threat/40 hover:text-white"
                    onClick={() => { setNode(it.node ?? "web-01"); setPath(it.path); setParams(Object.entries(it.params)); }}>
                    {it.label}<div className="truncate font-mono text-[10px] text-ink-400">{it.path}{Object.keys(it.params).length ? "?" + new URLSearchParams(it.params).toString() : ""}</div>
                  </button>
                ))}
              </div>
            ))}
          </Panel>
          <Panel title="History" bodyClass="space-y-1">
            {history.length ? history.map((h, i) => (
              <button key={i} className="flex w-full items-center gap-2 rounded px-2 py-1 text-left font-mono text-xs hover:bg-ink-800" onClick={() => { setNode(h.node); setPath(h.path); setParams(h.params); }}>
                <span className={h.waf ? "text-azure" : h.status < 300 ? "text-neon" : "text-amber"}>{h.status}</span><span className="truncate text-ink-200">{h.path}</span>
              </button>)) : <Empty>No requests yet.</Empty>}
          </Panel>
        </div>
      </div>
    </div>
  );
}
