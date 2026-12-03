import { DatabaseZap, FileWarning, SearchCheck } from "lucide-react";
import { useState } from "react";
import { api } from "../lib/api";
import { useAction } from "../lib/store";
import { Badge, Empty, PageHeader, Panel, Spinner } from "../components/ui";
import { RemediationList } from "./BluePanel";

export default function DataLeak() {
  const { run, busy } = useAction();
  const [results, setResults] = useState<any[] | null>(null);
  const exposed = results?.filter((r) => r.secrets.length) ?? [];
  return (
    <div className="space-y-5">
      <PageHeader title="Data Leak Investigation" subtitle="Crawl the web tier for accidentally published secrets (dotfiles, backups, world-readable configs). Real HTTP requests from the monitoring host; values are masked."
        icon={<DatabaseZap className="h-5 w-5" />} accent="azure"
        right={<button className="btn-blue" disabled={busy === "leak"} onClick={() => run("leak", () => api("/api/blue/leak-scan", { method: "POST" }), (r: any) => `${r.results.filter((x: any) => x.secrets.length).length} exposed location(s)`).then((r: any) => r && setResults(r.results))}>
          {busy === "leak" ? <Spinner /> : <SearchCheck className="h-4 w-4" />} Run investigation</button>} />
      <div className="grid gap-5 xl:grid-cols-[1fr_400px]">
        <Panel title="Exposure map" icon={<FileWarning className="h-4 w-4" />} bodyClass="p-0">
          {results ? (
            <table className="tbl"><thead><tr><th>Location</th><th>HTTP</th><th>Secrets detected</th></tr></thead><tbody>
              {results.map((r) => (
                <tr key={r.target}><td className="font-mono text-xs text-white">{r.target}</td>
                  <td><Badge tone={r.status === 200 ? (r.secrets.length ? "red" : "amber") : "green"} className="font-mono">{r.status ?? "err"}</Badge></td>
                  <td>{r.secrets.length ? r.secrets.map((s: any, i: number) => <div key={i} className="font-mono text-xs"><span className="text-threat">{s.type}</span> <span className="text-ink-200">{s.value}</span></div>) : <span className="text-xs text-ink-400">{r.error ?? "none"}</span>}</td></tr>
              ))}</tbody></table>
          ) : <Empty icon={<DatabaseZap className="h-6 w-6" />}>Run the investigation to crawl known sensitive locations.</Empty>}
        </Panel>
        <div className="space-y-5">
          <Panel title="Summary">
            {results ? <div className="text-sm text-ink-200"><span className="font-mono text-2xl text-threat">{exposed.length}</span> location(s) leaking secrets. Leaks found here are added to your remediation backlog automatically — remove the files <b>and</b> rotate the credentials.</div> : <Empty>No investigation yet.</Empty>}
          </Panel>
          <Panel title="Remediation backlog" bodyClass="max-h-[520px] overflow-y-auto"><RemediationList /></Panel>
        </div>
      </div>
    </div>
  );
}
