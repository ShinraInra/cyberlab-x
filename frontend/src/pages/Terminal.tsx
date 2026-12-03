import { useEffect, useRef, useState } from "react";
import { SquareTerminal } from "lucide-react";
import { api } from "../lib/api";
import { useLab } from "../lib/store";
import { Badge, PageHeader, Panel } from "../components/ui";

interface Line { kind: "in" | "out" | "err"; text: string }

export default function Terminal() {
  const { user } = useLab();
  const prompt = `${user?.username}@cyberlab:${user?.role === "red" ? "operator" : user?.role === "blue" ? "soc" : "admin"}$`;
  const [lines, setLines] = useState<Line[]>([{ kind: "out", text: "CYBERLAB X restricted operator console. No OS shell — commands are lab actions.\nType 'help' to list commands for your role." }]);
  const [input, setInput] = useState("");
  const [hist, setHist] = useState<string[]>([]);
  const [hi, setHi] = useState(-1);
  const [busy, setBusy] = useState(false);
  const end = useRef<HTMLDivElement>(null);
  useEffect(() => { end.current?.scrollIntoView({ block: "end" }); }, [lines]);

  const exec = async () => {
    const cmd = input.trim();
    setInput("");
    setHi(-1);
    if (!cmd) return;
    setHist((h) => [cmd, ...h].slice(0, 100));
    if (cmd === "clear") return setLines([]);
    setLines((l) => [...l, { kind: "in", text: cmd }]);
    setBusy(true);
    try {
      const r = await api<{ output: string }>("/api/terminal", { body: { command: cmd } });
      setLines((l) => [...l, { kind: r.output.startsWith("error") ? "err" : "out", text: r.output }]);
    } catch (e: any) {
      setLines((l) => [...l, { kind: "err", text: e.message }]);
    } finally { setBusy(false); }
  };

  return (
    <div className="space-y-5">
      <PageHeader title="Browser Terminal" subtitle="A command line for lab operations. Commands are parsed by the server and mapped to whitelisted, target-restricted lab actions — nothing is executed on any operating system."
        icon={<SquareTerminal className="h-5 w-5" />} right={<Badge tone="green">sandboxed interpreter</Badge>} />
      <Panel bodyClass="p-0">
        <div className="flex items-center gap-1.5 border-b border-ink-700 px-4 py-2.5"><i className="h-3 w-3 rounded-full bg-threat/80" /><i className="h-3 w-3 rounded-full bg-amber/80" /><i className="h-3 w-3 rounded-full bg-neon/80" /><span className="ml-3 font-mono text-xs text-ink-400">{prompt}</span></div>
        <div className="h-[62vh] overflow-y-auto bg-ink-950 p-4 font-mono text-[13px] leading-relaxed" onClick={() => document.getElementById("term-in")?.focus()}>
          {lines.map((l, i) => (
            <div key={i} className="whitespace-pre-wrap break-all">
              {l.kind === "in" ? <><span className="text-neon">{prompt}</span> <span className="text-white">{l.text}</span></> : <span className={l.kind === "err" ? "text-threat" : "text-ink-200"}>{l.text}</span>}
            </div>
          ))}
          <div className="flex items-center" ref={end}>
            <span className="text-neon">{prompt}</span>&nbsp;
            <input id="term-in" autoFocus disabled={busy} className="flex-1 bg-transparent text-white caret-neon outline-none" value={input} spellCheck={false} autoComplete="off"
              onChange={(e) => setInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") exec();
                if (e.key === "ArrowUp") { e.preventDefault(); const n = Math.min(hist.length - 1, hi + 1); if (hist[n]) { setHi(n); setInput(hist[n]); } }
                if (e.key === "ArrowDown") { e.preventDefault(); const n = hi - 1; setHi(Math.max(-1, n)); setInput(n >= 0 ? hist[n] : ""); }
              }} />
            {busy && <span className="animate-pulse text-ink-400">running…</span>}
          </div>
        </div>
      </Panel>
    </div>
  );
}
