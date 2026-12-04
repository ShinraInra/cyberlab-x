import { useEffect, useRef, useState } from "react";
import { Lock, MessagesSquare, Send } from "lucide-react";
import { useLab } from "../lib/store";
import { fmtTime } from "../lib/format";
import { Dot, PageHeader, Panel, cx } from "../components/ui";

export default function Chat() {
  const { chat, sendChat, user, players, notify } = useLab();
  const channels = user?.role === "admin" ? ["all", "red", "blue"] : ["all", user!.role];
  const [ch, setCh] = useState("all");
  const [text, setText] = useState("");
  const end = useRef<HTMLDivElement>(null);
  const msgs = chat.filter((m) => m.channel === ch);
  useEffect(() => { end.current?.scrollIntoView({ block: "end" }); }, [msgs.length, ch]);
  const send = () => {
    if (!text.trim()) return;
    if (!sendChat(ch, text.trim())) return notify("err", "Нет соединения — сообщение не отправлено");
    setText("");
  };
  return (
    <div className="space-y-5">
      <PageHeader title="Чат команд" subtitle="Сообщения в реальном времени по WebSocket. Командные каналы закрыты — это проверяет сервер." icon={<MessagesSquare className="h-5 w-5" />} />
      <div className="grid gap-5 lg:grid-cols-[220px_1fr]">
        <div className="space-y-5">
          <Panel title="Каналы" bodyClass="p-2">
            {channels.map((c) => (
              <button key={c} onClick={() => setCh(c)} className={cx("flex w-full items-center gap-2 rounded-lg px-3 py-2 text-left text-sm", ch === c ? "bg-ink-700 text-white" : "text-ink-300 hover:bg-ink-800")}>
                {c === "all" ? "#" : <Lock className="h-3.5 w-3.5" />}<span>{c === "all" ? "общий" : `команда ${c.toUpperCase()}`}</span>
                <span className="ml-auto font-mono text-[10px] text-ink-400">{chat.filter((m) => m.channel === c).length}</span>
              </button>))}
          </Panel>
          <Panel title="В сети">{players.map((p) => <div key={p.user_id} className="flex items-center gap-2 py-1 text-sm"><Dot tone={p.role === "red" ? "red" : p.role === "blue" ? "blue" : "amber"} pulse /><span className="text-ink-100">{p.display_name}</span></div>)}</Panel>
        </div>
        <Panel bodyClass="p-0">
          <div className="h-[60vh] space-y-3 overflow-y-auto p-4">
            {msgs.map((m) => {
              const mine = m.user_id === user?.id;
              return (
                <div key={m.id} className={cx("flex", mine && "justify-end")}>
                  <div className={cx("max-w-[70%] rounded-2xl border px-3.5 py-2", mine ? "rounded-br-sm border-neon/30 bg-neon/10" : m.role === "red" ? "rounded-bl-sm border-threat/30 bg-threat/5" : m.role === "blue" ? "rounded-bl-sm border-azure/30 bg-azure/5" : "rounded-bl-sm border-amber/30 bg-amber/5")}>
                    <div className="flex items-center gap-2 text-[11px]"><span className={m.role === "red" ? "text-threat" : m.role === "blue" ? "text-azure" : "text-amber"}>{m.username}</span><span className="font-mono text-ink-400">{fmtTime(m.ts)}</span></div>
                    <div className="mt-0.5 whitespace-pre-wrap break-words text-sm text-ink-100">{m.text}</div>
                  </div>
                </div>);
            })}
            {!msgs.length && <div className="pt-20 text-center text-sm text-ink-400">В этом канале пока нет сообщений.</div>}
            <div ref={end} />
          </div>
          <div className="flex gap-2 border-t border-ink-700 p-3">
            <input className="input" placeholder={`Сообщение в ${ch === "all" ? "#общий" : "канал команды " + ch.toUpperCase()}`} value={text} maxLength={1000} onChange={(e) => setText(e.target.value)} onKeyDown={(e) => e.key === "Enter" && send()} />
            <button className="btn-primary" onClick={send}><Send className="h-4 w-4" /></button>
          </div>
        </Panel>
      </div>
    </div>
  );
}
