import { useState } from "react";
import { KeyRound, Settings as Cog, ShieldHalf, Swords, UserCircle } from "lucide-react";
import { api } from "../lib/api";
import { setToken } from "../lib/api";
import { useLab } from "../lib/store";
import { Badge, Field, PageHeader, Panel, Progress, Stat, cx } from "../components/ui";

export default function SettingsPage() {
  const { user, setUser, notify, lab } = useLab();
  const [name, setName] = useState(user?.display_name ?? "");
  const [pw, setPw] = useState({ old_password: "", new_password: "", confirm: "" });
  if (!user) return null;
  const pct = ((user.xp - user.xp_level_start) / Math.max(1, user.xp_next_level - user.xp_level_start)) * 100;
  const act = async (fn: () => Promise<any>, ok: string) => { try { await fn(); notify("ok", ok); } catch (e: any) { notify("err", e.message); } };
  return (
    <div className="space-y-5">
      <PageHeader title="Settings" subtitle="Profile, team role and account security." icon={<Cog className="h-5 w-5" />} />
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
        <Stat label="Level" value={user.level} tone="green" sub={<Progress value={pct} />} />
        <Stat label="XP" value={user.xp} sub={`next level at ${user.xp_next_level}`} />
        <Stat label="Rating" value={user.rating} tone="amber" />
        <Stat label="Wins" value={user.wins} tone="green" />
        <Stat label="Losses / draws" value={`${user.losses} / ${user.draws}`} tone="red" />
      </div>
      <div className="grid gap-5 lg:grid-cols-3">
        <Panel title="Profile" icon={<UserCircle className="h-4 w-4" />}>
          <div className="space-y-3">
            <Field label="Username"><input className="input" value={user.username} disabled /></Field>
            <Field label="Display name"><input className="input" value={name} onChange={(e) => setName(e.target.value)} /></Field>
            <button className="btn-primary" onClick={() => act(async () => setUser(await api("/api/auth/profile", { method: "PATCH", body: { display_name: name } })), "Profile saved")}>Save</button>
          </div>
        </Panel>
        <Panel title="Team role" icon={<ShieldHalf className="h-4 w-4" />}>
          {user.role === "admin" ? <p className="text-sm text-ink-300">Administrators observe and manage the lab and do not play a team.</p> : (
            <>
              <p className="mb-3 text-sm text-ink-300">Switch sides between rounds. Only one online operator can hold each role.</p>
              <div className="grid grid-cols-2 gap-2">
                {(["red", "blue"] as const).map((r) => (
                  <button key={r} disabled={!!lab?.round || user.role === r}
                    onClick={() => act(async () => { const res = await api("/api/auth/role", { body: { role: r } }); setToken(res.token); setUser(res.user); }, `You are now ${r.toUpperCase()} team`)}
                    className={cx("rounded-lg border p-3 text-left text-sm transition disabled:cursor-not-allowed", user.role === r ? (r === "red" ? "border-threat/60 bg-threat/10 shadow-threat" : "border-azure/60 bg-azure/10 shadow-azure") : "border-ink-600 hover:border-ink-400 disabled:opacity-40")}>
                    {r === "red" ? <Swords className="mb-1 h-4 w-4 text-threat" /> : <ShieldHalf className="mb-1 h-4 w-4 text-azure" />}{r.toUpperCase()} team{user.role === r && <Badge className="ml-2">current</Badge>}
                  </button>))}
              </div>
              {lab?.round && <p className="mt-2 text-xs text-amber">Role changes are locked while a round is running.</p>}
            </>)}
        </Panel>
        <Panel title="Change password" icon={<KeyRound className="h-4 w-4" />}>
          <div className="space-y-3">
            <input className="input" type="password" placeholder="current password" value={pw.old_password} onChange={(e) => setPw({ ...pw, old_password: e.target.value })} />
            <input className="input" type="password" placeholder="new password (10+ chars, Aa1)" value={pw.new_password} onChange={(e) => setPw({ ...pw, new_password: e.target.value })} />
            <input className="input" type="password" placeholder="confirm new password" value={pw.confirm} onChange={(e) => setPw({ ...pw, confirm: e.target.value })} />
            <button className="btn-primary" disabled={!pw.new_password || pw.new_password !== pw.confirm}
              onClick={() => act(async () => { const res = await api("/api/auth/password", { body: { old_password: pw.old_password, new_password: pw.new_password } }); setToken(res.token); setUser(res.user); setPw({ old_password: "", new_password: "", confirm: "" }); }, "Password changed — other sessions were signed out")}>Update password</button>
          </div>
        </Panel>
      </div>
    </div>
  );
}
