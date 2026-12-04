import type { ReactNode } from "react";
import { AlertTriangle, CheckCircle2, Info, Loader2, Lock, ShieldAlert, X } from "lucide-react";
import { useLab } from "../lib/store";
import type { Role, Severity } from "../lib/types";

export function cx(...c: (string | false | null | undefined)[]) {
  return c.filter(Boolean).join(" ");
}

export function PageHeader({ title, subtitle, icon, right, accent = "neon" }: {
  title: string; subtitle?: string; icon?: ReactNode; right?: ReactNode; accent?: "neon" | "threat" | "azure" | "cyan";
}) {
  const color = { neon: "text-neon", threat: "text-threat", azure: "text-azure", cyan: "text-cyan" }[accent];
  return (
    <div className="mb-5 flex flex-wrap items-end justify-between gap-4">
      <div className="flex items-center gap-3">
        {icon && <div className={cx("grid h-11 w-11 place-items-center rounded-xl border border-ink-600 bg-ink-850", color)}>{icon}</div>}
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-white">{title}</h1>
          {subtitle && <p className="mt-0.5 text-sm text-ink-300">{subtitle}</p>}
        </div>
      </div>
      {right && <div className="flex flex-wrap items-center gap-2">{right}</div>}
    </div>
  );
}

export function Panel({ title, icon, right, children, className, bodyClass, glow }: {
  title?: ReactNode; icon?: ReactNode; right?: ReactNode; children: ReactNode; className?: string; bodyClass?: string;
  glow?: "neon" | "threat" | "azure";
}) {
  return (
    <section className={cx("panel animate-fadeIn", glow === "threat" && "shadow-threat", glow === "neon" && "shadow-neon", glow === "azure" && "shadow-azure", className)}>
      {title && (
        <header className="panel-hd">
          <div className="flex items-center gap-2 text-sm font-semibold text-ink-100">
            {icon && <span className="text-ink-300">{icon}</span>}
            {title}
          </div>
          {right}
        </header>
      )}
      <div className={cx("p-4", bodyClass)}>{children}</div>
    </section>
  );
}

export function Stat({ label, value, sub, tone = "neutral", icon }: {
  label: string; value: ReactNode; sub?: ReactNode; tone?: "neutral" | "red" | "blue" | "green" | "amber"; icon?: ReactNode;
}) {
  const t = { neutral: "text-white", red: "text-threat", blue: "text-azure", green: "text-neon", amber: "text-amber" }[tone];
  return (
    <div className="panel overflow-hidden p-4">
      <div className="flex items-center justify-between">
        <span className="label">{label}</span>
        {icon && <span className={cx("opacity-70", t)}>{icon}</span>}
      </div>
      <div className={cx("mt-2 font-mono text-2xl font-semibold tabular-nums", t)}>{value}</div>
      {sub && <div className="mt-1 text-xs text-ink-300">{sub}</div>}
    </div>
  );
}

const SEV: Record<string, string> = {
  critical: "bg-threat/15 text-threat border-threat/40",
  high: "bg-orange-500/15 text-orange-300 border-orange-400/40",
  medium: "bg-amber/10 text-amber border-amber/40",
  low: "bg-cyan/10 text-cyan border-cyan/40",
  info: "bg-ink-700 text-ink-200 border-ink-500",
};
const SEV_LABEL: Record<string, string> = { critical: "критично", high: "высокая", medium: "средняя", low: "низкая", info: "инфо" };
export function SevBadge({ sev }: { sev: Severity | string }) {
  return <span className={cx("inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider", SEV[sev] ?? SEV.info)}>{SEV_LABEL[sev] ?? sev}</span>;
}

export function Badge({ children, tone = "neutral", className }: { children: ReactNode; tone?: "neutral" | "red" | "blue" | "green" | "amber"; className?: string }) {
  const t = {
    neutral: "bg-ink-700/70 text-ink-200 border-ink-500/60",
    red: "bg-threat/10 text-threat border-threat/40",
    blue: "bg-azure/10 text-azure border-azure/40",
    green: "bg-neon/10 text-neon border-neon/40",
    amber: "bg-amber/10 text-amber border-amber/40",
  }[tone];
  return <span className={cx("inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[11px] font-medium", t, className)}>{children}</span>;
}

export function TeamBadge({ team }: { team: string }) {
  const tone = team === "red" ? "red" : team === "blue" ? "blue" : team === "lab" ? "amber" : "neutral";
  return <Badge tone={tone as any} className="font-mono uppercase">{({ lab: "лаб", system: "система" } as Record<string, string>)[team] ?? team}</Badge>;
}

export function Dot({ tone = "green", pulse }: { tone?: "green" | "red" | "amber" | "gray" | "blue"; pulse?: boolean }) {
  const c = { green: "bg-neon", red: "bg-threat", amber: "bg-amber", gray: "bg-ink-400", blue: "bg-azure" }[tone];
  return (
    <span className="relative inline-flex h-2.5 w-2.5">
      {pulse && <span className={cx("absolute inline-flex h-full w-full rounded-full animate-pulseRing", c)} />}
      <span className={cx("relative inline-flex h-2.5 w-2.5 rounded-full", c)} />
    </span>
  );
}

export function Spinner({ className }: { className?: string }) {
  return <Loader2 className={cx("h-4 w-4 animate-spin", className)} />;
}

export function Empty({ children, icon }: { children: ReactNode; icon?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-2 py-10 text-center text-sm text-ink-300">
      <div className="text-ink-400">{icon ?? <Info className="h-6 w-6" />}</div>
      {children}
    </div>
  );
}

export function Progress({ value, tone = "green" }: { value: number; tone?: "green" | "red" | "blue" | "amber" }) {
  const c = { green: "bg-neon", red: "bg-threat", blue: "bg-azure", amber: "bg-amber" }[tone];
  return (
    <div className="h-1.5 w-full overflow-hidden rounded-full bg-ink-700">
      <div className={cx("h-full rounded-full transition-all duration-700", c)} style={{ width: `${Math.max(0, Math.min(100, value))}%` }} />
    </div>
  );
}

export function Toggle({ checked, onChange, disabled }: { checked: boolean; onChange: (v: boolean) => void; disabled?: boolean }) {
  return (
    <button type="button" disabled={disabled} onClick={() => onChange(!checked)}
      className={cx("relative h-5 w-9 shrink-0 rounded-full border transition disabled:opacity-40",
        checked ? "border-neon/60 bg-neon/30" : "border-ink-500 bg-ink-700")}>
      <span className={cx("absolute top-0.5 h-3.5 w-3.5 rounded-full transition-all", checked ? "left-[18px] bg-neon shadow-neon" : "left-0.5 bg-ink-300")} />
    </button>
  );
}

export function RoleGate({ roles, children }: { roles: Role[]; children: ReactNode }) {
  const { user } = useLab();
  if (user && roles.includes(user.role)) return <>{children}</>;
  return (
    <div className="panel grid-bg flex min-h-[50vh] flex-col items-center justify-center gap-3 p-10 text-center">
      <div className="grid h-14 w-14 place-items-center rounded-2xl border border-ink-600 bg-ink-850 text-ink-300"><Lock className="h-6 w-6" /></div>
      <h2 className="text-lg font-semibold text-white">Restricted area</h2>
      <p className="max-w-md text-sm text-ink-300">This section is available to: <b className="text-ink-100">{roles.map((r) => r.toUpperCase()).join(", ")}</b>.
        Your current role is <b className="text-ink-100">{user?.role.toUpperCase()}</b>. Roles are enforced by the server, not just hidden in the UI.</p>
    </div>
  );
}

export function Toasts() {
  const { toasts, dismiss } = useLab();
  return (
    <div className="pointer-events-none fixed bottom-4 right-4 z-50 flex w-[360px] max-w-[calc(100vw-2rem)] flex-col gap-2">
      {toasts.map((t) => {
        const style = {
          ok: "border-neon/40 text-neon", err: "border-threat/50 text-threat", info: "border-azure/40 text-azure", alert: "border-orange-400/50 text-orange-300",
        }[t.kind];
        const Icon = { ok: CheckCircle2, err: AlertTriangle, info: Info, alert: ShieldAlert }[t.kind];
        return (
          <div key={t.id} className={cx("pointer-events-auto flex animate-fadeIn items-start gap-2 rounded-lg border bg-ink-900/95 px-3 py-2.5 text-sm shadow-2xl backdrop-blur", style)}>
            <Icon className="mt-0.5 h-4 w-4 shrink-0" />
            <span className="flex-1 text-ink-100">{t.text}</span>
            <button onClick={() => dismiss(t.id)} className="text-ink-400 hover:text-white"><X className="h-4 w-4" /></button>
          </div>
        );
      })}
    </div>
  );
}

export function Field({ label, children, hint }: { label: string; children: ReactNode; hint?: ReactNode }) {
  return (
    <label className="block">
      <span className="label mb-1.5 block">{label}</span>
      {children}
      {hint && <span className="mt-1 block text-xs text-ink-400">{hint}</span>}
    </label>
  );
}

export function Code({ children, className }: { children: ReactNode; className?: string }) {
  return <pre className={cx("max-h-[420px] overflow-auto whitespace-pre-wrap break-all rounded-lg border border-ink-700 bg-ink-950 p-3 font-mono text-xs leading-relaxed text-ink-200", className)}>{children}</pre>;
}

export const NODE_OPTIONS = ["web-01", "db-01", "test-01", "hp-01", "mon-01", "fw-01"];

/** Accessible tooltip: shows on hover and keyboard focus. */
export function Tip({ text, children, className }: { text: ReactNode; children: ReactNode; className?: string }) {
  return (
    <span className={cx("group/tip relative inline-flex", className)} tabIndex={0}>
      {children}
      <span role="tooltip" className="pointer-events-none absolute bottom-full left-1/2 z-50 mb-2 hidden w-max max-w-[min(260px,80vw)] -translate-x-1/2 rounded-lg border border-ink-500 bg-ink-900 px-3 py-2 text-left text-xs font-normal normal-case leading-relaxed tracking-normal text-ink-100 shadow-xl animate-fadeIn group-hover/tip:block group-focus/tip:block">
        {text}
      </span>
    </span>
  );
}
