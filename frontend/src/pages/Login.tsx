import { useState } from "react";
import { Activity, KeyRound, ShieldHalf, Swords, UserPlus } from "lucide-react";
import { api } from "../lib/api";
import { useLab } from "../lib/store";
import type { User } from "../lib/types";
import { Field, Spinner, cx } from "../components/ui";

/** demo passwords are only hinted on localhost / private LAN addresses, never on a public URL */
const LOCAL_HOST = /^(localhost|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|\[?::1\]?$)/.test(location.hostname);

export default function Login() {
  const { login } = useLab();
  const [mode, setMode] = useState<"login" | "register">("login");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [role, setRole] = useState<"red" | "blue">("red");
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr(null);
    setBusy(true);
    try {
      const res = mode === "login"
        ? await api<{ token: string; user: User }>("/api/auth/login", { body: { username, password } })
        : await api<{ token: string; user: User }>("/api/auth/register", { body: { username, password, display_name: displayName || username, role } });
      login(res.token, res.user);
    } catch (e: any) {
      setErr(e.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="grid min-h-screen place-items-center p-6 grid-bg">
      <div className="pointer-events-none fixed inset-x-0 top-0 h-px bg-gradient-to-r from-transparent via-neon/60 to-transparent" />
      <div className="grid w-full max-w-5xl overflow-hidden rounded-2xl border border-ink-600/70 bg-ink-900/80 shadow-2xl backdrop-blur md:grid-cols-[1.1fr_1fr]">
        <div className="relative hidden flex-col justify-between overflow-hidden border-r border-ink-700 bg-ink-950/60 p-10 md:flex">
          <div className="pointer-events-none absolute inset-0 overflow-hidden"><div className="h-1/3 w-full animate-scan bg-gradient-to-b from-transparent via-neon/5 to-transparent" /></div>
          <div className="flex items-center gap-3">
            <div className="grid h-11 w-11 place-items-center rounded-xl border border-neon/40 bg-neon/10 text-neon shadow-neon"><Activity className="h-6 w-6" /></div>
            <div className="font-mono text-2xl font-bold tracking-[0.25em] text-white">CYBERLAB<span className="text-neon"> X</span></div>
          </div>
          <div>
            <h2 className="text-3xl font-semibold leading-tight text-white">Две команды.<br />Одна изолированная учебная сеть.</h2>
            <p className="mt-4 max-w-md text-sm leading-relaxed text-ink-300">Red Team ищет заложенные слабые места в работающей учебной сети. Blue Team следит за настоящей телеметрией,
              настраивает обнаружение и выпускает исправления. Каждое действие меняет одну и ту же инфраструктуру — в реальном времени.</p>
            <div className="mt-8 grid grid-cols-2 gap-3">
              <div className="rounded-xl border border-threat/30 bg-threat/5 p-4"><Swords className="h-5 w-5 text-threat" /><div className="mt-2 text-sm font-semibold text-white">Red Team</div><div className="text-xs text-ink-300">Разведка · эксплуатация · доказательства</div></div>
              <div className="rounded-xl border border-azure/30 bg-azure/5 p-4"><ShieldHalf className="h-5 w-5 text-azure" /><div className="mt-2 text-sm font-semibold text-white">Blue Team</div><div className="text-xs text-ink-300">Мониторинг · обнаружение · исправление</div></div>
            </div>
          </div>
          <div className="font-mono text-[11px] text-ink-400">Цели только в учебной сети 10.66.0.0/24 · сканирование внешних адресов запрещено</div>
        </div>

        <form onSubmit={submit} className="flex flex-col gap-4 p-8 sm:p-10">
          <div>
            <div className="label">{mode === "login" ? "Вход в систему" : "Новый игрок"}</div>
            <h1 className="mt-1 text-2xl font-semibold text-white">{mode === "login" ? "Вход" : "Регистрация"}</h1>
          </div>
          <Field label="Логин" hint={mode === "register" ? "латинские буквы, цифры, точка, дефис и подчёркивание" : undefined}><input className="input" autoFocus value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" required /></Field>
          {mode === "register" && <Field label="Отображаемое имя"><input className="input" value={displayName} onChange={(e) => setDisplayName(e.target.value)} /></Field>}
          <Field label="Пароль" hint={mode === "register" ? "не меньше 10 символов: большие и маленькие буквы и цифра" : undefined}>
            <input className="input" type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete={mode === "login" ? "current-password" : "new-password"} required />
          </Field>
          {mode === "register" && (
            <div>
              <span className="label mb-1.5 block">Команда</span>
              <div className="grid grid-cols-2 gap-2">
                {(["red", "blue"] as const).map((r) => (
                  <button type="button" key={r} onClick={() => setRole(r)}
                    className={cx("rounded-lg border px-3 py-3 text-left text-sm transition", role === r
                      ? r === "red" ? "border-threat/60 bg-threat/10 text-white shadow-threat" : "border-azure/60 bg-azure/10 text-white shadow-azure"
                      : "border-ink-600 text-ink-300 hover:border-ink-400")}>
                    {r === "red" ? <Swords className="mb-1 h-4 w-4 text-threat" /> : <ShieldHalf className="mb-1 h-4 w-4 text-azure" />}
                    {r === "red" ? "Red Team · атака" : "Blue Team · защита"}
                  </button>
                ))}
              </div>
            </div>
          )}
          {err && <div className="rounded-lg border border-threat/40 bg-threat/10 px-3 py-2 text-sm text-threat">{err}</div>}
          <button className="btn-primary mt-1 py-2.5" disabled={busy}>
            {busy ? <Spinner /> : mode === "login" ? <KeyRound className="h-4 w-4" /> : <UserPlus className="h-4 w-4" />}
            {mode === "login" ? "Войти" : "Зарегистрироваться и войти"}
          </button>
          <button type="button" className="text-sm text-ink-300 hover:text-neon" onClick={() => { setMode(mode === "login" ? "register" : "login"); setErr(null); }}>
            {mode === "login" ? "Нет аккаунта? Зарегистрироваться" : "Уже есть аккаунт? Войти"}
          </button>
          {LOCAL_HOST && <div className="mt-auto rounded-lg border border-ink-700 bg-ink-950/60 p-3 font-mono text-[11px] leading-relaxed text-ink-300">
            Демо-аккаунты (смените пароль после первого входа):<br />
            <span className="text-threat">red</span> / RedTeam!2026 · <span className="text-azure">blue</span> / BlueTeam!2026 · <span className="text-amber">admin</span> / Admin!2026
          </div>}
        </form>
      </div>
    </div>
  );
}
