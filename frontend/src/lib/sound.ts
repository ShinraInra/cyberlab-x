/** Game sounds synthesized with the Web Audio API (no audio files). Can be switched off; the choice is remembered. */
type SoundName = "alert" | "compromise" | "victory" | "defeat" | "achievement" | "click" | "flag";

const KEY = "clx-sound";
let ctx: AudioContext | null = null;
const listeners = new Set<(on: boolean) => void>();

export function soundEnabled(): boolean {
  try { return localStorage.getItem(KEY) !== "off"; } catch { return true; }
}
export function setSoundEnabled(on: boolean) {
  try { localStorage.setItem(KEY, on ? "on" : "off"); } catch { /* storage blocked */ }
  listeners.forEach((fn) => fn(on));
  if (on) play("click");
}
export function onSoundChange(fn: (on: boolean) => void) { listeners.add(fn); return () => { listeners.delete(fn); }; }

function tone(freq: number, start: number, dur: number, type: OscillatorType = "sine", gain = 0.15, slideTo?: number) {
  if (!ctx) return;
  const o = ctx.createOscillator();
  const g = ctx.createGain();
  o.type = type;
  o.frequency.setValueAtTime(freq, ctx.currentTime + start);
  if (slideTo) o.frequency.exponentialRampToValueAtTime(slideTo, ctx.currentTime + start + dur);
  g.gain.setValueAtTime(0.0001, ctx.currentTime + start);
  g.gain.exponentialRampToValueAtTime(gain, ctx.currentTime + start + 0.02);
  g.gain.exponentialRampToValueAtTime(0.0001, ctx.currentTime + start + dur);
  o.connect(g).connect(ctx.destination);
  o.start(ctx.currentTime + start);
  o.stop(ctx.currentTime + start + dur + 0.05);
}

let last: Record<string, number> = {};
export function play(name: SoundName) {
  if (!soundEnabled()) return;
  const now = Date.now();
  if (now - (last[name] ?? 0) < 400) return; // no machine-gun sounds on bursts of alerts
  last[name] = now;
  try {
    ctx = ctx ?? new (window.AudioContext || (window as any).webkitAudioContext)();
    if (ctx.state === "suspended") void ctx.resume();
  } catch { return; }
  switch (name) {
    case "alert": tone(880, 0, 0.12, "square", 0.06); tone(660, 0.14, 0.16, "square", 0.06); break;
    case "compromise": tone(220, 0, 0.5, "sawtooth", 0.08, 70); tone(330, 0.05, 0.4, "square", 0.04, 110); break;
    case "victory": [523, 659, 784, 1047].forEach((f, i) => tone(f, i * 0.12, 0.3, "triangle", 0.12)); break;
    case "defeat": [392, 330, 262].forEach((f, i) => tone(f, i * 0.18, 0.35, "triangle", 0.1)); break;
    case "achievement": [784, 988, 1319].forEach((f, i) => tone(f, i * 0.09, 0.25, "sine", 0.14)); break;
    case "flag": tone(660, 0, 0.1, "triangle", 0.12); tone(990, 0.1, 0.22, "triangle", 0.12); break;
    case "click": tone(1200, 0, 0.05, "sine", 0.05); break;
  }
}
