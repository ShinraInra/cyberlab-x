import { useEffect, useRef } from "react";

/* ------------------------------------------------------------------ team emblems (abstract SVG art) */

export function RedEmblem({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 300 300" className={className} role="img" aria-label="Эмблема Red Team">
      <defs>
        <radialGradient id="re-aura" cx="50%" cy="50%" r="50%">
          <stop offset="0" stopColor="#ff3b5c" stopOpacity=".45" />
          <stop offset="1" stopColor="#ff3b5c" stopOpacity="0" />
        </radialGradient>
        <filter id="re-glow" x="-50%" y="-50%" width="200%" height="200%">
          <feGaussianBlur stdDeviation="3.5" result="b" />
          <feMerge><feMergeNode in="b" /><feMergeNode in="SourceGraphic" /></feMerge>
        </filter>
      </defs>
      <circle cx="150" cy="150" r="148" fill="url(#re-aura)" />
      <g className="origin-center animate-[spin_24s_linear_infinite]" style={{ transformBox: "fill-box" }}>
        <circle cx="150" cy="150" r="118" fill="none" stroke="#ff3b5c" strokeOpacity=".35" strokeWidth="2" strokeDasharray="6 10" />
      </g>
      <polygon points="150,40 245,95 245,205 150,260 55,205 55,95" fill="#12070b" stroke="#ff3b5c" strokeWidth="3" filter="url(#re-glow)" />
      <g stroke="#ff3b5c" strokeWidth="5" strokeLinecap="round" filter="url(#re-glow)">
        <circle cx="150" cy="150" r="46" fill="none" />
        <line x1="150" y1="82" x2="150" y2="118" />
        <line x1="150" y1="182" x2="150" y2="218" />
        <line x1="82" y1="150" x2="118" y2="150" />
        <line x1="182" y1="150" x2="218" y2="150" />
      </g>
      <circle cx="150" cy="150" r="9" fill="#ff3b5c" filter="url(#re-glow)" className="animate-pulse" />
      <text x="150" y="292" textAnchor="middle" fill="#ff3b5c" fontFamily="monospace" fontSize="18" letterSpacing="6">ATTACK</text>
    </svg>
  );
}

export function BlueEmblem({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 300 300" className={className} role="img" aria-label="Эмблема Blue Team">
      <defs>
        <radialGradient id="be-aura" cx="50%" cy="50%" r="50%">
          <stop offset="0" stopColor="#3b8cff" stopOpacity=".45" />
          <stop offset="1" stopColor="#3b8cff" stopOpacity="0" />
        </radialGradient>
        <linearGradient id="be-fill" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor="#0d1a33" />
          <stop offset="1" stopColor="#060b16" />
        </linearGradient>
        <filter id="be-glow" x="-50%" y="-50%" width="200%" height="200%">
          <feGaussianBlur stdDeviation="3.5" result="b" />
          <feMerge><feMergeNode in="b" /><feMergeNode in="SourceGraphic" /></feMerge>
        </filter>
      </defs>
      <circle cx="150" cy="150" r="148" fill="url(#be-aura)" />
      <g className="origin-center animate-[spin_30s_linear_infinite_reverse]" style={{ transformBox: "fill-box" }}>
        <circle cx="150" cy="150" r="118" fill="none" stroke="#3b8cff" strokeOpacity=".35" strokeWidth="2" strokeDasharray="14 8" />
      </g>
      <path d="M150 42 L238 76 L238 150 C238 205 200 240 150 262 C100 240 62 205 62 150 L62 76 Z"
        fill="url(#be-fill)" stroke="#3b8cff" strokeWidth="3" filter="url(#be-glow)" />
      <path d="M150 66 L218 92 L218 150 C218 192 189 220 150 238 C111 220 82 192 82 150 L82 92 Z"
        fill="none" stroke="#22d3ee" strokeOpacity=".5" strokeWidth="1.5" />
      <path d="M112 152 L140 180 L192 124" fill="none" stroke="#3b8cff" strokeWidth="10" strokeLinecap="round"
        strokeLinejoin="round" filter="url(#be-glow)" />
      <text x="150" y="292" textAnchor="middle" fill="#3b8cff" fontFamily="monospace" fontSize="18" letterSpacing="6">DEFENSE</text>
    </svg>
  );
}

/* ------------------------------------------------------------------ particles + clash (canvas) */

interface Particle { x: number; y: number; vx: number; vy: number; life: number; side: 0 | 1; size: number; glyph?: string }

/** Red particles stream from the left, blue from the right; they collide on the digital wall in the middle.
 *  `clash` increments trigger a shockwave burst (fired on live game events). */
export function ArenaParticles({ clash }: { clash: number }) {
  const ref = useRef<HTMLCanvasElement>(null);
  const burst = useRef(0);
  useEffect(() => { burst.current = clash; }, [clash]);

  useEffect(() => {
    const canvas = ref.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    const reduce = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
    let w = 0, h = 0, raf = 0, lastBurst = burst.current;
    const ps: Particle[] = [];
    const rings: { r: number; a: number }[] = [];
    const resize = () => {
      const dpr = Math.min(2, window.devicePixelRatio || 1);
      w = canvas.clientWidth; h = canvas.clientHeight;
      canvas.width = w * dpr; canvas.height = h * dpr;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };
    resize();
    const ro = new ResizeObserver(resize);
    ro.observe(canvas);
    const spawn = (side: 0 | 1) => {
      const glyph = Math.random() < 0.25 ? (Math.random() < 0.5 ? "0" : "1") : undefined;
      ps.push({ x: side ? w + 5 : -5, y: Math.random() * h, vx: (side ? -1 : 1) * (0.6 + Math.random() * 1.6),
        vy: (Math.random() - 0.5) * 0.3, life: 1, side, size: 0.8 + Math.random() * 1.8, glyph });
    };
    const spark = (x: number, y: number, side: 0 | 1, n: number) => {
      for (let i = 0; i < n; i++) {
        const a = Math.random() * Math.PI * 2, s = 0.5 + Math.random() * 2.5;
        ps.push({ x, y, vx: Math.cos(a) * s, vy: Math.sin(a) * s, life: 0.7, side, size: 1 + Math.random() });
      }
    };
    const draw = () => {
      ctx.clearRect(0, 0, w, h);
      const cx = w / 2;
      if (burst.current !== lastBurst) {
        lastBurst = burst.current;
        rings.push({ r: 10, a: 1 });
        for (let i = 0; i < 40; i++) spark(cx, h / 2 + (Math.random() - 0.5) * h * 0.6, (i % 2) as 0 | 1, 1);
      }
      if (!reduce && ps.length < 260) { spawn(0); spawn(1); }
      for (let i = ps.length - 1; i >= 0; i--) {
        const p = ps[i];
        p.x += p.vx; p.y += p.vy;
        const hitWall = p.life === 1 && (p.side === 0 ? p.x >= cx - 14 : p.x <= cx + 14);
        if (hitWall) { if (Math.random() < 0.25) spark(p.x, p.y, p.side, 3); ps.splice(i, 1); continue; }
        if (p.life < 1) p.life -= 0.02;
        if (p.life <= 0 || p.x < -20 || p.x > w + 20) { ps.splice(i, 1); continue; }
        const color = p.side === 0 ? `rgba(255,59,92,${0.25 + 0.55 * p.life})` : `rgba(59,140,255,${0.25 + 0.55 * p.life})`;
        ctx.fillStyle = color;
        if (p.glyph) { ctx.font = "10px monospace"; ctx.fillText(p.glyph, p.x, p.y); }
        else { ctx.beginPath(); ctx.arc(p.x, p.y, p.size, 0, Math.PI * 2); ctx.fill(); }
      }
      for (let i = rings.length - 1; i >= 0; i--) {
        const r = rings[i];
        r.r += 6; r.a -= 0.02;
        if (r.a <= 0) { rings.splice(i, 1); continue; }
        ctx.strokeStyle = `rgba(0,245,160,${r.a})`;
        ctx.lineWidth = 2;
        ctx.beginPath(); ctx.arc(cx, h / 2, r.r, 0, Math.PI * 2); ctx.stroke();
      }
      raf = requestAnimationFrame(draw);
    };
    draw();
    return () => { cancelAnimationFrame(raf); ro.disconnect(); };
  }, []);
  return <canvas ref={ref} className="pointer-events-none absolute inset-0 h-full w-full" aria-hidden />;
}

/** The digital wall with VS in the centre. */
export function DigitalWall({ flash }: { flash: number }) {
  const cols = Array.from({ length: 6 });
  return (
    <div className="pointer-events-none absolute inset-y-0 left-1/2 flex w-24 -translate-x-1/2 items-center justify-center sm:w-32">
      <div className="absolute inset-y-0 left-0 w-px bg-gradient-to-b from-transparent via-threat to-transparent shadow-threat" />
      <div className="absolute inset-y-0 right-0 w-px bg-gradient-to-b from-transparent via-azure to-transparent shadow-azure" />
      <div className="absolute inset-0 flex justify-around overflow-hidden opacity-40">
        {cols.map((_, i) => (
          <div key={i} className="arena-rain font-mono text-[10px] leading-3 text-neon" style={{ animationDelay: `${-i * 1.3}s`, animationDuration: `${5 + (i % 3)}s` }}>
            {"1010011101001011010010111001010110100101101".split("").map((c, j) => <div key={j}>{c}</div>)}
          </div>
        ))}
      </div>
      <div key={flash} className="arena-vs relative font-mono text-5xl font-black tracking-tight text-white sm:text-7xl">
        <span className="text-threat">V</span><span className="text-azure">S</span>
      </div>
    </div>
  );
}

/* ------------------------------------------------------------------ mode illustrations */

export function ModeArt({ mode }: { mode: string }) {
  const common = "h-full w-full";
  if (mode === "cyber_war")
    return (
      <svg viewBox="0 0 200 110" className={common} aria-hidden>
        <circle cx="62" cy="55" r="34" fill="#ff3b5c" fillOpacity=".12" stroke="#ff3b5c" strokeOpacity=".6" />
        <circle cx="138" cy="55" r="34" fill="#3b8cff" fillOpacity=".12" stroke="#3b8cff" strokeOpacity=".6" />
        <path d="M62 40 v30 M47 55 h30" stroke="#ff3b5c" strokeWidth="4" strokeLinecap="round" />
        <path d="M126 55 l8 8 l16 -16" stroke="#3b8cff" strokeWidth="4" fill="none" strokeLinecap="round" />
        <path d="M100 20 v70" stroke="#00f5a0" strokeDasharray="3 4" className="animate-dash" />
      </svg>
    );
  if (mode === "pvai")
    return (
      <svg viewBox="0 0 200 110" className={common} aria-hidden>
        <circle cx="60" cy="45" r="16" fill="none" stroke="#00f5a0" strokeWidth="3" />
        <path d="M34 92 c4 -20 48 -20 52 0" fill="none" stroke="#00f5a0" strokeWidth="3" />
        <rect x="118" y="28" width="44" height="36" rx="8" fill="none" stroke="#22d3ee" strokeWidth="3" />
        <circle cx="132" cy="46" r="4" fill="#22d3ee" className="animate-pulse" /><circle cx="148" cy="46" r="4" fill="#22d3ee" className="animate-pulse" />
        <path d="M140 28 v-10 M116 92 c4 -18 44 -18 48 0" stroke="#22d3ee" strokeWidth="3" fill="none" />
        <path d="M88 55 h24" stroke="#ffb020" strokeWidth="2" strokeDasharray="4 3" className="animate-dash" />
      </svg>
    );
  if (mode === "ctf")
    return (
      <svg viewBox="0 0 200 110" className={common} aria-hidden>
        <path d="M20 95 L80 50 L120 75 L180 30 L180 95 Z" fill="#00f5a0" fillOpacity=".08" stroke="#00f5a0" strokeOpacity=".5" />
        <path d="M120 75 v-58" stroke="#d9e2ec" strokeWidth="3" />
        <path d="M120 17 l34 10 l-34 10 Z" fill="#ffb020" className="origin-left animate-pulse" />
        <text x="40" y="40" fill="#00f5a0" fontFamily="monospace" fontSize="11" opacity=".7">CLX{"{…}"}</text>
      </svg>
    );
  if (mode === "replay")
    return (
      <svg viewBox="0 0 200 110" className={common} aria-hidden>
        <path d="M20 80 h160" stroke="#4b5b70" strokeWidth="3" strokeLinecap="round" />
        <path d="M20 80 h96" stroke="#00f5a0" strokeWidth="3" strokeLinecap="round" />
        {[40, 62, 88, 130, 160].map((x, i) => <circle key={x} cx={x} cy={80} r="5" fill={i % 2 ? "#3b8cff" : "#ff3b5c"} />)}
        <circle cx="116" cy="80" r="7" fill="#00f5a0" />
        <path d="M88 22 L118 40 L88 58 Z" fill="#00f5a0" fillOpacity=".85" />
      </svg>
    );
  return (
    <svg viewBox="0 0 200 110" className={common} aria-hidden>
      {[38, 26, 14].map((r, i) => <circle key={r} cx="100" cy="55" r={r} fill="none" stroke="#00f5a0" strokeOpacity={0.3 + i * 0.25} strokeWidth="3" />)}
      <circle cx="100" cy="55" r="4" fill="#00f5a0" />
      <path d="M150 20 l-44 32" stroke="#ffb020" strokeWidth="3" strokeLinecap="round" />
    </svg>
  );
}
