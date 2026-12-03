/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        ink: { 950: "#05070a", 900: "#090c11", 850: "#0c1016", 800: "#10151d", 700: "#161d27", 600: "#1e2835", 500: "#2a3747", 400: "#4b5b70", 300: "#7d8da3", 200: "#aab7c8", 100: "#d9e2ec" },
        neon: { DEFAULT: "#00f5a0", dim: "#00b377", glow: "#5effc4" },
        cyan: { DEFAULT: "#22d3ee", dim: "#0e91a8" },
        azure: { DEFAULT: "#3b8cff", dim: "#2563c9" },
        threat: { DEFAULT: "#ff3b5c", dim: "#c21f3d" },
        amber: { DEFAULT: "#ffb020" },
      },
      fontFamily: {
        sans: ["Inter", "Segoe UI", "system-ui", "-apple-system", "Roboto", "sans-serif"],
        mono: ["JetBrains Mono", "Fira Code", "Cascadia Code", "ui-monospace", "SFMono-Regular", "Menlo", "Consolas", "monospace"],
      },
      boxShadow: {
        neon: "0 0 0 1px rgba(0,245,160,.35), 0 0 24px -4px rgba(0,245,160,.45)",
        threat: "0 0 0 1px rgba(255,59,92,.4), 0 0 24px -4px rgba(255,59,92,.5)",
        azure: "0 0 0 1px rgba(59,140,255,.4), 0 0 24px -4px rgba(59,140,255,.5)",
      },
      keyframes: {
        pulseRing: { "0%": { transform: "scale(.8)", opacity: ".9" }, "100%": { transform: "scale(2.4)", opacity: "0" } },
        scan: { "0%": { transform: "translateY(-100%)" }, "100%": { transform: "translateY(100%)" } },
        fadeIn: { "0%": { opacity: "0", transform: "translateY(4px)" }, "100%": { opacity: "1", transform: "none" } },
        dash: { to: { strokeDashoffset: "-20" } },
      },
      animation: {
        pulseRing: "pulseRing 1.6s cubic-bezier(.2,.6,.4,1) infinite",
        scan: "scan 6s linear infinite",
        fadeIn: "fadeIn .25s ease-out",
        dash: "dash 1s linear infinite",
      },
    },
  },
  plugins: [],
};
