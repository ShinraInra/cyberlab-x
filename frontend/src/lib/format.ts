export const fmtTime = (iso?: string | null) => (iso ? new Date(iso).toLocaleTimeString([], { hour12: false }) : "—");
export const fmtDateTime = (iso?: string | null) => (iso ? new Date(iso).toLocaleString([], { hour12: false }) : "—");
export const ago = (iso?: string | null) => {
  if (!iso) return "—";
  const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 60) return `${Math.floor(s)}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  return `${Math.floor(s / 3600)}h ago`;
};
export const mmss = (sec: number) => {
  sec = Math.max(0, Math.floor(sec));
  return `${String(Math.floor(sec / 60)).padStart(2, "0")}:${String(sec % 60).padStart(2, "0")}`;
};
