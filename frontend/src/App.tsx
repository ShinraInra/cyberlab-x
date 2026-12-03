import { Component, useEffect, useRef, type ReactNode } from "react";
import { Navigate, Route, Routes, useLocation, useNavigate } from "react-router-dom";
import Layout from "./components/Layout";
import { RoleGate, Spinner, Toasts } from "./components/ui";
import { useLab, useStream } from "./lib/store";
import { useCurrentGame } from "./lib/game";
import Arena from "./pages/Arena";
import Ctf from "./pages/Ctf";
import Replay from "./pages/Replay";
import Result from "./pages/Result";
import Assistant from "./pages/Assistant";
import Login from "./pages/Login";
import Dashboard from "./pages/Dashboard";
import MapPage from "./pages/MapPage";
import RedPanel from "./pages/RedPanel";
import BluePanel from "./pages/BluePanel";
import Scanner from "./pages/Scanner";
import WebLab from "./pages/WebLab";
import ServerDefense from "./pages/ServerDefense";
import Soc from "./pages/Soc";
import Forensics from "./pages/Forensics";
import Honeypot from "./pages/Honeypot";
import Terminal from "./pages/Terminal";
import DataLeak from "./pages/DataLeak";
import Missions from "./pages/Missions";
import Timeline from "./pages/Timeline";
import Reports from "./pages/Reports";
import Chat from "./pages/Chat";
import SettingsPage from "./pages/Settings";
import Admin from "./pages/Admin";

class ErrorBoundary extends Component<{ children: ReactNode }, { err: Error | null }> {
  state = { err: null as Error | null };
  static getDerivedStateFromError(err: Error) { return { err }; }
  render() {
    if (this.state.err)
      return (
        <div className="panel m-6 p-6">
          <h2 className="text-lg font-semibold text-threat">Эта страница не загрузилась</h2>
          <pre className="mt-2 whitespace-pre-wrap font-mono text-xs text-ink-300">{this.state.err.message}</pre>
          <button className="btn-ghost mt-4" onClick={() => this.setState({ err: null })}>Повторить</button>
        </div>
      );
    return this.props.children;
  }
}

export default function App() {
  const { user, booting } = useLab();
  const location = useLocation();
  if (booting) return <div className="grid min-h-screen place-items-center text-ink-300"><Spinner className="h-6 w-6 text-neon" /></div>;
  if (!user) return (<><Login /><Toasts /></>);
  const red = ["red", "admin"] as const;
  const blue = ["blue", "admin"] as const;
  return (
    <Layout>
      <ErrorBoundary key={location.pathname}>
        <Routes>
          <Route path="/" element={<Arena />} />
          <Route path="/dashboard" element={<Dashboard />} />
          <Route path="/ctf" element={<Ctf />} />
          <Route path="/replay" element={<Replay />} />
          <Route path="/replay/:roundId" element={<Replay />} />
          <Route path="/result/:roundId" element={<Result />} />
          <Route path="/assistant" element={<Assistant />} />
          <Route path="/map" element={<MapPage />} />
          <Route path="/red" element={<RoleGate roles={[...red]}><RedPanel /></RoleGate>} />
          <Route path="/scanner" element={<RoleGate roles={[...red]}><Scanner /></RoleGate>} />
          <Route path="/weblab" element={<RoleGate roles={[...red]}><WebLab /></RoleGate>} />
          <Route path="/blue" element={<RoleGate roles={[...blue]}><BluePanel /></RoleGate>} />
          <Route path="/soc" element={<RoleGate roles={[...blue]}><Soc /></RoleGate>} />
          <Route path="/defense" element={<RoleGate roles={[...blue]}><ServerDefense /></RoleGate>} />
          <Route path="/forensics" element={<RoleGate roles={[...blue]}><Forensics /></RoleGate>} />
          <Route path="/honeypot" element={<RoleGate roles={[...blue]}><Honeypot /></RoleGate>} />
          <Route path="/leak" element={<RoleGate roles={[...blue]}><DataLeak /></RoleGate>} />
          <Route path="/terminal" element={<Terminal />} />
          <Route path="/missions" element={<Missions />} />
          <Route path="/timeline/attack" element={<Timeline kind="attack" />} />
          <Route path="/timeline/defense" element={<Timeline kind="defense" />} />
          <Route path="/reports" element={<Reports />} />
          <Route path="/chat" element={<Chat />} />
          <Route path="/settings" element={<SettingsPage />} />
          <Route path="/admin" element={<RoleGate roles={["admin"]}><Admin /></RoleGate>} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </ErrorBoundary>
      <GameWatcher />
      <Toasts />
    </Layout>
  );
}

/** When a game I play in ends, take me to its result screen (works for both players and vs AI). */
function GameWatcher() {
  const { game } = useCurrentGame();
  const { notify } = useLab();
  const navigate = useNavigate();
  const mine = useRef<{ round: number; side: string } | null>(null);
  useEffect(() => {
    if (game?.session && game.my_side) mine.current = { round: game.session.round_id, side: game.my_side };
  }, [game]);
  useStream("session", (m) => {
    if (m.action === "finished" && mine.current && mine.current.round === m.round_id) {
      mine.current = null;
      notify("info", "Игра окончена — смотрим результаты");
      navigate(`/result/${m.round_id}`);
    }
  });
  return null;
}
