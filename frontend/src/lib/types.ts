export type Role = "red" | "blue" | "admin" | "teacher";

export interface User {
  id: number; username: string; display_name: string; role: Role; xp: number; level: number;
  xp_level_start: number; xp_next_level: number; wins: number; losses: number; draws: number;
  rating: number; is_active: boolean; created_at: string | null; online?: boolean;
}

export interface LabNode {
  id: string; name: string; kind: string; ip: string; os: string; ports: number[]; online: boolean;
  latency_ms?: number | null; live_ports: Record<string, boolean>; compromised: boolean; under_attack: boolean;
  firewall_rules: number; waf: boolean | null; services_off: string[]; open_issues?: number; fixed_issues?: number;
}

export interface Vuln {
  key: string; node: string; category: string; severity: Severity; title: string; hint?: string; fix?: string;
  action?: string; remediated: boolean; captured: boolean; observed?: boolean; blue_found?: boolean; flag?: string;
}

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export interface Rule { title: string; severity: Severity; default: boolean; locked?: boolean; description: string; enabled: boolean }

export interface FwRule { id: number; node: string; port: number; action: string; source: string; by: string; ts: number; auto?: boolean }

export interface Player { user_id: number; username: string; display_name: string; role: Role; since: number }

export interface RoundInfo {
  id: number; difficulty: string; started_at: string; ends_at: string; vulns_total: number;
  players?: { red: string | null; blue: string | null };
  mode?: string; session_id?: string | null; ai?: { side: string; level: string } | null;
}

export interface LabState {
  round: RoundInfo | null; nodes: LabNode[]; links: [string, string][]; vulns: Vuln[];
  rules: Record<string, Rule>; firewall: FwRule[]; waf: boolean | null; attacker_blocked_until: number;
  block_cooldown_until: number | null; audit_cooldown: Record<string, number>; stats: Record<string, any>;
  remediations: { action: string; key: string }[]; fog_of_war: boolean; players: Player[]; lab_mode: string;
  scores: { red: number; blue: number }; security_score: number; server_time: string;
}

export interface LabEvent {
  id: number; round_id: number | null; ts: string; team: "red" | "blue" | "lab" | "system"; kind: string;
  visibility: string; node: string | null; severity: Severity; title: string; actor: string | null; data: any;
}

export interface Alert {
  id: number; round_id: number | null; ts: string; rule: string; severity: Severity; node: string | null;
  title: string; details: any; status: "new" | "ack" | "resolved"; acked_at: string | null;
}

export interface LabLog { id: number; ts: string; node: string; type: string; port: number | null; src: string; summary: string; data: any }

export interface ChatMsg { id: number; channel: string; user_id: number; username: string; role: Role; text: string; ts: string }

export interface Mission {
  id: number; team: "red" | "blue"; key: string; title: string; description: string; difficulty: string;
  points: number; status: "open" | "done" | "failed"; completed_at: string | null;
}
