import type { Decision, EnvironmentClass, RiskLevel, SessionInfo, SessionState } from "./types";

export function shortId(id: string): string {
  return id.slice(0, 8);
}

export function timeAgo(iso: string, now = Date.now()): string {
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return iso;
  const s = Math.round((now - t) / 1000);
  if (s < 5) return "just now";
  if (s < 60) return `${s}s ago`;
  const m = Math.round(s / 60);
  if (m < 60) return `${m}m ago`;
  const h = Math.round(m / 60);
  if (h < 48) return `${h}h ago`;
  return `${Math.round(h / 24)}d ago`;
}

/** "in 4m 10s" or "expired". */
export function timeLeft(iso: string, now = Date.now()): string {
  const s = Math.round((Date.parse(iso) - now) / 1000);
  if (Number.isNaN(s)) return iso;
  if (s <= 0) return "expired";
  const m = Math.floor(s / 60);
  return m > 0 ? `in ${m}m ${s % 60}s` : `in ${s}s`;
}

export const STATE_LABEL: Record<SessionState, string> = {
  running: "Running",
  idle: "Idle",
  waiting_for_input: "Waiting for input",
  waiting_for_approval: "Waiting for approval",
  completed: "Completed",
  failed: "Failed",
  disconnected: "Disconnected",
  terminated: "Terminated",
};

export const STATE_TONE: Record<SessionState, "ok" | "idle" | "warn" | "bad" | "off"> = {
  running: "ok",
  idle: "idle",
  waiting_for_input: "warn",
  waiting_for_approval: "warn",
  completed: "off",
  failed: "bad",
  disconnected: "bad",
  terminated: "off",
};

export const ENV_LABEL: Record<EnvironmentClass, string> = {
  development: "Development",
  testing: "Testing",
  staging: "Staging",
  production: "Production",
  restricted: "Restricted",
};

export const DECISION_LABEL: Record<Decision, string> = {
  ALLOW: "Allow",
  DENY: "Deny",
  REQUIRE_APPROVAL: "Needs approval",
  REQUIRE_INDEPENDENT_REVIEW: "Needs independent review",
  REQUIRE_SANDBOX_EXECUTION: "Needs sandbox",
};

export const RISK_TONE: Record<RiskLevel, "ok" | "warn" | "bad" | "crit"> = {
  LOW: "ok",
  MEDIUM: "warn",
  HIGH: "bad",
  CRITICAL: "crit",
};

export function sessionTarget(s: SessionInfo): string {
  return s.kind.type === "ssh" ? `ssh ${s.kind.host}` : s.kind.profile_id;
}

/** Split a command line typed into a form into program and arguments (quotes respected, no shell expansion). */
export function splitArgs(line: string): string[] {
  const out: string[] = [];
  let cur = "";
  let quote: '"' | "'" | null = null;
  let has = false;
  for (const ch of line) {
    if (quote) {
      if (ch === quote) quote = null;
      else cur += ch;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
      has = true;
    } else if (/\s/.test(ch)) {
      if (has || cur) out.push(cur);
      cur = "";
      has = false;
    } else {
      cur += ch;
    }
  }
  if (has || cur) out.push(cur);
  return out;
}
