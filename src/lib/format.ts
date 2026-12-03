import type {
  AlertStatus,
  AttackType,
  Classification,
  ExperimentPhase,
  ModuleStatus,
  Severity,
} from "./api/types";

export const ATTACK_LABEL: Record<AttackType, string> = {
  mac_flooding: "MAC Flooding",
  arp_spoofing: "ARP Spoofing",
  rogue_dhcp: "Rogue DHCP",
  stp_manipulation: "STP Manipulation",
};

export const ATTACK_SLUG: Record<AttackType, string> = {
  mac_flooding: "mac-flooding",
  arp_spoofing: "arp-spoofing",
  rogue_dhcp: "rogue-dhcp",
  stp_manipulation: "stp-manipulation",
};

export function attackFromSlug(slug: string): AttackType | null {
  const hit = (Object.entries(ATTACK_SLUG) as [AttackType, string][]).find(([, s]) => s === slug);
  return hit ? hit[0] : null;
}

export const SEVERITY_LABEL: Record<Severity, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  info: "Info",
};

export const ALERT_STATUS_LABEL: Record<AlertStatus, string> = {
  open: "Open",
  acknowledged: "Acknowledged",
  mitigated: "Mitigated",
  resolved: "Resolved",
  false_positive: "False positive",
};

export const MODULE_STATUS_LABEL: Record<ModuleStatus, string> = {
  normal: "Normal",
  warning: "Warning",
  triggered: "Attack detected",
  disabled: "Disabled",
};

export const CLASSIFICATION_LABEL: Record<Classification, string> = {
  normal: "Normal",
  suspicious: "Suspicious",
  malicious: "Malicious",
};

export const PHASE_LABEL: Record<ExperimentPhase, string> = {
  baseline: "Baseline",
  attack: "Attack condition",
  mitigation: "Mitigation enabled",
};

export function fmtTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleTimeString([], { hour12: false });
}

export function fmtDateTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return `${d.toLocaleDateString([], { year: "numeric", month: "short", day: "2-digit" })} ${d.toLocaleTimeString([], { hour12: false })}`;
}

export function fmtNumber(n: number | null | undefined, digits = 0): string {
  if (n === null || n === undefined || Number.isNaN(n)) return "—";
  return n.toLocaleString(undefined, { maximumFractionDigits: digits, minimumFractionDigits: digits });
}

export function fmtDuration(seconds: number): string {
  const s = Math.max(0, Math.round(seconds));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const r = s % 60;
  if (h) return `${h}h ${m}m`;
  if (m) return `${m}m ${r}s`;
  return `${r}s`;
}

export function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}
