import type { AttackType, Mitigation, MitigationAction } from "./api/types";

export type MitigationOutcome =
  | "confirmed_success"
  | "confirmed_failure"
  | "awaiting_confirmation"
  | "not_executed";

/**
 * The UI never decides that a mitigation succeeded. Success is shown only when the backend
 * reports it executed the action, returned result "success" and a confirmation timestamp.
 */
export function mitigationOutcome(m: Mitigation): MitigationOutcome {
  if (!m.executed_by_backend || m.status === "not_executed") return "not_executed";
  if (m.result === "failure" || m.status === "failed") return "confirmed_failure";
  if (m.result === "success" && m.confirmed_at && (m.status === "active" || m.status === "removed"))
    return "confirmed_success";
  return "awaiting_confirmation";
}

export const ACTION_LABEL: Record<MitigationAction, string> = {
  block_mac: "Block source MAC (ebtables/ACL)",
  block_ip: "Block source IP (iptables)",
  shutdown_port: "Shut down switch port",
  static_arp: "Pin static ARP entry for gateway",
  block_dhcp_server: "Drop DHCP offers from server",
  enable_bpdu_guard: "Enable BPDU guard on port",
};

export const RECOMMENDED_ACTIONS: Record<AttackType, MitigationAction[]> = {
  mac_flooding: ["block_mac", "shutdown_port"],
  arp_spoofing: ["static_arp", "block_mac", "block_ip"],
  rogue_dhcp: ["block_dhcp_server", "block_mac"],
  stp_manipulation: ["enable_bpdu_guard", "shutdown_port"],
};
