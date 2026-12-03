import type { AttackType } from "./api/types";

export interface ConfigField {
  key: string;
  label: string;
  type: "number" | "text";
  help: string;
  unit?: string;
}

export const MODULE_INFO: Record<AttackType, { summary: string; method: string; fields: ConfigField[] }> = {
  mac_flooding: {
    summary: "Counts unique source MAC addresses in a sliding time window to detect CAM-table exhaustion attacks.",
    method: "Sliding-window distinct count of Ethernet source addresses; alert when the count exceeds the threshold.",
    fields: [
      { key: "window_seconds", label: "Time window", type: "number", unit: "s", help: "Length of the sliding window." },
      { key: "threshold_unique_macs", label: "Unique MAC threshold", type: "number", help: "Alert when unique source MACs in the window exceed this." },
      { key: "per_port_limit", label: "Per-port MAC limit", type: "number", help: "Expected maximum MACs behind one access port." },
    ],
  },
  arp_spoofing: {
    summary: "Tracks IP-to-MAC bindings from ARP traffic and flags conflicting or changed bindings, especially for the gateway.",
    method: "Maintains an IP→MAC table; a second MAC for a known IP, or unsolicited replies above the threshold, raises an alert.",
    fields: [
      { key: "gateway_ip", label: "Gateway IP", type: "text", help: "Default gateway to protect." },
      { key: "gateway_mac", label: "Gateway MAC", type: "text", help: "Trusted MAC address of the gateway." },
      { key: "conflict_window_seconds", label: "Conflict window", type: "number", unit: "s", help: "Window for correlating conflicting replies." },
      { key: "gratuitous_arp_threshold", label: "Gratuitous ARP threshold", type: "number", help: "Unsolicited replies per window before alerting." },
    ],
  },
  rogue_dhcp: {
    summary: "Inspects DHCP OFFER/ACK messages and flags any server not on the authorised list.",
    method: "Compares the DHCP server identifier (option 54) and source MAC against the authorised servers list.",
    fields: [
      { key: "authorized_servers", label: "Authorised servers", type: "text", help: "Comma-separated IP addresses of legitimate DHCP servers." },
      { key: "offer_rate_threshold", label: "Offer rate threshold", type: "number", unit: "/min", help: "Offers per minute from one server before alerting." },
    ],
  },
  stp_manipulation: {
    summary: "Parses BPDUs to detect unexpected root bridge claims, topology-change floods and BPDUs on edge ports.",
    method: "Compares advertised root bridge ID and priority to the expected root; counts TC BPDUs per second.",
    fields: [
      { key: "expected_root_bridge_id", label: "Expected root bridge ID", type: "text", help: "Priority.MAC of the legitimate root bridge." },
      { key: "bpdu_rate_threshold", label: "BPDU rate threshold", type: "number", unit: "/s", help: "BPDUs per second from a non-root source before alerting." },
      { key: "bpdu_guard_ports", label: "Edge (BPDU-guard) ports", type: "text", help: "Ports that should never send BPDUs." },
    ],
  },
};
