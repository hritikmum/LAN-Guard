/**
 * Data contracts shared by the Python backend (Live Mode) and the demo generator (Demo Mode).
 * Field names are snake_case to match the backend JSON exactly.
 */

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

export type AttackType = "mac_flooding" | "arp_spoofing" | "rogue_dhcp" | "stp_manipulation";
export const ATTACK_TYPES: AttackType[] = [
  "mac_flooding",
  "arp_spoofing",
  "rogue_dhcp",
  "stp_manipulation",
];

export type AlertStatus = "open" | "acknowledged" | "mitigated" | "resolved" | "false_positive";

export interface SystemStatus {
  monitoring: boolean;
  interface: string | null;
  capture_started_at: string | null;
  uptime_seconds: number;
  backend_version: string;
  isolated_test_network: boolean;
  websocket_available?: boolean;
}

export interface TrafficTimelinePoint {
  timestamp: string;
  packets: number;
  bytes: number;
}

export interface EventsTimelinePoint {
  timestamp: string;
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export interface Metrics {
  packets_captured: number;
  packets_per_second: number;
  total_alerts: number;
  alerts_by_severity: Record<Severity, number>;
  active_mitigations: number;
  detected_devices: number;
  traffic_timeline: TrafficTimelinePoint[];
  events_timeline: EventsTimelinePoint[];
  attack_distribution: { attack_type: AttackType; count: number }[];
}

export type Classification = "normal" | "suspicious" | "malicious";

export interface TrafficPacket {
  id: string;
  timestamp: string;
  src_mac: string;
  dst_mac: string;
  src_ip: string | null;
  dst_ip: string | null;
  protocol: string;
  size: number;
  vlan: number | null;
  classification: Classification;
}

export interface EvidenceItem {
  label: string;
  value: string;
}

export interface SecurityAlert {
  id: string;
  timestamp: string;
  attack_type: AttackType;
  src_ip: string | null;
  src_mac: string;
  severity: Severity;
  reason: string;
  status: AlertStatus;
  evidence: EvidenceItem[];
  raw?: Record<string, unknown>;
}

export interface Device {
  mac: string;
  ip: string | null;
  vendor: string | null;
  vlan: number | null;
  first_seen: string;
  last_seen: string;
  packets: number;
  flagged: boolean;
}

export type ModuleStatus = "normal" | "warning" | "triggered" | "disabled";

export interface DetectionEvent {
  id: string;
  timestamp: string;
  severity: Severity;
  summary: string;
  src_mac: string;
  src_ip: string | null;
  evidence: EvidenceItem[];
}

interface ModuleBase {
  enabled: boolean;
  status: ModuleStatus;
  last_detection: string | null;
  events: DetectionEvent[];
}

export interface MacFloodingConfig {
  window_seconds: number;
  threshold_unique_macs: number;
  per_port_limit: number;
}
export interface MacFloodingModule extends ModuleBase {
  config: MacFloodingConfig;
  current_unique_macs: number;
  series: { timestamp: string; unique_macs: number }[];
}

export interface ArpSpoofingConfig {
  gateway_ip: string;
  gateway_mac: string;
  conflict_window_seconds: number;
  gratuitous_arp_threshold: number;
}
export interface ArpMapping {
  ip: string;
  macs: string[];
  is_gateway: boolean;
  conflict: boolean;
  last_seen: string;
}
export interface ArpSpoofingModule extends ModuleBase {
  config: ArpSpoofingConfig;
  mappings: ArpMapping[];
  gateway_changes: { timestamp: string; previous_mac: string; new_mac: string }[];
}

export interface RogueDhcpConfig {
  authorized_servers: string;
  offer_rate_threshold: number;
}
export type DhcpMessageType = "DISCOVER" | "OFFER" | "REQUEST" | "ACK" | "NAK";
export interface RogueDhcpModule extends ModuleBase {
  config: RogueDhcpConfig;
  authorized_servers: { ip: string; mac: string; last_offer: string | null }[];
  unauthorized_servers: { ip: string; mac: string; first_seen: string; offers: number }[];
  dhcp_messages: {
    timestamp: string;
    type: DhcpMessageType;
    src_mac: string;
    server_ip: string | null;
    authorized: boolean | null;
  }[];
}

export interface StpConfig {
  expected_root_bridge_id: string;
  bpdu_rate_threshold: number;
  bpdu_guard_ports: string;
}
export interface BpduRecord {
  timestamp: string;
  src_mac: string;
  root_bridge_id: string;
  bridge_id: string;
  port_id: string;
  path_cost: number;
  flags: string;
  expected: boolean;
}
export interface StpModule extends ModuleBase {
  config: StpConfig;
  /** False when the capture interface does not see any BPDUs (e.g. no managed switch). */
  stp_available: boolean;
  current_root_bridge_id: string | null;
  bpdus: BpduRecord[];
  root_changes: { timestamp: string; previous_root: string; new_root: string }[];
}

export interface Detections {
  mac_flooding: MacFloodingModule;
  arp_spoofing: ArpSpoofingModule;
  rogue_dhcp: RogueDhcpModule;
  stp_manipulation: StpModule;
}

export type ModuleConfig = MacFloodingConfig | ArpSpoofingConfig | RogueDhcpConfig | StpConfig;

export type MitigationAction =
  | "block_mac"
  | "block_ip"
  | "shutdown_port"
  | "static_arp"
  | "block_dhcp_server"
  | "enable_bpdu_guard";

export type MitigationStatus =
  | "pending"
  | "active"
  | "failed"
  | "removing"
  | "removed"
  | "not_executed";

export interface MitigationHistoryEntry {
  timestamp: string;
  event: string;
  message: string;
}

export interface Mitigation {
  id: string;
  alert_id: string | null;
  target_ip: string | null;
  target_mac: string;
  attack_type: AttackType;
  evidence: string;
  action: MitigationAction;
  status: MitigationStatus;
  requested_at: string;
  confirmed_at: string | null;
  result: "success" | "failure" | "unconfirmed";
  result_message: string;
  /** True only when the Python backend reports it actually ran the action. */
  executed_by_backend: boolean;
  history: MitigationHistoryEntry[];
}

export interface MitigationRequest {
  alert_id?: string | null;
  target_ip?: string | null;
  target_mac: string;
  attack_type: AttackType;
  action: MitigationAction;
  evidence?: string;
}

export type ExperimentPhase = "baseline" | "attack" | "mitigation";
export const EXPERIMENT_PHASES: ExperimentPhase[] = ["baseline", "attack", "mitigation"];
export type ExperimentStatus = "running" | "completed" | "stopped" | "failed";

export interface Experiment {
  id: string;
  name: string;
  category: AttackType;
  phase: ExperimentPhase;
  status: ExperimentStatus;
  started_at: string;
  ended_at: string | null;
  duration_seconds: number;
  progress: number;
  events_captured: number;
  isolated_network_confirmed: boolean;
  notes?: string;
}

export interface ExperimentStartRequest {
  name: string;
  category: AttackType;
  phase: ExperimentPhase;
  duration_seconds: number;
  isolated_network_confirmed: true;
  notes?: string;
}

export interface PerformanceMetrics {
  detection_time_ms: number | null;
  rtt_ms: number;
  packet_loss_pct: number;
  connectivity_pct: number;
  detection_rate_pct: number | null;
  false_positives: number;
  mitigation_response_ms: number | null;
}

export interface ExperimentResults {
  experiment: Experiment;
  metrics: PerformanceMetrics | null;
  events: DetectionEvent[];
  detection_summary: { attacks_injected: number; attacks_detected: number; alerts_raised: number };
  mitigation_summary: {
    mitigations_requested: number;
    mitigations_confirmed: number;
    mitigations_failed: number;
  };
}
