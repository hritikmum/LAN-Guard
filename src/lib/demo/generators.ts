/**
 * DEMO DATA generator. Everything produced here is synthetic sample data used only in Demo Mode
 * so the interface can be previewed without the Python backend. It never represents real capture.
 */
import type {
  AttackType,
  Classification,
  DetectionEvent,
  Device,
  EvidenceItem,
  Experiment,
  ExperimentPhase,
  ExperimentResults,
  Mitigation,
  PerformanceMetrics,
  SecurityAlert,
  Severity,
  TrafficPacket,
} from "../api/types";

export function mulberry32(seed: number) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export type Rng = () => number;
export const pick = <T,>(rng: Rng, arr: readonly T[]): T => arr[Math.floor(rng() * arr.length)]!;
export const int = (rng: Rng, min: number, max: number) => Math.floor(rng() * (max - min + 1)) + min;

const hex2 = (n: number) => n.toString(16).padStart(2, "0");
export function randomMac(rng: Rng, oui = "08:00:27"): string {
  return `${oui}:${hex2(int(rng, 0, 255))}:${hex2(int(rng, 0, 255))}:${hex2(int(rng, 0, 255))}`;
}

export const NET = {
  subnet: "10.20.30.0/24",
  gatewayIp: "10.20.30.1",
  gatewayMac: "00:1a:2b:3c:4d:01",
  dhcpIp: "10.20.30.2",
  dhcpMac: "00:1a:2b:3c:4d:02",
  attackerIp: "10.20.30.66",
  attackerMac: "08:00:27:ab:cd:66",
  rogueDhcpIp: "10.20.30.250",
  rogueDhcpMac: "08:00:27:de:ad:99",
  rootBridge: "8000.00:1a:2b:3c:4d:10",
  rogueRoot: "0000.08:00:27:ab:cd:66",
  iface: "enp0s8 (isolated lab VLAN 30)",
};

const VENDORS = ["Cisco Systems", "Dell Inc.", "HP Inc.", "Intel Corp.", "PCS Systemtechnik (VirtualBox)", "Raspberry Pi Ltd", "Lenovo"];

export function buildDevices(rng: Rng, now: number): Device[] {
  const devices: Device[] = [
    { mac: NET.gatewayMac, ip: NET.gatewayIp, vendor: "Cisco Systems", vlan: 30, first_seen: iso(now - 6 * 3600e3), last_seen: iso(now - 2e3), packets: 48210, flagged: false },
    { mac: NET.dhcpMac, ip: NET.dhcpIp, vendor: "Dell Inc.", vlan: 30, first_seen: iso(now - 6 * 3600e3), last_seen: iso(now - 9e3), packets: 3120, flagged: false },
    { mac: NET.attackerMac, ip: NET.attackerIp, vendor: "PCS Systemtechnik (VirtualBox)", vlan: 30, first_seen: iso(now - 2.5 * 3600e3), last_seen: iso(now - 4e3), packets: 91822, flagged: true },
    { mac: NET.rogueDhcpMac, ip: NET.rogueDhcpIp, vendor: "PCS Systemtechnik (VirtualBox)", vlan: 30, first_seen: iso(now - 1.4 * 3600e3), last_seen: iso(now - 600e3), packets: 412, flagged: true },
  ];
  for (let i = 0; i < 20; i++) {
    devices.push({
      mac: randomMac(rng, pick(rng, ["3c:52:82", "b8:27:eb", "00:50:56", "f4:8e:38", "a4:bb:6d"])),
      ip: `10.20.30.${10 + i}`,
      vendor: pick(rng, VENDORS),
      vlan: 30,
      first_seen: iso(now - int(rng, 2, 6) * 3600e3),
      last_seen: iso(now - int(rng, 1, 400) * 1e3),
      packets: int(rng, 300, 22000),
      flagged: false,
    });
  }
  return devices;
}

export const iso = (ms: number) => new Date(ms).toISOString();

const PROTOCOLS: { p: string; w: number }[] = [
  { p: "TCP", w: 38 },
  { p: "UDP", w: 18 },
  { p: "ARP", w: 14 },
  { p: "DNS", w: 10 },
  { p: "ICMP", w: 7 },
  { p: "DHCP", w: 4 },
  { p: "STP", w: 5 },
  { p: "LLDP", w: 2 },
  { p: "TLS", w: 2 },
];

function weightedProtocol(rng: Rng) {
  const total = PROTOCOLS.reduce((s, x) => s + x.w, 0);
  let r = rng() * total;
  for (const x of PROTOCOLS) {
    r -= x.w;
    if (r <= 0) return x.p;
  }
  return "TCP";
}

let packetSeq = 0;
export function buildPacket(rng: Rng, ts: number, devices: Device[]): TrafficPacket {
  const proto = weightedProtocol(rng);
  const src = pick(rng, devices);
  const dst = pick(rng, devices);
  let classification: Classification = "normal";
  let srcMac = src.mac;
  let srcIp = src.ip;
  let dstMac = dst.mac;
  let dstIp: string | null = dst.ip;
  const roll = rng();
  if (roll < 0.05) {
    classification = "malicious";
    srcMac = proto === "ARP" ? NET.attackerMac : randomMac(rng);
    srcIp = proto === "ARP" ? NET.gatewayIp : srcIp;
  } else if (roll < 0.1) {
    classification = "suspicious";
    srcMac = NET.attackerMac;
    srcIp = NET.attackerIp;
  }
  if (proto === "STP" || proto === "LLDP") {
    srcIp = null;
    dstIp = null;
    dstMac = proto === "STP" ? "01:80:c2:00:00:00" : "01:80:c2:00:00:0e";
  }
  if (proto === "ARP") {
    dstIp = pick(rng, [NET.gatewayIp, dst.ip ?? NET.gatewayIp]);
    if (rng() < 0.5) dstMac = "ff:ff:ff:ff:ff:ff";
  }
  if (proto === "DHCP") {
    dstMac = "ff:ff:ff:ff:ff:ff";
    dstIp = "255.255.255.255";
  }
  const sizes: Record<string, [number, number]> = {
    TCP: [60, 1514], UDP: [60, 1200], ARP: [42, 60], DNS: [74, 300], ICMP: [74, 98],
    DHCP: [342, 590], STP: [60, 64], LLDP: [110, 220], TLS: [120, 1514],
  };
  const [lo, hi] = sizes[proto] ?? [60, 1514];
  packetSeq += 1;
  return {
    id: `pkt-${ts}-${packetSeq}`,
    timestamp: iso(ts),
    src_mac: srcMac,
    dst_mac: dstMac,
    src_ip: srcIp,
    dst_ip: dstIp,
    protocol: proto,
    size: int(rng, lo, hi),
    vlan: rng() < 0.92 ? 30 : null,
    classification,
  };
}

const SEVERITY_BY_ATTACK: Record<AttackType, Severity[]> = {
  mac_flooding: ["critical", "high", "high", "medium"],
  arp_spoofing: ["critical", "critical", "high", "medium"],
  rogue_dhcp: ["high", "high", "critical", "medium"],
  stp_manipulation: ["high", "medium", "medium", "low"],
};

export function buildEvidence(rng: Rng, type: AttackType): { reason: string; evidence: EvidenceItem[]; srcMac: string; srcIp: string | null } {
  switch (type) {
    case "mac_flooding": {
      const count = int(rng, 1400, 9200);
      return {
        reason: `${count.toLocaleString()} unique source MACs in 10 s window (threshold 500)`,
        srcMac: randomMac(rng),
        srcIp: null,
        evidence: [
          { label: "Window", value: "10 s" },
          { label: "Unique source MACs", value: count.toLocaleString() },
          { label: "Threshold", value: "500" },
          { label: "Ingress port", value: "Gi0/12" },
          { label: "Random-OUI ratio", value: `${int(rng, 91, 99)}%` },
          { label: "Tool signature", value: "macof-like (random src/dst MAC, TCP SYN)" },
        ],
      };
    }
    case "arp_spoofing":
      return {
        reason: `IP ${NET.gatewayIp} claimed by ${NET.attackerMac}; expected ${NET.gatewayMac}`,
        srcMac: NET.attackerMac,
        srcIp: NET.attackerIp,
        evidence: [
          { label: "Target IP", value: `${NET.gatewayIp} (gateway)` },
          { label: "Known MAC", value: NET.gatewayMac },
          { label: "Claimed MAC", value: NET.attackerMac },
          { label: "Unsolicited ARP replies", value: `${int(rng, 40, 320)} in 30 s` },
          { label: "Gratuitous ARP", value: "yes" },
        ],
      };
    case "rogue_dhcp":
      return {
        reason: `DHCPOFFER from unauthorized server ${NET.rogueDhcpIp}`,
        srcMac: NET.rogueDhcpMac,
        srcIp: NET.rogueDhcpIp,
        evidence: [
          { label: "Server identifier", value: NET.rogueDhcpIp },
          { label: "Server MAC", value: NET.rogueDhcpMac },
          { label: "Authorized servers", value: NET.dhcpIp },
          { label: "Offered router (opt 3)", value: NET.attackerIp },
          { label: "Offered DNS (opt 6)", value: NET.attackerIp },
          { label: "Offers observed", value: String(int(rng, 3, 40)) },
        ],
      };
    case "stp_manipulation":
      return {
        reason: `Superior BPDU advertising root ${NET.rogueRoot}`,
        srcMac: NET.attackerMac,
        srcIp: null,
        evidence: [
          { label: "Expected root", value: NET.rootBridge },
          { label: "Advertised root", value: NET.rogueRoot },
          { label: "Bridge priority", value: "0" },
          { label: "Port", value: "Gi0/12" },
          { label: "BPDU rate", value: `${int(rng, 4, 30)}/s` },
          { label: "TC flag", value: "set" },
        ],
      };
  }
}

export function buildAlerts(rng: Rng, now: number): SecurityAlert[] {
  const types: AttackType[] = ["mac_flooding", "arp_spoofing", "arp_spoofing", "rogue_dhcp", "stp_manipulation", "mac_flooding", "arp_spoofing"];
  const statuses = ["open", "open", "acknowledged", "mitigated", "resolved", "false_positive"] as const;
  const out: SecurityAlert[] = [];
  for (let i = 0; i < 46; i++) {
    const type = pick(rng, types);
    const ev = buildEvidence(rng, type);
    const ts = now - Math.floor(rng() * 6 * 3600e3);
    out.push({
      id: `EVT-${(10420 + i).toString()}`,
      timestamp: iso(ts),
      attack_type: type,
      src_ip: ev.srcIp,
      src_mac: ev.srcMac,
      severity: pick(rng, SEVERITY_BY_ATTACK[type]),
      reason: ev.reason,
      status: i < 6 ? "open" : pick(rng, statuses),
      evidence: ev.evidence,
      raw: { detector: `${type}_detector`, interface: "enp0s8", sample: true },
    });
  }
  return out.sort((a, b) => b.timestamp.localeCompare(a.timestamp));
}

export function alertToEvent(a: SecurityAlert): DetectionEvent {
  return { id: a.id, timestamp: a.timestamp, severity: a.severity, summary: a.reason, src_mac: a.src_mac, src_ip: a.src_ip, evidence: a.evidence };
}

export function buildMitigations(alerts: SecurityAlert[], now: number): Mitigation[] {
  const pickAlert = (t: AttackType) => alerts.find((a) => a.attack_type === t)!;
  const a1 = pickAlert("arp_spoofing");
  const a2 = pickAlert("rogue_dhcp");
  const a3 = pickAlert("mac_flooding");
  const t = (min: number) => iso(now - min * 60e3);
  return [
    {
      id: "MIT-301", alert_id: a1.id, target_ip: a1.src_ip, target_mac: a1.src_mac, attack_type: "arp_spoofing",
      evidence: a1.reason, action: "static_arp", status: "active", requested_at: t(48), confirmed_at: t(47.9),
      result: "success", result_message: "Sample record: backend reported static ARP entry installed (arp -s).", executed_by_backend: true,
      history: [
        { timestamp: t(48), event: "requested", message: "Mitigation requested by analyst" },
        { timestamp: t(47.9), event: "confirmed", message: "Backend confirmed: static ARP entry for 10.20.30.1 installed" },
      ],
    },
    {
      id: "MIT-302", alert_id: a2.id, target_ip: a2.src_ip, target_mac: a2.src_mac, attack_type: "rogue_dhcp",
      evidence: a2.reason, action: "block_dhcp_server", status: "failed", requested_at: t(31), confirmed_at: t(30.8),
      result: "failure", result_message: "Sample record: backend reported ebtables rule insertion failed (permission denied).", executed_by_backend: true,
      history: [
        { timestamp: t(31), event: "requested", message: "Mitigation requested by analyst" },
        { timestamp: t(30.8), event: "failed", message: "Backend error: ebtables: permission denied (run as root)" },
      ],
    },
    {
      id: "MIT-303", alert_id: a3.id, target_ip: null, target_mac: a3.src_mac, attack_type: "mac_flooding",
      evidence: a3.reason, action: "shutdown_port", status: "pending", requested_at: t(2), confirmed_at: null,
      result: "unconfirmed", result_message: "Sample record: waiting for backend confirmation.", executed_by_backend: true,
      history: [{ timestamp: t(2), event: "requested", message: "Mitigation requested by analyst" }],
    },
  ];
}

/** Representative metric profiles for the sample experiments (DEMO DATA). */
const PROFILE: Record<AttackType, Record<ExperimentPhase, PerformanceMetrics>> = {
  mac_flooding: {
    baseline: { detection_time_ms: null, rtt_ms: 1.4, packet_loss_pct: 0.1, connectivity_pct: 100, detection_rate_pct: null, false_positives: 0, mitigation_response_ms: null },
    attack: { detection_time_ms: 1850, rtt_ms: 9.8, packet_loss_pct: 14.2, connectivity_pct: 81, detection_rate_pct: 96, false_positives: 1, mitigation_response_ms: null },
    mitigation: { detection_time_ms: 1720, rtt_ms: 1.9, packet_loss_pct: 0.6, connectivity_pct: 99, detection_rate_pct: 97, false_positives: 1, mitigation_response_ms: 410 },
  },
  arp_spoofing: {
    baseline: { detection_time_ms: null, rtt_ms: 1.3, packet_loss_pct: 0, connectivity_pct: 100, detection_rate_pct: null, false_positives: 0, mitigation_response_ms: null },
    attack: { detection_time_ms: 620, rtt_ms: 4.6, packet_loss_pct: 3.1, connectivity_pct: 92, detection_rate_pct: 100, false_positives: 0, mitigation_response_ms: null },
    mitigation: { detection_time_ms: 580, rtt_ms: 1.5, packet_loss_pct: 0.2, connectivity_pct: 100, detection_rate_pct: 100, false_positives: 0, mitigation_response_ms: 260 },
  },
  rogue_dhcp: {
    baseline: { detection_time_ms: null, rtt_ms: 1.3, packet_loss_pct: 0, connectivity_pct: 100, detection_rate_pct: null, false_positives: 0, mitigation_response_ms: null },
    attack: { detection_time_ms: 340, rtt_ms: 2.2, packet_loss_pct: 1.4, connectivity_pct: 74, detection_rate_pct: 100, false_positives: 0, mitigation_response_ms: null },
    mitigation: { detection_time_ms: 310, rtt_ms: 1.4, packet_loss_pct: 0.1, connectivity_pct: 98, detection_rate_pct: 100, false_positives: 0, mitigation_response_ms: 330 },
  },
  stp_manipulation: {
    baseline: { detection_time_ms: null, rtt_ms: 1.4, packet_loss_pct: 0, connectivity_pct: 100, detection_rate_pct: null, false_positives: 0, mitigation_response_ms: null },
    attack: { detection_time_ms: 2400, rtt_ms: 6.9, packet_loss_pct: 8.7, connectivity_pct: 85, detection_rate_pct: 90, false_positives: 2, mitigation_response_ms: null },
    mitigation: { detection_time_ms: 2210, rtt_ms: 1.7, packet_loss_pct: 0.4, connectivity_pct: 99, detection_rate_pct: 92, false_positives: 1, mitigation_response_ms: 780 },
  },
};

export function jitterMetrics(rng: Rng, m: PerformanceMetrics): PerformanceMetrics {
  const j = (v: number | null, pct = 0.12) => (v === null ? null : Math.max(0, +(v * (1 + (rng() - 0.5) * 2 * pct)).toFixed(2)));
  return {
    detection_time_ms: j(m.detection_time_ms),
    rtt_ms: j(m.rtt_ms)!,
    packet_loss_pct: j(m.packet_loss_pct, 0.2)!,
    connectivity_pct: Math.min(100, j(m.connectivity_pct, 0.02)!),
    detection_rate_pct: m.detection_rate_pct === null ? null : Math.min(100, j(m.detection_rate_pct, 0.03)!),
    false_positives: m.false_positives,
    mitigation_response_ms: j(m.mitigation_response_ms),
  };
}

export function buildExperiments(rng: Rng, now: number): { experiments: Experiment[]; results: Map<string, ExperimentResults> } {
  const experiments: Experiment[] = [];
  const results = new Map<string, ExperimentResults>();
  let n = 1;
  const cats: AttackType[] = ["mac_flooding", "arp_spoofing", "rogue_dhcp", "stp_manipulation"];
  const phases: ExperimentPhase[] = ["baseline", "attack", "mitigation"];
  for (let run = 0; run < 2; run++) {
    for (const category of cats) {
      for (const phase of phases) {
        const start = now - (3 - run) * 24 * 3600e3 + n * 18 * 60e3;
        const duration = phase === "baseline" ? 120 : 180;
        const id = `EXP-${String(n).padStart(3, "0")}`;
        const exp: Experiment = {
          id,
          name: `${category.replace("_", " ")} · ${phase} · run ${run + 1}`,
          category,
          phase,
          status: "completed",
          started_at: iso(start),
          ended_at: iso(start + duration * 1000),
          duration_seconds: duration,
          progress: 100,
          events_captured: 0,
          isolated_network_confirmed: true,
          notes: "Sample experiment (DEMO DATA)",
        };
        const metrics = jitterMetrics(rng, PROFILE[category][phase]);
        const injected = phase === "baseline" ? 0 : int(rng, 20, 30);
        const detected = metrics.detection_rate_pct === null ? 0 : Math.round((injected * metrics.detection_rate_pct) / 100);
        const events: DetectionEvent[] = [];
        for (let k = 0; k < detected + metrics.false_positives; k++) {
          const ev = buildEvidence(rng, category);
          events.push({
            id: `${id}-E${k + 1}`,
            timestamp: iso(start + int(rng, 5, duration - 5) * 1000),
            severity: pick(rng, SEVERITY_BY_ATTACK[category]),
            summary: ev.reason,
            src_mac: ev.srcMac,
            src_ip: ev.srcIp,
            evidence: ev.evidence,
          });
        }
        events.sort((a, b) => a.timestamp.localeCompare(b.timestamp));
        exp.events_captured = events.length;
        experiments.push(exp);
        const mitReq = phase === "mitigation" ? int(rng, 2, 4) : 0;
        const mitFail = phase === "mitigation" && rng() < 0.25 ? 1 : 0;
        results.set(id, {
          experiment: exp,
          metrics,
          events,
          detection_summary: { attacks_injected: injected, attacks_detected: detected, alerts_raised: events.length },
          mitigation_summary: { mitigations_requested: mitReq, mitigations_confirmed: mitReq - mitFail, mitigations_failed: mitFail },
        });
        n++;
      }
    }
  }
  return { experiments: experiments.reverse(), results };
}

export function profileFor(category: AttackType, phase: ExperimentPhase) {
  return PROFILE[category][phase];
}
