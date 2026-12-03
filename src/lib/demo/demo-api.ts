/**
 * Demo Mode data source. All values are synthetic DEMO DATA held in browser memory.
 * Mitigation requests here are never executed: they return status "not_executed".
 */
import type { DataSource } from "../api/source";
import type {
  AttackType,
  Detections,
  Device,
  Experiment,
  ExperimentResults,
  ExperimentStartRequest,
  Metrics,
  Mitigation,
  MitigationRequest,
  ModuleConfig,
  SecurityAlert,
  Severity,
  TrafficPacket,
  ArpSpoofingConfig,
  MacFloodingConfig,
  RogueDhcpConfig,
  StpConfig,
} from "../api/types";
import {
  NET,
  alertToEvent,
  buildAlerts,
  buildDevices,
  buildEvidence,
  buildExperiments,
  buildMitigations,
  buildPacket,
  int,
  iso,
  jitterMetrics,
  mulberry32,
  pick,
  profileFor,
  randomMac,
} from "./generators";

interface DemoStore {
  rng: () => number;
  createdAt: number;
  devices: Device[];
  alerts: SecurityAlert[];
  traffic: TrafficPacket[];
  lastTrafficAt: number;
  packetsCaptured: number;
  mitigations: Mitigation[];
  experiments: Experiment[];
  results: Map<string, ExperimentResults>;
  configs: {
    mac_flooding: MacFloodingConfig;
    arp_spoofing: ArpSpoofingConfig;
    rogue_dhcp: RogueDhcpConfig;
    stp_manipulation: StpConfig;
  };
  enabled: Record<AttackType, boolean>;
  mitSeq: number;
  expSeq: number;
}

let store: DemoStore | null = null;

export function getDemoStore(): DemoStore {
  if (store) return store;
  const now = Date.now();
  const rng = mulberry32(20261120);
  const devices = buildDevices(rng, now);
  const alerts = buildAlerts(rng, now);
  const { experiments, results } = buildExperiments(rng, now);
  const traffic: TrafficPacket[] = [];
  for (let i = 0; i < 400; i++) traffic.push(buildPacket(rng, now - (400 - i) * 150, devices));
  store = {
    rng,
    createdAt: now,
    devices,
    alerts,
    traffic: traffic.reverse(),
    lastTrafficAt: now,
    packetsCaptured: 1_284_310,
    mitigations: buildMitigations(alerts, now),
    experiments,
    results,
    configs: {
      mac_flooding: { window_seconds: 10, threshold_unique_macs: 500, per_port_limit: 64 },
      arp_spoofing: { gateway_ip: NET.gatewayIp, gateway_mac: NET.gatewayMac, conflict_window_seconds: 30, gratuitous_arp_threshold: 20 },
      rogue_dhcp: { authorized_servers: NET.dhcpIp, offer_rate_threshold: 5 },
      stp_manipulation: { expected_root_bridge_id: NET.rootBridge, bpdu_rate_threshold: 2, bpdu_guard_ports: "Gi0/1-24" },
    },
    enabled: { mac_flooding: true, arp_spoofing: true, rogue_dhcp: true, stp_manipulation: true },
    mitSeq: 304,
    expSeq: 100,
  };
  return store;
}

const delay = (ms = 180) => new Promise((r) => setTimeout(r, ms));

function tickTraffic(s: DemoStore) {
  const now = Date.now();
  const elapsed = now - s.lastTrafficAt;
  const count = Math.min(60, Math.floor(elapsed / 120));
  for (let i = 0; i < count; i++) {
    s.traffic.unshift(buildPacket(s.rng, s.lastTrafficAt + (i + 1) * 120, s.devices));
  }
  if (count) s.lastTrafficAt = now;
  s.packetsCaptured += Math.floor(elapsed / 1000) * int(s.rng, 780, 1150);
  if (s.traffic.length > 600) s.traffic.length = 600;
}

function refreshExperiments(s: DemoStore) {
  const now = Date.now();
  for (const e of s.experiments) {
    if (e.status !== "running") continue;
    const elapsed = (now - new Date(e.started_at).getTime()) / 1000;
    e.progress = Math.min(100, Math.round((elapsed / e.duration_seconds) * 100));
    const res = s.results.get(e.id)!;
    // Add sample events progressively during attack/mitigation phases.
    if (e.phase !== "baseline" && s.rng() < 0.6) {
      const ev = buildEvidence(s.rng, e.category);
      res.events.push({
        id: `${e.id}-E${res.events.length + 1}`,
        timestamp: iso(now),
        severity: pick(s.rng, ["critical", "high", "medium"] as Severity[]),
        summary: ev.reason,
        src_mac: ev.srcMac,
        src_ip: ev.srcIp,
        evidence: ev.evidence,
      });
    }
    e.events_captured = res.events.length;
    if (e.progress >= 100) finishExperiment(s, e, "completed");
  }
}

function finishExperiment(s: DemoStore, e: Experiment, status: "completed" | "stopped") {
  e.status = status;
  e.ended_at = iso(Date.now());
  const res = s.results.get(e.id)!;
  const metrics = jitterMetrics(s.rng, profileFor(e.category, e.phase));
  const injected = e.phase === "baseline" ? 0 : Math.max(res.events.length, int(s.rng, 8, 14));
  res.metrics = metrics;
  res.detection_summary = {
    attacks_injected: injected,
    attacks_detected: Math.min(injected, res.events.length),
    alerts_raised: res.events.length,
  };
}

function moduleStatus(enabled: boolean, recent: SecurityAlert[]) {
  if (!enabled) return "disabled" as const;
  if (recent.some((a) => a.status === "open" && (a.severity === "critical" || a.severity === "high")))
    return "triggered" as const;
  if (recent.length) return "warning" as const;
  return "normal" as const;
}

function buildDetections(s: DemoStore): Detections {
  const now = Date.now();
  const byType = (t: AttackType) => s.alerts.filter((a) => a.attack_type === t);
  const recent = (t: AttackType) => byType(t).filter((a) => now - new Date(a.timestamp).getTime() < 3 * 3600e3);
  const last = (t: AttackType) => byType(t)[0]?.timestamp ?? null;
  const ev = (t: AttackType) => byType(t).slice(0, 25).map(alertToEvent);
  const r = mulberry32(Math.floor(now / 5000));

  const macSeries = Array.from({ length: 30 }, (_, i) => {
    const spike = i >= 18 && i <= 22;
    return { timestamp: iso(now - (29 - i) * 10e3), unique_macs: spike ? int(r, 1400, 4800) : int(r, 22, 41) };
  });
  const current = macSeries[macSeries.length - 1]?.unique_macs ?? 0;

  const mappings = s.devices.slice(0, 14).map((d) => ({
    ip: d.ip!,
    macs: [d.mac],
    is_gateway: d.ip === NET.gatewayIp,
    conflict: false,
    last_seen: d.last_seen,
  }));
  if (mappings[0]) mappings[0] = { ...mappings[0], macs: [NET.gatewayMac, NET.attackerMac], conflict: true };
  if (mappings[5]) {
    const firstMac = mappings[5].macs[0] ?? NET.gatewayMac;
    mappings[5] = { ...mappings[5], macs: [firstMac, NET.attackerMac], conflict: true };
  }

  const dhcpTypes = ["DISCOVER", "OFFER", "REQUEST", "ACK"] as const;
  const dhcp = Array.from({ length: 24 }, (_, i) => {
    const t = dhcpTypes[i % 4] ?? "DISCOVER";
    const rogue = t === "OFFER" && r() < 0.4;
    return {
      timestamp: iso(now - (24 - i) * 47e3),
      type: t,
      src_mac: t === "DISCOVER" || t === "REQUEST" ? randomMac(r, "3c:52:82") : rogue ? NET.rogueDhcpMac : NET.dhcpMac,
      server_ip: t === "DISCOVER" ? null : rogue ? NET.rogueDhcpIp : NET.dhcpIp,
      authorized: t === "DISCOVER" || t === "REQUEST" ? null : !rogue,
    };
  }).reverse();

  const bpdus = Array.from({ length: 20 }, (_, i) => {
    const bad = i % 6 === 2;
    return {
      timestamp: iso(now - i * 2000 - 400),
      src_mac: bad ? NET.attackerMac : "00:1a:2b:3c:4d:10",
      root_bridge_id: bad ? NET.rogueRoot : NET.rootBridge,
      bridge_id: bad ? NET.rogueRoot : NET.rootBridge,
      port_id: bad ? "0x800c" : "0x8001",
      path_cost: bad ? 0 : 4,
      flags: bad ? "TC, Proposal" : "Agreement",
      expected: !bad,
    };
  });

  return {
    mac_flooding: {
      enabled: s.enabled.mac_flooding,
      status: moduleStatus(s.enabled.mac_flooding, recent("mac_flooding")),
      last_detection: last("mac_flooding"),
      events: ev("mac_flooding"),
      config: s.configs.mac_flooding,
      current_unique_macs: current,
      series: macSeries,
    },
    arp_spoofing: {
      enabled: s.enabled.arp_spoofing,
      status: moduleStatus(s.enabled.arp_spoofing, recent("arp_spoofing")),
      last_detection: last("arp_spoofing"),
      events: ev("arp_spoofing"),
      config: s.configs.arp_spoofing,
      mappings,
      gateway_changes: [
        { timestamp: iso(now - 52 * 60e3), previous_mac: NET.gatewayMac, new_mac: NET.attackerMac },
        { timestamp: iso(now - 47 * 60e3), previous_mac: NET.attackerMac, new_mac: NET.gatewayMac },
        { timestamp: iso(now - 12 * 60e3), previous_mac: NET.gatewayMac, new_mac: NET.attackerMac },
      ],
    },
    rogue_dhcp: {
      enabled: s.enabled.rogue_dhcp,
      status: moduleStatus(s.enabled.rogue_dhcp, recent("rogue_dhcp")),
      last_detection: last("rogue_dhcp"),
      events: ev("rogue_dhcp"),
      config: s.configs.rogue_dhcp,
      authorized_servers: [{ ip: NET.dhcpIp, mac: NET.dhcpMac, last_offer: iso(now - 95e3) }],
      unauthorized_servers: [{ ip: NET.rogueDhcpIp, mac: NET.rogueDhcpMac, first_seen: iso(now - 84 * 60e3), offers: 37 }],
      dhcp_messages: dhcp,
    },
    stp_manipulation: {
      enabled: s.enabled.stp_manipulation,
      status: moduleStatus(s.enabled.stp_manipulation, recent("stp_manipulation")),
      last_detection: last("stp_manipulation"),
      events: ev("stp_manipulation"),
      config: s.configs.stp_manipulation,
      stp_available: true,
      current_root_bridge_id: NET.rootBridge,
      bpdus,
      root_changes: [
        { timestamp: iso(now - 74 * 60e3), previous_root: NET.rootBridge, new_root: NET.rogueRoot },
        { timestamp: iso(now - 73 * 60e3), previous_root: NET.rogueRoot, new_root: NET.rootBridge },
      ],
    },
  };
}

function buildMetrics(s: DemoStore): Metrics {
  const now = Date.now();
  const r = mulberry32(Math.floor(now / 3000));
  const sev = { critical: 0, high: 0, medium: 0, low: 0, info: 0 } as Record<Severity, number>;
  s.alerts.forEach((a) => (sev[a.severity] += 1));
  const traffic_timeline = Array.from({ length: 30 }, (_, i) => {
    const spike = i >= 18 && i <= 22;
    const packets = spike ? int(r, 4200, 7800) : int(r, 650, 1150);
    return { timestamp: iso(now - (29 - i) * 60e3), packets, bytes: packets * int(r, 420, 640) };
  });
  const buckets = 12;
  const events_timeline = Array.from({ length: buckets }, (_, i) => {
    const start = now - (buckets - i) * 30 * 60e3;
    const end = start + 30 * 60e3;
    const inB = s.alerts.filter((a) => {
      const t = new Date(a.timestamp).getTime();
      return t >= start && t < end;
    });
    return {
      timestamp: iso(end),
      critical: inB.filter((a) => a.severity === "critical").length,
      high: inB.filter((a) => a.severity === "high").length,
      medium: inB.filter((a) => a.severity === "medium").length,
      low: inB.filter((a) => a.severity === "low").length,
    };
  });
  const dist = new Map<AttackType, number>();
  s.alerts.forEach((a) => dist.set(a.attack_type, (dist.get(a.attack_type) ?? 0) + 1));
  return {
    packets_captured: s.packetsCaptured,
    packets_per_second: int(r, 820, 1140),
    total_alerts: s.alerts.length,
    alerts_by_severity: sev,
    active_mitigations: s.mitigations.filter((m) => m.status === "active").length,
    detected_devices: s.devices.length,
    traffic_timeline,
    events_timeline,
    attack_distribution: Array.from(dist, ([attack_type, count]) => ({ attack_type, count })),
  };
}

export function createDemoApi(): DataSource {
  return {
    kind: "demo",
    id: "demo",
    async getStatus() {
      await delay(80);
      const s = getDemoStore();
      return {
        monitoring: false,
        interface: NET.iface,
        capture_started_at: iso(s.createdAt - 6 * 3600e3),
        uptime_seconds: Math.floor((Date.now() - s.createdAt) / 1000) + 6 * 3600,
        backend_version: "demo-generator",
        isolated_test_network: true,
        websocket_available: false,
      };
    },
    async getMetrics() {
      await delay();
      const s = getDemoStore();
      tickTraffic(s);
      return buildMetrics(s);
    },
    async getTraffic() {
      await delay();
      const s = getDemoStore();
      tickTraffic(s);
      return [...s.traffic];
    },
    async getAlerts() {
      await delay();
      return [...getDemoStore().alerts];
    },
    async getDevices() {
      await delay();
      return [...getDemoStore().devices];
    },
    async getDetections() {
      await delay();
      return buildDetections(getDemoStore());
    },
    async updateDetectionConfig(module, config: ModuleConfig) {
      await delay();
      const s = getDemoStore();
      (s.configs as Record<AttackType, ModuleConfig>)[module] = config;
    },
    async getMitigations() {
      await delay();
      return getDemoStore().mitigations.map((m) => ({ ...m, history: [...m.history] }));
    },
    async createMitigation(req: MitigationRequest) {
      await delay(300);
      const s = getDemoStore();
      const now = iso(Date.now());
      const m: Mitigation = {
        id: `MIT-${s.mitSeq++}`,
        alert_id: req.alert_id ?? null,
        target_ip: req.target_ip ?? null,
        target_mac: req.target_mac,
        attack_type: req.attack_type,
        evidence: req.evidence ?? "",
        action: req.action,
        status: "not_executed",
        requested_at: now,
        confirmed_at: null,
        result: "unconfirmed",
        result_message: "Demo Mode: no mitigation was performed. Connect the backend in Live Mode for a confirmed result.",
        executed_by_backend: false,
        history: [
          { timestamp: now, event: "requested", message: "Mitigation requested (Demo Mode)" },
          { timestamp: now, event: "not_executed", message: "No backend connected — action was not executed" },
        ],
      };
      s.mitigations.unshift(m);
      return m;
    },
    async removeMitigation(id) {
      await delay(300);
      const s = getDemoStore();
      const m = s.mitigations.find((x) => x.id === id);
      if (!m) return null;
      const now = iso(Date.now());
      m.history.push({ timestamp: now, event: "remove_requested", message: "Removal requested (Demo Mode) — not executed on any device" });
      return { ...m };
    },
    async getExperiments() {
      await delay();
      const s = getDemoStore();
      refreshExperiments(s);
      return s.experiments.map((e) => ({ ...e }));
    },
    async startExperiment(req: ExperimentStartRequest) {
      await delay(250);
      const s = getDemoStore();
      if (s.experiments.some((e) => e.status === "running")) throw new Error("An experiment is already running");
      const id = `EXP-${s.expSeq++}`;
      const exp: Experiment = {
        id,
        name: req.name,
        category: req.category,
        phase: req.phase,
        status: "running",
        started_at: iso(Date.now()),
        ended_at: null,
        duration_seconds: req.duration_seconds,
        progress: 0,
        events_captured: 0,
        isolated_network_confirmed: true,
        notes: `${req.notes ?? ""} (DEMO simulation)`.trim(),
      };
      s.experiments.unshift(exp);
      s.results.set(id, {
        experiment: exp,
        metrics: null,
        events: [],
        detection_summary: { attacks_injected: 0, attacks_detected: 0, alerts_raised: 0 },
        mitigation_summary: { mitigations_requested: 0, mitigations_confirmed: 0, mitigations_failed: 0 },
      });
      return { ...exp };
    },
    async stopExperiment(id) {
      await delay(200);
      const s = getDemoStore();
      const e = s.experiments.find((x) => x.id === id);
      if (!e) throw new Error("Experiment not found");
      if (e.status === "running") finishExperiment(s, e, "stopped");
      return { ...e };
    },
    async getExperimentResults(id) {
      await delay();
      const s = getDemoStore();
      refreshExperiments(s);
      const r = s.results.get(id);
      if (!r) throw new Error("Experiment not found");
      return { ...r, experiment: { ...r.experiment }, events: [...r.events] };
    },
  };
}
