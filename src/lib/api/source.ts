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
  SystemStatus,
  TrafficPacket,
} from "./types";

/** One interface, two implementations: the live REST client and the demo generator. */
export interface DataSource {
  kind: "demo" | "live";
  id: string;
  getStatus(): Promise<SystemStatus>;
  getMetrics(): Promise<Metrics>;
  getTraffic(): Promise<TrafficPacket[]>;
  getAlerts(): Promise<SecurityAlert[]>;
  getDevices(): Promise<Device[]>;
  getDetections(): Promise<Detections>;
  updateDetectionConfig(module: AttackType, config: ModuleConfig): Promise<void>;
  getMitigations(): Promise<Mitigation[]>;
  createMitigation(req: MitigationRequest): Promise<Mitigation>;
  removeMitigation(id: string): Promise<Mitigation | null>;
  getExperiments(): Promise<Experiment[]>;
  startExperiment(req: ExperimentStartRequest): Promise<Experiment>;
  stopExperiment(id: string): Promise<Experiment>;
  getExperimentResults(id: string): Promise<ExperimentResults>;
}
