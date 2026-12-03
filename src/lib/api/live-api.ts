import { apiRequest } from "./http";
import type { DataSource } from "./source";

/** REST client for the LayerGuard Python backend. */
export function createLiveApi(baseUrl: string): DataSource {
  const get = <T,>(path: string) => apiRequest<T>(baseUrl, path);
  const send = <T,>(method: string, path: string, body?: unknown) =>
    apiRequest<T>(baseUrl, path, body === undefined ? { method } : { method, body: JSON.stringify(body) });

  return {
    kind: "live",
    id: baseUrl,
    getStatus: () => apiRequest(baseUrl, "/api/status", {}, 4000),
    getMetrics: () => get("/api/metrics"),
    getTraffic: () => get("/api/traffic?limit=500"),
    getAlerts: () => get("/api/alerts"),
    getDevices: () => get("/api/devices"),
    getDetections: () => get("/api/detections"),
    updateDetectionConfig: (module, config) =>
      send("PUT", `/api/detections/${encodeURIComponent(module)}/config`, config),
    getMitigations: () => get("/api/mitigations"),
    createMitigation: (req) => send("POST", "/api/mitigations", req),
    removeMitigation: (id) => send("DELETE", `/api/mitigations/${encodeURIComponent(id)}`),
    getExperiments: () => get("/api/experiments"),
    startExperiment: (req) => send("POST", "/api/experiments/start", req),
    stopExperiment: (id) => send("POST", "/api/experiments/stop", { id }),
    getExperimentResults: (id) => get(`/api/experiments/${encodeURIComponent(id)}/results`),
  };
}
