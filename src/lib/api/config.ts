/** Backend location helpers. VITE_API_BASE_URL is the primary source; the Connection page can override it per browser. */

export function normalizeBaseUrl(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const trimmed = raw.trim().replace(/\/+$/, "");
  if (!/^https?:\/\//i.test(trimmed)) return null;
  return trimmed;
}

/** WebSocket URL: VITE_WS_URL if set, else derived from the API base as ws(s)://host/ws/live. */
export function deriveWsUrl(baseUrl: string | null, explicit?: string | null): string | null {
  if (explicit && /^wss?:\/\//i.test(explicit.trim())) return explicit.trim();
  if (!baseUrl) return null;
  return `${baseUrl.replace(/^http/i, "ws")}/ws/live`;
}

export function getEnvApiBaseUrl(): string | null {
  return normalizeBaseUrl(import.meta.env["VITE_API_BASE_URL"] as string | undefined);
}

export function getEnvWsUrl(): string | null {
  return (import.meta.env["VITE_WS_URL"] as string | undefined) ?? null;
}

export const API_ENDPOINTS = [
  { method: "GET", path: "/api/status", purpose: "Capture engine and interface status" },
  { method: "GET", path: "/api/metrics", purpose: "Aggregated counters and chart series" },
  { method: "GET", path: "/api/traffic", purpose: "Recent captured frames" },
  { method: "GET", path: "/api/alerts", purpose: "Security alerts with evidence" },
  { method: "GET", path: "/api/devices", purpose: "Devices seen on the LAN" },
  { method: "GET", path: "/api/detections", purpose: "State of the four detection modules" },
  { method: "GET", path: "/api/mitigations", purpose: "Mitigation records" },
  { method: "POST", path: "/api/mitigations", purpose: "Request a mitigation action" },
  { method: "DELETE", path: "/api/mitigations/{id}", purpose: "Remove a mitigation" },
  { method: "GET", path: "/api/experiments", purpose: "Experiment runs" },
  { method: "POST", path: "/api/experiments/start", purpose: "Start an experiment" },
  { method: "POST", path: "/api/experiments/stop", purpose: "Stop an experiment" },
  { method: "GET", path: "/api/experiments/{id}/results", purpose: "Results of one experiment" },
  {
    method: "PUT",
    path: "/api/detections/{module}/config",
    purpose: "Optional: update module thresholds",
  },
] as const;
