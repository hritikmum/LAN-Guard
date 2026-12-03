import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import type { DataSource } from "@/lib/api/source";
import type { AttackType, ExperimentStartRequest, MitigationRequest, ModuleConfig } from "@/lib/api/types";
import { useMode } from "@/lib/mode-context";

/**
 * Mode-aware query. In Live Mode, queries run only while the backend is online —
 * nothing is shown as live data when the backend is offline.
 */
function useLgQuery<T>(name: string, fn: (s: DataSource) => Promise<T>, pollMs: number, extraKey: unknown[] = []) {
  const { mode, source, connection, hydrated, wsState } = useMode();
  const blocked = mode === "live" && connection !== "online";
  const interval = mode === "live" && wsState === "open" ? Math.max(pollMs * 4, 15000) : pollMs;
  return useQuery({
    queryKey: ["lg", mode, source.id, name, ...extraKey],
    queryFn: () => fn(source),
    enabled: hydrated && !blocked,
    refetchInterval: blocked ? false : interval,
    retry: mode === "live" ? 1 : 0,
  });
}

export const useMetrics = () => useLgQuery("metrics", (s) => s.getMetrics(), 4000);
export const useTraffic = (paused = false) =>
  useLgQuery("traffic", (s) => s.getTraffic(), paused ? 3_600_000 : 2500);
export const useAlerts = () => useLgQuery("alerts", (s) => s.getAlerts(), 6000);
export const useDevices = () => useLgQuery("devices", (s) => s.getDevices(), 15000);
export const useDetections = () => useLgQuery("detections", (s) => s.getDetections(), 5000);
export const useMitigations = () => useLgQuery("mitigations", (s) => s.getMitigations(), 3000);
export const useExperiments = () => useLgQuery("experiments", (s) => s.getExperiments(), 2500);
export const useExperimentResults = (id: string | null, poll = false) => {
  const { mode, source, connection, hydrated } = useMode();
  const blocked = mode === "live" && connection !== "online";
  return useQuery({
    queryKey: ["lg", mode, source.id, "experiment-results", id],
    queryFn: () => source.getExperimentResults(id!),
    enabled: hydrated && !blocked && !!id,
    refetchInterval: poll && !blocked ? 2500 : false,
    retry: mode === "live" ? 1 : 0,
  });
};

function useInvalidate() {
  const qc = useQueryClient();
  const { mode, source } = useMode();
  return (...names: string[]) =>
    Promise.all(names.map((n) => qc.invalidateQueries({ queryKey: ["lg", mode, source.id, n] })));
}

export function useCreateMitigation() {
  const { source } = useMode();
  const invalidate = useInvalidate();
  return useMutation({
    mutationFn: (req: MitigationRequest) => source.createMitigation(req),
    onSettled: () => invalidate("mitigations", "metrics", "alerts"),
  });
}

export function useRemoveMitigation() {
  const { source } = useMode();
  const invalidate = useInvalidate();
  return useMutation({
    mutationFn: (id: string) => source.removeMitigation(id),
    onSettled: () => invalidate("mitigations", "metrics"),
  });
}

export function useStartExperiment() {
  const { source } = useMode();
  const invalidate = useInvalidate();
  return useMutation({
    mutationFn: (req: ExperimentStartRequest) => source.startExperiment(req),
    onSettled: () => invalidate("experiments"),
  });
}

export function useStopExperiment() {
  const { source } = useMode();
  const invalidate = useInvalidate();
  return useMutation({
    mutationFn: (id: string) => source.stopExperiment(id),
    onSettled: () => invalidate("experiments", "experiment-results"),
  });
}

export function useUpdateDetectionConfig() {
  const { source } = useMode();
  const invalidate = useInvalidate();
  return useMutation({
    mutationFn: ({ module, config }: { module: AttackType; config: ModuleConfig }) =>
      source.updateDetectionConfig(module, config),
    onSettled: () => invalidate("detections"),
  });
}
