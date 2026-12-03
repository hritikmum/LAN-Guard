import { useQuery, useQueryClient } from "@tanstack/react-query";
import { createContext, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";

import { deriveWsUrl, getEnvApiBaseUrl, getEnvWsUrl, normalizeBaseUrl } from "./api/config";
import { createLiveApi } from "./api/live-api";
import type { DataSource } from "./api/source";
import type { SystemStatus } from "./api/types";
import { createDemoApi } from "./demo/demo-api";

export type AppMode = "demo" | "live";
export type Connection = "demo" | "not_configured" | "connecting" | "online" | "offline";
export type WsState = "disabled" | "connecting" | "open" | "closed";

interface ModeContextValue {
  hydrated: boolean;
  mode: AppMode;
  setMode: (m: AppMode) => void;
  apiBaseUrl: string | null;
  envApiBaseUrl: string | null;
  apiBaseOverride: string | null;
  setApiBaseOverride: (url: string | null) => void;
  wsUrl: string | null;
  source: DataSource;
  connection: Connection;
  status: SystemStatus | null;
  statusError: string | null;
  lastChecked: number | null;
  wsState: WsState;
  recheck: () => void;
}

const ModeContext = createContext<ModeContextValue | null>(null);

const MODE_KEY = "layerguard.mode";
const BASE_KEY = "layerguard.apiBaseOverride";
const demoSource = createDemoApi();

export function ModeProvider({ children }: { children: ReactNode }) {
  const queryClient = useQueryClient();
  const [hydrated, setHydrated] = useState(false);
  const [mode, setModeState] = useState<AppMode>("demo");
  const [apiBaseOverride, setOverrideState] = useState<string | null>(null);
  const [wsState, setWsState] = useState<WsState>("disabled");

  useEffect(() => {
    const m = window.localStorage.getItem(MODE_KEY);
    if (m === "live" || m === "demo") setModeState(m);
    setOverrideState(normalizeBaseUrl(window.localStorage.getItem(BASE_KEY)));
    setHydrated(true);
  }, []);

  const setMode = (m: AppMode) => {
    setModeState(m);
    window.localStorage.setItem(MODE_KEY, m);
  };
  const setApiBaseOverride = (url: string | null) => {
    const n = normalizeBaseUrl(url);
    setOverrideState(n);
    if (n) window.localStorage.setItem(BASE_KEY, n);
    else window.localStorage.removeItem(BASE_KEY);
  };

  const envApiBaseUrl = getEnvApiBaseUrl();
  const apiBaseUrl = apiBaseOverride ?? envApiBaseUrl;
  const wsUrl = deriveWsUrl(apiBaseUrl, getEnvWsUrl());

  const source = useMemo<DataSource>(() => {
    if (mode === "live" && apiBaseUrl) return createLiveApi(apiBaseUrl);
    return demoSource;
  }, [mode, apiBaseUrl]);

  const statusQuery = useQuery({
    queryKey: ["lg", "status-probe", mode, source.id],
    queryFn: () => source.getStatus(),
    enabled: hydrated && (mode === "demo" || !!apiBaseUrl),
    refetchInterval: mode === "live" ? 5000 : 15000,
    retry: 0,
  });

  let connection: Connection;
  if (mode === "demo") connection = "demo";
  else if (!apiBaseUrl) connection = "not_configured";
  else if (statusQuery.isError) connection = "offline";
  else if (statusQuery.isSuccess && source.kind === "live") connection = "online";
  else connection = "connecting";

  // WebSocket live updates; polling in each data hook covers the gap when unavailable.
  const wsRef = useRef<WebSocket | null>(null);
  useEffect(() => {
    if (mode !== "live" || connection !== "online" || !wsUrl) {
      setWsState("disabled");
      return;
    }
    let cancelled = false;
    let retry: ReturnType<typeof setTimeout> | undefined;
    const connect = () => {
      if (cancelled) return;
      setWsState("connecting");
      let ws: WebSocket;
      try {
        ws = new WebSocket(wsUrl);
      } catch {
        setWsState("closed");
        return;
      }
      wsRef.current = ws;
      ws.onopen = () => setWsState("open");
      ws.onmessage = (ev) => {
        try {
          const msg = JSON.parse(ev.data as string) as { type?: string };
          const map: Record<string, string[]> = {
            traffic: ["traffic", "metrics"],
            alert: ["alerts", "metrics", "detections"],
            metrics: ["metrics"],
            detection: ["detections", "alerts"],
            mitigation: ["mitigations", "metrics"],
            experiment: ["experiments", "experiment-results"],
            device: ["devices"],
          };
          for (const name of map[msg.type ?? ""] ?? []) {
            queryClient.invalidateQueries({ queryKey: ["lg", "live", source.id, name] });
          }
        } catch {
          /* ignore malformed frames */
        }
      };
      ws.onclose = () => {
        setWsState("closed");
        if (!cancelled) retry = setTimeout(connect, 8000);
      };
      ws.onerror = () => ws.close();
    };
    connect();
    return () => {
      cancelled = true;
      if (retry) clearTimeout(retry);
      wsRef.current?.close();
      wsRef.current = null;
    };
  }, [mode, connection, wsUrl, queryClient, source.id]);

  const value: ModeContextValue = {
    hydrated,
    mode,
    setMode,
    apiBaseUrl,
    envApiBaseUrl,
    apiBaseOverride,
    setApiBaseOverride,
    wsUrl,
    source,
    connection,
    status: connection === "online" || connection === "demo" ? (statusQuery.data ?? null) : null,
    statusError: statusQuery.error ? (statusQuery.error as Error).message : null,
    lastChecked: statusQuery.dataUpdatedAt || statusQuery.errorUpdatedAt || null,
    wsState,
    recheck: () => void statusQuery.refetch(),
  };

  return <ModeContext.Provider value={value}>{children}</ModeContext.Provider>;
}

export function useMode() {
  const ctx = useContext(ModeContext);
  if (!ctx) throw new Error("useMode must be used inside ModeProvider");
  return ctx;
}
