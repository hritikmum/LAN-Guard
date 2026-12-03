import type { UseQueryResult } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { AlertTriangle, PlugZap, ServerOff } from "lucide-react";
import type { ReactNode } from "react";

import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { useMode } from "@/lib/mode-context";

export function BackendOffline({ compact = false }: { compact?: boolean }) {
  const { connection, apiBaseUrl, statusError, recheck } = useMode();
  const notConfigured = connection === "not_configured";
  const connecting = connection === "connecting";
  return (
    <div className={`flex flex-col items-center justify-center gap-3 text-center ${compact ? "py-6" : "py-12"}`}>
      <div className="flex size-11 items-center justify-center rounded-full border border-sev-critical/40 bg-sev-critical/10 text-sev-critical">
        {notConfigured ? <PlugZap className="size-5" /> : <ServerOff className="size-5" />}
      </div>
      <div>
        <p className="text-sm font-semibold text-foreground">
          {notConfigured ? "Backend not configured" : connecting ? "Connecting to backend…" : "Backend Offline"}
        </p>
        <p className="mx-auto mt-1 max-w-md text-xs text-muted-foreground">
          {notConfigured
            ? "Set VITE_API_BASE_URL (or a URL on the Connection page) to reach the LayerGuard Python backend."
            : "No live packet capture, detection or mitigation is shown as active while the backend is unreachable."}
        </p>
        {!notConfigured && apiBaseUrl && (
          <p className="mt-2 font-mono text-[11px] text-muted-foreground">
            {apiBaseUrl}
            {statusError ? ` — ${statusError}` : ""}
          </p>
        )}
      </div>
      <div className="flex gap-2">
        {!notConfigured && (
          <Button size="sm" variant="outline" onClick={recheck}>
            Retry
          </Button>
        )}
        <Button size="sm" variant="ghost" asChild>
          <Link to="/connection">Connection settings</Link>
        </Button>
      </div>
    </div>
  );
}

export function QueryGate<T>({
  query,
  children,
  skeleton,
  compact,
}: {
  query: UseQueryResult<T>;
  children: (data: T) => ReactNode;
  skeleton?: ReactNode;
  compact?: boolean;
}) {
  const { mode, connection } = useMode();
  if (mode === "live" && connection !== "online") return <BackendOffline compact={Boolean(compact)} />;
  if (query.data !== undefined) return <>{children(query.data)}</>;
  if (query.isError) {
    return (
      <div className="flex flex-col items-center gap-2 py-8 text-center">
        <AlertTriangle className="size-5 text-sev-high" />
        <p className="text-sm font-medium">Could not load this data</p>
        <p className="font-mono text-[11px] text-muted-foreground">{(query.error as Error).message}</p>
        <Button size="sm" variant="outline" onClick={() => query.refetch()}>
          Retry
        </Button>
      </div>
    );
  }
  return (
    <>
      {skeleton ?? (
        <div className="space-y-2">
          <Skeleton className="h-4 w-1/3" />
          <Skeleton className="h-24 w-full" />
        </div>
      )}
    </>
  );
}

export function EmptyState({ children }: { children: ReactNode }) {
  return <p className="py-8 text-center text-sm text-muted-foreground">{children}</p>;
}
