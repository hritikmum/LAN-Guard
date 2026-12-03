import { Link } from "@tanstack/react-router";
import { FlaskConical, Radio } from "lucide-react";

import { SidebarTrigger } from "@/components/ui/sidebar";
import { Tag, type Tone } from "@/components/lg/badges";
import { useMode, type Connection } from "@/lib/mode-context";
import { cn } from "@/lib/utils";

const CONN: Record<Connection, { tone: Tone; label: string }> = {
  demo: { tone: "demo", label: "Demo — no backend" },
  not_configured: { tone: "critical", label: "Backend not configured" },
  connecting: { tone: "warning", label: "Connecting…" },
  online: { tone: "success", label: "Backend online" },
  offline: { tone: "critical", label: "Backend Offline" },
};

export function ModeSwitch() {
  const { mode, setMode, hydrated } = useMode();
  return (
    <div role="radiogroup" aria-label="Data mode" className="inline-flex rounded-md border bg-surface p-0.5 text-xs">
      {(["demo", "live"] as const).map((m) => (
        <button
          key={m}
          role="radio"
          aria-checked={mode === m}
          disabled={!hydrated}
          onClick={() => setMode(m)}
          className={cn(
            "inline-flex items-center gap-1.5 rounded px-2.5 py-1 font-medium transition-colors",
            mode === m
              ? m === "demo"
                ? "bg-demo text-demo-foreground"
                : "bg-primary text-primary-foreground"
              : "text-muted-foreground hover:text-foreground",
          )}
        >
          {m === "demo" ? <FlaskConical className="size-3.5" /> : <Radio className="size-3.5" />}
          {m === "demo" ? "Demo" : "Live"}
        </button>
      ))}
    </div>
  );
}

export function AppHeader() {
  const { connection, status, mode, wsState } = useMode();
  const c = CONN[connection];
  return (
    <header className="sticky top-0 z-20 flex h-14 items-center gap-2 border-b bg-background/95 px-3 backdrop-blur sm:px-4">
      <SidebarTrigger className="text-muted-foreground" />
      <div className="mx-1 hidden h-5 w-px bg-border sm:block" />
      <Link to="/connection" className="flex min-w-0 items-center gap-2">
        <Tag tone={c.tone} dot>
          {c.label}
        </Tag>
        {mode === "live" && connection === "online" && (
          <span className="hidden truncate text-xs text-muted-foreground md:inline">
            {status?.monitoring ? `Capturing on ${status.interface ?? "?"}` : "Capture stopped"} · updates via{" "}
            {wsState === "open" ? "WebSocket" : "polling"}
          </span>
        )}
      </Link>
      <div className="ml-auto">
        <ModeSwitch />
      </div>
    </header>
  );
}

export function DemoBanner() {
  const { mode, setMode } = useMode();
  if (mode !== "demo") return null;
  return (
    <div className="demo-stripes border-b border-demo/40 px-4 py-1.5 text-center text-xs text-demo">
      <strong className="font-semibold">DEMO MODE</strong> — every value on screen is generated sample data. No packets are
      being captured and no mitigation is executed.{" "}
      <button onClick={() => setMode("live")} className="font-semibold underline underline-offset-2">
        Switch to Live Mode
      </button>
    </div>
  );
}
