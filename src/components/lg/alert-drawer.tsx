import { ShieldAlert } from "lucide-react";
import { useState } from "react";

import { Button } from "@/components/ui/button";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import type { SecurityAlert } from "@/lib/api/types";
import { ATTACK_LABEL, fmtDateTime } from "@/lib/format";
import { useMode } from "@/lib/mode-context";

import { AlertStatusBadge, DemoTag, Mono, SeverityBadge } from "./badges";
import { EvidenceList } from "./evidence";
import { MitigationDialog } from "./mitigation-dialog";
import { KeyValue } from "./panel";

export function AlertDrawer({ alert, onOpenChange }: { alert: SecurityAlert | null; onOpenChange: (o: boolean) => void }) {
  const { mode } = useMode();
  const [mitOpen, setMitOpen] = useState(false);
  return (
    <>
      <Sheet open={!!alert} onOpenChange={onOpenChange}>
        <SheetContent className="w-full overflow-y-auto sm:max-w-xl">
          {alert && (
            <>
              <SheetHeader className="text-left">
                <div className="flex flex-wrap items-center gap-2">
                  <SeverityBadge severity={alert.severity} />
                  <AlertStatusBadge status={alert.status} />
                  {mode === "demo" && <DemoTag />}
                </div>
                <SheetTitle className="text-lg">
                  {ATTACK_LABEL[alert.attack_type]} · <Mono className="text-base">{alert.id}</Mono>
                </SheetTitle>
                <SheetDescription>{alert.reason}</SheetDescription>
              </SheetHeader>
              <div className="mt-6 space-y-6">
                <KeyValue
                  items={[
                    { label: "Detection timestamp", value: fmtDateTime(alert.timestamp) },
                    { label: "Attack type", value: ATTACK_LABEL[alert.attack_type] },
                    { label: "Source MAC", value: <Mono>{alert.src_mac}</Mono> },
                    { label: "Source IP", value: <Mono>{alert.src_ip ?? "—"}</Mono> },
                  ]}
                />
                <div>
                  <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-muted-foreground">Detection evidence</h3>
                  <EvidenceList items={alert.evidence} />
                </div>
                {alert.raw && (
                  <div>
                    <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-muted-foreground">Raw event</h3>
                    <pre className="max-h-56 overflow-auto rounded-md border bg-surface-raised p-3 font-mono text-[11px] text-muted-foreground">
                      {JSON.stringify(alert.raw, null, 2)}
                    </pre>
                  </div>
                )}
                <Button onClick={() => setMitOpen(true)} className="w-full sm:w-auto">
                  <ShieldAlert className="size-4" /> Initiate mitigation for this source
                </Button>
              </div>
            </>
          )}
        </SheetContent>
      </Sheet>
      <MitigationDialog
        open={mitOpen}
        onOpenChange={setMitOpen}
        target={
          alert
            ? { alert_id: alert.id, target_mac: alert.src_mac, target_ip: alert.src_ip, attack_type: alert.attack_type, evidence: alert.reason }
            : null
        }
      />
    </>
  );
}
