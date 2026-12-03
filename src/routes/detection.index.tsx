import { createFileRoute, Link } from "@tanstack/react-router";
import { ArrowRight } from "lucide-react";

import { ModuleStatusBadge } from "@/components/lg/badges";
import { PageHeader, Panel } from "@/components/lg/panel";
import { QueryGate } from "@/components/lg/query-gate";
import { useDetections } from "@/hooks/use-layerguard";
import { ATTACK_TYPES, type Detections } from "@/lib/api/types";
import { ATTACK_LABEL, ATTACK_SLUG, fmtDateTime, fmtNumber } from "@/lib/format";
import { MODULE_INFO } from "@/lib/modules";

export const Route = createFileRoute("/detection/")({
  head: () => ({
    meta: [
      { title: "Attack Detection Modules · LayerGuard" },
      { name: "description", content: "MAC flooding, ARP spoofing, rogue DHCP and STP manipulation detection modules." },
      { property: "og:title", content: "Attack Detection Modules · LayerGuard" },
      { property: "og:description", content: "Status of the four Layer 2 attack detection modules." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary_large_image" },
    ],
  }),
  component: DetectionOverview,
});

function keyFigure(d: Detections, t: (typeof ATTACK_TYPES)[number]): string {
  switch (t) {
    case "mac_flooding":
      return `${fmtNumber(d.mac_flooding.current_unique_macs)} unique MACs / ${d.mac_flooding.config.window_seconds}s (threshold ${d.mac_flooding.config.threshold_unique_macs})`;
    case "arp_spoofing":
      return `${d.arp_spoofing.mappings.filter((m) => m.conflict).length} conflicting IP-MAC mappings`;
    case "rogue_dhcp":
      return `${d.rogue_dhcp.unauthorized_servers.length} unauthorised DHCP server(s)`;
    case "stp_manipulation":
      return d.stp_manipulation.stp_available
        ? `${d.stp_manipulation.bpdus.filter((b) => !b.expected).length} suspicious BPDUs`
        : "No BPDUs visible on this interface";
  }
}

function DetectionOverview() {
  const detections = useDetections();
  return (
    <>
      <PageHeader eyebrow="Detection" title="Attack Detection Modules" description="Four independent detectors analyse captured frames for Layer 2 attacks." />
      <QueryGate query={detections}>
        {(d) => (
          <div className="grid gap-4 md:grid-cols-2">
            {ATTACK_TYPES.map((t) => {
              const mod = d[t];
              return (
                <Panel
                  key={t}
                  title={ATTACK_LABEL[t]}
                  description={MODULE_INFO[t].summary}
                  actions={<ModuleStatusBadge status={mod.status} />}
                >
                  <div className="space-y-3">
                    <p className="font-mono text-sm text-foreground">{keyFigure(d, t)}</p>
                    <div className="grid grid-cols-2 gap-3 text-xs">
                      <div>
                        <p className="uppercase tracking-wider text-muted-foreground">Last detection</p>
                        <p className="mt-0.5 font-mono text-foreground">{fmtDateTime(mod.last_detection)}</p>
                      </div>
                      <div>
                        <p className="uppercase tracking-wider text-muted-foreground">Events</p>
                        <p className="mt-0.5 font-mono text-foreground">{mod.events.length}</p>
                      </div>
                    </div>
                    <Link
                      to="/detection/$module"
                      params={{ module: ATTACK_SLUG[t] }}
                      className="inline-flex items-center gap-1 text-sm font-medium text-primary hover:underline"
                    >
                      Open module <ArrowRight className="size-3.5" />
                    </Link>
                  </div>
                </Panel>
              );
            })}
          </div>
        )}
      </QueryGate>
    </>
  );
}
