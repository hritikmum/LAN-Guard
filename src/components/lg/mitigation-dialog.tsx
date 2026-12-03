import { ShieldAlert } from "lucide-react";
import { useEffect, useState } from "react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { useCreateMitigation } from "@/hooks/use-layerguard";
import { ATTACK_TYPES, type AttackType, type MitigationAction } from "@/lib/api/types";
import { ATTACK_LABEL } from "@/lib/format";
import { ACTION_LABEL, RECOMMENDED_ACTIONS, mitigationOutcome } from "@/lib/mitigation";
import { useMode } from "@/lib/mode-context";

export interface MitigationTarget {
  alert_id?: string | null;
  target_mac: string;
  target_ip: string | null;
  attack_type: AttackType;
  evidence?: string;
}

export function MitigationDialog({
  open,
  onOpenChange,
  target,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  target: MitigationTarget | null;
}) {
  const { mode, connection } = useMode();
  const create = useCreateMitigation();
  const [mac, setMac] = useState("");
  const [ip, setIp] = useState("");
  const [attack, setAttack] = useState<AttackType>("arp_spoofing");
  const [action, setAction] = useState<MitigationAction>("block_mac");
  const [confirmed, setConfirmed] = useState(false);

  useEffect(() => {
    if (!open) return;
    const a = target?.attack_type ?? "arp_spoofing";
    setMac(target?.target_mac ?? "");
    setIp(target?.target_ip ?? "");
    setAttack(a);
    setAction(RECOMMENDED_ACTIONS[a][0] ?? "block_mac");
    setConfirmed(false);
  }, [open, target]);

  const liveBlocked = mode === "live" && connection !== "online";
  const macValid = /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(mac.trim());

  const submit = async () => {
    try {
      const m = await create.mutateAsync({
        alert_id: target?.alert_id ?? null,
        target_mac: mac.trim().toLowerCase(),
        target_ip: ip.trim() || null,
        attack_type: attack,
        action,
        ...(target?.evidence !== undefined ? { evidence: target.evidence } : {}),
      });
      const outcome = mitigationOutcome(m);
      if (outcome === "not_executed") toast.warning("Demo Mode: mitigation was not executed", { description: m.result_message });
      else if (outcome === "confirmed_success") toast.success("Backend confirmed the mitigation", { description: m.result_message });
      else if (outcome === "confirmed_failure") toast.error("Backend reported the mitigation failed", { description: m.result_message });
      else toast.info("Request accepted — awaiting backend confirmation", { description: `Mitigation ${m.id} is pending.` });
      onOpenChange(false);
    } catch (e) {
      toast.error("Mitigation request failed — nothing was applied or confirmed", { description: (e as Error).message });
    }
  };

  const actions = [...RECOMMENDED_ACTIONS[attack], ...(Object.keys(ACTION_LABEL) as MitigationAction[]).filter((a) => !RECOMMENDED_ACTIONS[attack].includes(a))];

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-lg">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <ShieldAlert className="size-4 text-sev-high" /> Initiate mitigation
          </DialogTitle>
          <DialogDescription>
            The request is sent to the backend. The result shown afterwards comes only from the backend's confirmation.
          </DialogDescription>
        </DialogHeader>

        {mode === "demo" && (
          <div className="demo-stripes rounded-md border border-demo/50 px-3 py-2 text-xs text-demo">
            Demo Mode — this request will be recorded as “Not executed”. No device or firewall is changed.
          </div>
        )}
        {liveBlocked && (
          <div className="rounded-md border border-sev-critical/40 bg-sev-critical/10 px-3 py-2 text-xs text-sev-critical">
            Backend Offline — mitigation cannot be requested.
          </div>
        )}

        <div className="grid gap-3">
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="grid gap-1.5">
              <Label htmlFor="mit-mac">Suspicious source MAC</Label>
              <Input id="mit-mac" value={mac} onChange={(e) => setMac(e.target.value)} className="font-mono text-sm" placeholder="08:00:27:ab:cd:66" />
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor="mit-ip">Source IP (optional)</Label>
              <Input id="mit-ip" value={ip} onChange={(e) => setIp(e.target.value)} className="font-mono text-sm" placeholder="10.20.30.66" />
            </div>
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="grid gap-1.5">
              <Label>Attack type</Label>
              <Select
                value={attack}
                onValueChange={(v) => {
                  setAttack(v as AttackType);
                  setAction(RECOMMENDED_ACTIONS[v as AttackType][0] ?? "block_mac");
                }}
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {ATTACK_TYPES.map((t) => (
                    <SelectItem key={t} value={t}>
                      {ATTACK_LABEL[t]}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="grid gap-1.5">
              <Label>Action</Label>
              <Select value={action} onValueChange={(v) => setAction(v as MitigationAction)}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {actions.map((a) => (
                    <SelectItem key={a} value={a}>
                      {ACTION_LABEL[a]}
                      {RECOMMENDED_ACTIONS[attack].includes(a) ? " · recommended" : ""}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          </div>
          {target?.evidence && (
            <div className="rounded-md border bg-surface-raised px-3 py-2 text-xs">
              <span className="text-muted-foreground">Evidence: </span>
              {target.evidence}
            </div>
          )}
          <label className="flex items-start gap-2 text-xs text-muted-foreground">
            <Checkbox checked={confirmed} onCheckedChange={(v) => setConfirmed(v === true)} className="mt-0.5" />
            I confirm the target is inside the isolated test network and this action is authorised.
          </label>
        </div>

        <DialogFooter>
          <Button variant="ghost" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button onClick={submit} disabled={!macValid || !confirmed || liveBlocked || create.isPending}>
            {create.isPending ? "Sending request…" : "Send mitigation request"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
