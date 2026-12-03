import { cva, type VariantProps } from "class-variance-authority";
import type { ReactNode } from "react";

import type { AlertStatus, Classification, ExperimentStatus, ModuleStatus, Severity } from "@/lib/api/types";
import { ALERT_STATUS_LABEL, CLASSIFICATION_LABEL, MODULE_STATUS_LABEL, SEVERITY_LABEL } from "@/lib/format";
import type { MitigationOutcome } from "@/lib/mitigation";
import { cn } from "@/lib/utils";

export const tagVariants = cva(
  "inline-flex items-center gap-1.5 whitespace-nowrap rounded border px-1.5 py-0.5 text-[11px] font-medium uppercase tracking-wide",
  {
    variants: {
      tone: {
        critical: "border-sev-critical/40 bg-sev-critical/15 text-sev-critical",
        high: "border-sev-high/40 bg-sev-high/15 text-sev-high",
        medium: "border-sev-medium/40 bg-sev-medium/12 text-sev-medium",
        low: "border-sev-low/40 bg-sev-low/12 text-sev-low",
        info: "border-sev-info/30 bg-sev-info/10 text-sev-info",
        success: "border-success/40 bg-success/12 text-success",
        warning: "border-warning/40 bg-warning/12 text-warning",
        primary: "border-primary/40 bg-primary/12 text-primary",
        muted: "border-border bg-muted text-muted-foreground",
        demo: "border-demo/50 bg-demo/15 text-demo",
      },
    },
    defaultVariants: { tone: "muted" },
  },
);

export type Tone = NonNullable<VariantProps<typeof tagVariants>["tone"]>;

export function Tag({ tone, children, dot, className }: { tone?: Tone; children: ReactNode; dot?: boolean; className?: string }) {
  return (
    <span className={cn(tagVariants({ tone }), className)}>
      {dot && <span className="size-1.5 rounded-full bg-current" />}
      {children}
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  return <Tag tone={severity}>{SEVERITY_LABEL[severity]}</Tag>;
}

const ALERT_TONE: Record<AlertStatus, Tone> = {
  open: "critical",
  acknowledged: "warning",
  mitigated: "success",
  resolved: "muted",
  false_positive: "info",
};
export function AlertStatusBadge({ status }: { status: AlertStatus }) {
  return <Tag tone={ALERT_TONE[status]}>{ALERT_STATUS_LABEL[status]}</Tag>;
}

const CLASS_TONE: Record<Classification, Tone> = { normal: "muted", suspicious: "medium", malicious: "critical" };
export function ClassificationBadge({ value }: { value: Classification }) {
  return <Tag tone={CLASS_TONE[value]}>{CLASSIFICATION_LABEL[value]}</Tag>;
}

const MODULE_TONE: Record<ModuleStatus, Tone> = { normal: "success", warning: "warning", triggered: "critical", disabled: "muted" };
export function ModuleStatusBadge({ status }: { status: ModuleStatus }) {
  return (
    <Tag tone={MODULE_TONE[status]} dot>
      {MODULE_STATUS_LABEL[status]}
    </Tag>
  );
}

const OUTCOME: Record<MitigationOutcome, { tone: Tone; label: string }> = {
  confirmed_success: { tone: "success", label: "Success (confirmed)" },
  confirmed_failure: { tone: "critical", label: "Failed (confirmed)" },
  awaiting_confirmation: { tone: "warning", label: "Awaiting backend" },
  not_executed: { tone: "demo", label: "Not executed" },
};
export function OutcomeBadge({ outcome }: { outcome: MitigationOutcome }) {
  return <Tag tone={OUTCOME[outcome].tone}>{OUTCOME[outcome].label}</Tag>;
}

const EXP_TONE: Record<ExperimentStatus, Tone> = { running: "primary", completed: "success", stopped: "warning", failed: "critical" };
export function ExperimentStatusBadge({ status }: { status: ExperimentStatus }) {
  return (
    <Tag tone={EXP_TONE[status]} dot={status === "running"}>
      {status}
    </Tag>
  );
}

export function DemoTag({ className }: { className?: string }) {
  return (
    <Tag tone="demo" className={cn("demo-stripes", className)}>
      Demo data
    </Tag>
  );
}

export function Mono({ children, className }: { children: ReactNode; className?: string }) {
  return <span className={cn("font-mono text-[12px] tracking-tight", className)}>{children}</span>;
}
