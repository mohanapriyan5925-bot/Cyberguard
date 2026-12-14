import { cn, SEVERITY_LABEL } from "@/lib/format";
import type { Severity } from "@/lib/types";
import type { ButtonHTMLAttributes, ReactNode } from "react";

const SEVERITY_TONE: Record<Severity, string> = {
  low: "bg-ok/15 text-ok",
  medium: "bg-warn/15 text-warn",
  high: "bg-brand/15 text-brand",
  critical: "bg-brand/20 text-brand",
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span
      className={cn(
        "inline-flex items-center rounded-md px-2 py-0.5 text-xs font-semibold tracking-wide uppercase",
        SEVERITY_TONE[severity],
      )}
    >
      {SEVERITY_LABEL[severity]}
    </span>
  );
}

export function Panel({
  title,
  action,
  children,
  className,
}: {
  title: string;
  action?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={cn("rounded-xl border border-border bg-surface shadow-card", className)}>
      <header className="flex items-center justify-between gap-3 px-4 pt-4">
        <h2 className="text-sm font-semibold">{title}</h2>
        {action}
      </header>
      <div className="px-4 pt-3 pb-4">{children}</div>
    </section>
  );
}

type ButtonProps = ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: "ghost" | "solid" | "quiet";
};

export function Button({ variant = "ghost", className, type = "button", ...props }: ButtonProps) {
  return (
    <button
      type={type}
      className={cn(
        "inline-flex min-h-11 items-center justify-center gap-2 rounded-lg px-3 text-sm font-medium transition-colors disabled:opacity-50",
        variant === "solid" && "bg-brand text-fg hover:bg-brand/90",
        variant === "ghost" && "border border-border bg-surface-2 text-fg hover:bg-elevated",
        variant === "quiet" && "text-muted hover:bg-surface-2 hover:text-fg",
        className,
      )}
      {...props}
    />
  );
}

export function Field({
  label,
  children,
}: {
  label: string;
  children: ReactNode;
}) {
  return (
    <label className="flex flex-col gap-1 text-xs text-muted">
      {label}
      {children}
    </label>
  );
}

export const controlClass =
  "min-h-11 rounded-lg border border-border bg-bg px-3 text-sm text-fg outline-none focus-visible:border-brand";
