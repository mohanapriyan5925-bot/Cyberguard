import { cn } from "@/lib/format";

const STATUS = {
  secure: { label: "System secure", dot: "bg-ok", text: "text-ok" },
  watch: { label: "Monitoring threats", dot: "bg-warn", text: "text-warn" },
  alert: { label: "Threats detected", dot: "bg-brand pulse-dot", text: "text-brand" },
} as const;

export function PageHeader({
  title,
  subtitle,
  status = "secure",
}: {
  title: string;
  subtitle: string;
  status?: keyof typeof STATUS;
}) {
  const tone = STATUS[status];
  return (
    <header className="mb-4 flex flex-wrap items-start justify-between gap-3 rounded-xl border border-border bg-surface px-4 py-4 shadow-card">
      <div className="min-w-0">
        <h1 className="text-xl font-semibold text-balance">{title}</h1>
        <p className="mt-1 max-w-xl text-sm text-pretty text-muted">{subtitle}</p>
      </div>
      <p className={cn("flex items-center gap-2 text-sm font-medium", tone.text)}>
        <span className={cn("size-2 rounded-full", tone.dot)} />
        {tone.label}
      </p>
    </header>
  );
}
