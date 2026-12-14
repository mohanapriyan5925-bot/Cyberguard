import { Button, Panel, SeverityBadge } from "@/components/bits";
import { NetworkChart, TimelineChart } from "@/components/charts";
import { PageHeader } from "@/components/page-header";
import { ThreatMap } from "@/components/threat-map";
import { cn, formatAgo, headlineFor } from "@/lib/format";
import { dashboardOf, originsOf, timelineOf, worstSeverity } from "@/lib/metrics";
import { useCyber } from "@/lib/store";
import type { Severity } from "@/lib/types";
import { ArrowDownRight, ArrowUpRight, Ban, Eye, ShieldCheck, TriangleAlert } from "lucide-react";
import { useMemo, useState, type ReactNode } from "react";

function TrendLine({
  direction,
  text,
  goodDown = true,
}: {
  direction: "up" | "down" | "flat";
  text: string;
  goodDown?: boolean;
}) {
  const good = direction === "flat" || (goodDown ? direction === "down" : direction === "up");
  const Icon = direction === "down" ? ArrowDownRight : ArrowUpRight;
  return (
    <div className={cn("mt-2 flex items-center gap-1 text-xs", good ? "text-ok" : "text-brand")}>
      {direction === "flat" ? null : <Icon className="size-3.5" aria-hidden="true" />}
      {text}
    </div>
  );
}

export function Overview() {
  const flows = useCyber((state) => state.flows);
  const clock = useCyber((state) => state.clock);
  const select = useCyber((state) => state.select);
  const setView = useCyber((state) => state.setView);
  const setMapFocus = useCyber((state) => state.setMapFocus);
  const containOpen = useCyber((state) => state.containOpen);
  const hunt = useCyber((state) => state.hunt);
  const [needle, setNeedle] = useState("");
  const minute = Math.floor(clock / 60000);
  const board = useMemo(() => dashboardOf(flows, clock), [flows, clock]);
  const series = useMemo(() => timelineOf(flows, minute * 60000), [flows, minute]);
  const origins = useMemo(() => originsOf(flows), [flows]);
  const feed = [...flows].reverse().slice(0, 4);
  const activeBadge: Severity = board.active.length ? worstSeverity(board.active) : "low";
  const blockedBadge: Severity = board.blocked.length ? worstSeverity(board.blocked) : "low";

  return (
    <div>
      <PageHeader
        title="Security Dashboard"
        subtitle="Real-time monitoring and threat analysis powered by AI"
        status={board.status}
      />
      <form
        className="mb-4 flex flex-col gap-2 sm:flex-row"
        onSubmit={(event) => {
          event.preventDefault();
          if (needle.trim()) hunt(needle);
        }}
      >
        <input
          value={needle}
          onChange={(event) => setNeedle(event.target.value)}
          placeholder="Hunt an IP, country, or signature"
          aria-label="Hunt logs"
          className="min-h-11 w-full rounded-lg border border-border bg-surface px-3 text-sm"
        />
        <Button type="submit" variant="solid" disabled={!needle.trim()} className="shrink-0 whitespace-nowrap">
          Hunt logs
        </Button>
        {board.active.length > 0 ? (
          <Button type="button" onClick={containOpen} className="shrink-0 whitespace-nowrap">
            Contain open threats
          </Button>
        ) : null}
      </form>
      <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
        <Stat
          label="Active threats"
          value={String(board.active.length)}
          detail="Detected in last 24h"
          badge={activeBadge}
          icon={<TriangleAlert className="size-4" />}
          tone="text-warn bg-warn/15"
          trend={<TrendLine direction={board.activeTrend.direction} text={board.activeTrend.text} />}
        />
        <Stat
          label="Blocked attacks"
          value={String(board.blocked.length)}
          detail="Successfully prevented"
          badge={blockedBadge}
          icon={<Ban className="size-4" />}
          tone="text-brand bg-brand/15"
          trend={<TrendLine direction={board.blockedTrend.direction} text={board.blockedTrend.text} />}
        />
        <Stat
          label="Unread alerts"
          value={String(board.unread.length)}
          detail="Require attention"
          badge={board.unread.length ? "medium" : "low"}
          icon={<Eye className="size-4" />}
          tone="text-warn bg-warn/15"
        />
        <Stat
          label="System health"
          value={`${board.health.toFixed(1)}%`}
          detail={board.health >= 95 ? "All systems operational" : "Elevated threat load"}
          badge={board.health >= 95 ? "low" : board.health >= 90 ? "medium" : "high"}
          icon={<ShieldCheck className="size-4" />}
          tone="text-ok bg-ok/15"
        />
      </div>

      <div className="mt-4 grid gap-4 xl:grid-cols-5">
        <Panel
          className="xl:col-span-3"
          title="Threat detection timeline"
          action={
            <span className="flex items-center gap-3 text-xs text-muted">
              <span className="flex items-center gap-1.5">
                <i className="size-2 rounded-full bg-ok" /> Traffic
              </span>
              <span className="flex items-center gap-1.5">
                <i className="size-2 rounded-full bg-brand" /> Flagged
              </span>
            </span>
          }
        >
          <p className="mb-2 text-xs text-faint">UTC · left axis connections, right axis flagged</p>
          <TimelineChart data={series} />
        </Panel>
        <Panel className="xl:col-span-2" title="Global threat map">
          <ThreatMap origins={origins} onSelect={setMapFocus} />
        </Panel>
      </div>

      <div className="mt-4 grid gap-4 xl:grid-cols-2">
        <Panel
          title="Real-time activity feed"
          action={
            <span className="flex items-center gap-1.5 text-xs text-ok">
              <span className="pulse-dot size-2 rounded-full bg-ok" /> Live
            </span>
          }
        >
          <ul className="flex flex-col gap-2">
            {feed.map((flow) => (
              <li key={flow.id}>
                <button
                  type="button"
                  onClick={() => select(flow.id)}
                  className="flex w-full gap-3 rounded-lg border border-border bg-bg px-3 py-3 text-left hover:bg-surface-2"
                >
                  <span
                    className={cn(
                      "mt-0.5 grid size-8 shrink-0 place-items-center rounded-full",
                      flow.verdict === "malicious" ? "bg-brand/15 text-brand" : "bg-ok/15 text-ok",
                    )}
                  >
                    {flow.verdict === "malicious" ? (
                      <TriangleAlert className="size-4" />
                    ) : (
                      <ShieldCheck className="size-4" />
                    )}
                  </span>
                  <span className="min-w-0 flex-1">
                    <span className="flex items-start justify-between gap-2">
                      <span className="text-sm font-medium text-pretty">
                        {headlineFor(flow.signatures, flow.verdict)}
                      </span>
                      <SeverityBadge severity={flow.severity} />
                    </span>
                    <span className="mt-1 block font-mono text-xs break-all text-muted">
                      from {flow.srcIp} ({flow.country})
                    </span>
                    <span className="mt-1 block text-xs text-faint">
                      AI Detection System · {formatAgo(flow.ts, clock)}
                    </span>
                  </span>
                </button>
              </li>
            ))}
          </ul>
          <button
            type="button"
            onClick={() => setView("logs")}
            className="mt-3 min-h-11 w-full text-sm font-medium text-brand"
          >
            View all activity
          </button>
        </Panel>
        <Panel title="Network activity monitor">
          <p className="mb-2 text-xs text-faint">Packets observed per window, UTC</p>
          <NetworkChart data={series} />
        </Panel>
      </div>
    </div>
  );
}

function Stat({
  label,
  value,
  detail,
  badge,
  icon,
  tone,
  trend,
}: {
  label: string;
  value: string;
  detail: string;
  badge: Severity;
  icon: ReactNode;
  tone: string;
  trend?: ReactNode;
}) {
  return (
    <article className="rounded-xl border border-border bg-surface p-4 shadow-card">
      <div className="flex items-start justify-between gap-2">
        <p className="text-sm text-muted">{label}</p>
        <span className={cn("grid size-8 place-items-center rounded-full", tone)}>{icon}</span>
      </div>
      <p className="mt-3 text-3xl font-semibold tabular-nums">{value}</p>
      <p className="mt-1 text-xs text-muted">{detail}</p>
      {trend}
      <div className="mt-3">
        <SeverityBadge severity={badge} />
      </div>
    </article>
  );
}
