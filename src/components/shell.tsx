import { cn } from "@/lib/format";
import { dashboardOf } from "@/lib/metrics";
import { randomFlow } from "@/lib/simulate";
import { shiftTimelineToNow, useCyber } from "@/lib/store";
import type { ViewId } from "@/lib/types";
import {
  Activity,
  ChartLine,
  Globe,
  KeyRound,
  LayoutDashboard,
  ListChecks,
  Menu,
  ScrollText,
  Settings,
  Shield,
  ShieldAlert,
  X,
} from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { AccessView } from "@/components/access-view";
import { Analytics } from "@/components/analytics";
import { Detection } from "@/components/detection";
import { IncidentsView } from "@/components/incidents-view";
import { LogsView } from "@/components/logs-view";
import { Monitor } from "@/components/monitor";
import { NetworkView } from "@/components/network-view";
import { Overview } from "@/components/overview";
import { SettingsView } from "@/components/settings-view";

const NAV: Array<{ id: ViewId; label: string; icon: typeof LayoutDashboard }> = [
  { id: "overview", label: "Overview", icon: LayoutDashboard },
  { id: "detection", label: "Threat Detection", icon: ShieldAlert },
  { id: "monitor", label: "Real-time Monitor", icon: Activity },
  { id: "analytics", label: "Security Analytics", icon: ChartLine },
  { id: "map", label: "Network Map", icon: Globe },
  { id: "access", label: "Access Control", icon: KeyRound },
  { id: "incidents", label: "Incidents", icon: ListChecks },
  { id: "logs", label: "Activity Logs", icon: ScrollText },
  { id: "settings", label: "System Settings", icon: Settings },
];

function Sidebar({ onNavigate }: { onNavigate?: () => void }) {
  const view = useCyber((state) => state.view);
  const setView = useCyber((state) => state.setView);
  const flows = useCyber((state) => state.flows);
  const clock = useCyber((state) => state.clock);
  const board = useMemo(() => dashboardOf(flows, clock), [flows, clock]);
  const openCount = flows.filter((flow) => flow.verdict === "malicious" && !flow.dismissed).length;
  const healthy = board.health >= 95;

  return (
    <div className="flex h-full flex-col bg-surface">
      <div className="flex items-center gap-3 px-4 py-4">
        <span className="grid size-10 place-items-center rounded-lg bg-brand text-fg">
          <Shield className="size-5" aria-hidden="true" />
        </span>
        <span>
          <span className="block text-sm font-semibold">CyberGuard AI</span>
          <span className="block text-xs text-muted">Intrusion Detection System</span>
        </span>
      </div>
      <nav className="flex flex-1 flex-col gap-1 overflow-auto px-3" aria-label="Primary">
        {NAV.map((item) => {
          const Icon = item.icon;
          const active = view === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => {
                setView(item.id);
                onNavigate?.();
              }}
              className={cn(
                "flex min-h-11 items-center gap-3 rounded-lg px-3 text-left text-sm font-medium",
                active ? "bg-elevated text-fg" : "text-muted hover:bg-surface-2 hover:text-fg",
              )}
              aria-current={active ? "page" : undefined}
            >
              <Icon className="size-4 shrink-0" aria-hidden="true" />
              <span className="min-w-0 flex-1">{item.label}</span>
              {item.id === "incidents" && openCount > 0 ? (
                <span className="rounded-md bg-brand/15 px-1.5 py-0.5 text-xs font-semibold text-brand tabular-nums">
                  {openCount}
                </span>
              ) : null}
            </button>
          );
        })}
      </nav>
      <div className="m-3 rounded-xl border border-border bg-surface-2 p-3">
        <div className="flex items-center justify-between text-sm">
          <span className="font-medium">System status</span>
          <span className={cn("size-2 rounded-full", healthy ? "bg-ok" : "bg-warn")} />
        </div>
        <p className="mt-1 text-xs text-muted">{healthy ? "All systems operational" : "Elevated threat load"}</p>
        <p className="mt-2 text-xs text-faint tabular-nums">
          CPU: {board.cpu}% · RAM: {board.ram}% · Network: {board.network}
        </p>
      </div>
    </div>
  );
}

export function AppShell() {
  const view = useCyber((state) => state.view);
  const [open, setOpen] = useState(false);

  useEffect(() => {
    shiftTimelineToNow();
    let lastIngest = 0;
    const id = window.setInterval(() => {
      const now = Date.now();
      const state = useCyber.getState();
      state.tick(now);
      if (state.live && now - lastIngest >= 1800) {
        lastIngest = now;
        state.ingest(randomFlow(now));
      }
    }, 1000);
    return () => window.clearInterval(id);
  }, []);

  return (
    <div className="flex h-dvh overflow-hidden bg-bg text-fg">
      <aside className="hidden w-60 shrink-0 border-r border-border md:block">
        <Sidebar />
      </aside>
      {open ? (
        <div className="fixed inset-0 z-40 md:hidden">
          <button type="button" className="absolute inset-0 bg-bg/70" aria-label="Close menu" onClick={() => setOpen(false)} />
          <aside className="relative z-10 h-full w-72 max-w-[85%] border-r border-border">
            <Sidebar onNavigate={() => setOpen(false)} />
          </aside>
        </div>
      ) : null}
      <div className="flex min-w-0 flex-1 flex-col">
        <div className="flex items-center gap-3 border-b border-border px-3 py-2 md:hidden">
          <button
            type="button"
            className="grid size-11 place-items-center rounded-lg border border-border"
            aria-label={open ? "Close menu" : "Open menu"}
            onClick={() => setOpen((value) => !value)}
          >
            {open ? <X className="size-5" /> : <Menu className="size-5" />}
          </button>
          <span className="text-sm font-semibold">CyberGuard AI</span>
        </div>
        <main className="min-h-0 flex-1 overflow-auto px-3 py-4 sm:px-5">
          {view === "overview" && <Overview />}
          {view === "detection" && <Detection />}
          {view === "monitor" && <Monitor />}
          {view === "analytics" && <Analytics />}
          {view === "map" && <NetworkView />}
          {view === "access" && <AccessView />}
          {view === "incidents" && <IncidentsView />}
          {view === "logs" && <LogsView />}
          {view === "settings" && <SettingsView />}
        </main>
      </div>
    </div>
  );
}
