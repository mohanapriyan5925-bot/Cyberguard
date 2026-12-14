import { asRaw, classify } from "@/lib/engine";
import { ANCHOR, buildDataset } from "@/lib/simulate";
import type { Flow, RawFlow, Rule, ViewId } from "@/lib/types";
import { create } from "zustand";

type EngineOpts = {
  rules: Rule[];
  sensitivity: number;
  autoContain: boolean;
  watchIps: string[];
};

function apply(flow: Flow, opts: EngineOpts): Flow {
  return {
    ...flow,
    ...classify(asRaw(flow), { ...opts, contained: flow.contained }),
  };
}

function recompute(flows: Flow[], opts: EngineOpts): Flow[] {
  return flows.map((flow) => apply(flow, opts));
}

export function defaultRules(): Rule[] {
  return [
    {
      id: "r-c2",
      enabled: false,
      effect: "deny",
      field: "srcIp",
      value: "155.31.171.33",
      note: "Known C2 from the open malware alert",
    },
    {
      id: "r-shell",
      enabled: false,
      effect: "deny",
      field: "dstPort",
      value: "4444",
      note: "Block reverse-shell port",
    },
    {
      id: "r-kp",
      enabled: false,
      effect: "deny",
      field: "country",
      value: "North Korea",
      note: "Deny high-risk origin",
    },
    {
      id: "r-dns",
      enabled: false,
      effect: "allow",
      field: "protocol",
      value: "DNS",
      note: "Allow DNS and override the model",
    },
  ];
}

function decorateAll(raws: RawFlow[], opts: EngineOpts): Flow[] {
  const flows: Flow[] = raws.map((raw) => ({
    ...raw,
    ...classify(raw, { ...opts, contained: false }),
    read: true,
    dismissed: false,
    contained: false,
    note: "",
    playbookStep: 0,
  }));
  const openId = [...flows].reverse().find((flow) => flow.verdict === "malicious")?.id;
  return flows.map((flow) => ({
    ...flow,
    dismissed: flow.verdict === "malicious" && flow.id !== openId,
  }));
}

const initialOpts: EngineOpts = {
  rules: defaultRules(),
  sensitivity: 3,
  autoContain: false,
  watchIps: [],
};

type CyberState = EngineOpts & {
  flows: Flow[];
  live: boolean;
  clock: number;
  view: ViewId;
  selectedId: string | null;
  mapFocus: string | null;
  logQuery: string;
  setView: (view: ViewId) => void;
  select: (id: string | null) => void;
  setMapFocus: (country: string | null) => void;
  hunt: (query: string) => void;
  tick: (now: number) => void;
  setSensitivity: (sensitivity: number) => void;
  setAutoContain: (autoContain: boolean) => void;
  setLive: (live: boolean) => void;
  toggleRule: (id: string) => void;
  addRule: (rule: Rule) => void;
  removeRule: (id: string) => void;
  addWatch: (ip: string) => void;
  removeWatch: (ip: string) => void;
  ingest: (raw: RawFlow) => void;
  markRead: (id: string) => void;
  markAllRead: () => void;
  dismiss: (id: string) => void;
  contain: (id: string) => void;
  containOpen: () => void;
  setNote: (id: string, note: string) => void;
  setPlaybook: (id: string, step: number) => void;
  reset: () => void;
};

export const useCyber = create<CyberState>((set, get) => ({
  ...initialOpts,
  flows: decorateAll(buildDataset(ANCHOR), initialOpts),
  live: true,
  clock: ANCHOR,
  view: "overview",
  selectedId: null,
  mapFocus: null,
  logQuery: "",
  setView: (view) => set({ view }),
  select: (selectedId) => set({ selectedId, view: selectedId ? "logs" : get().view }),
  setMapFocus: (mapFocus) => set({ mapFocus, view: "map" }),
  hunt: (query) => set({ logQuery: query.trim(), view: "logs", selectedId: null }),
  tick: (clock) => set({ clock }),
  setSensitivity: (sensitivity) => {
    const next = { ...get(), sensitivity };
    set({ sensitivity, flows: recompute(next.flows, next) });
  },
  setAutoContain: (autoContain) => {
    const next = { ...get(), autoContain };
    set({ autoContain, flows: recompute(next.flows, next) });
  },
  setLive: (live) => set({ live }),
  toggleRule: (id) => {
    const rules = get().rules.map((rule) => (rule.id === id ? { ...rule, enabled: !rule.enabled } : rule));
    const next = { ...get(), rules };
    set({ rules, flows: recompute(next.flows, next) });
  },
  addRule: (rule) => {
    const rules = [rule, ...get().rules];
    const next = { ...get(), rules };
    set({ rules, flows: recompute(next.flows, next) });
  },
  removeRule: (id) => {
    const rules = get().rules.filter((rule) => rule.id !== id);
    const next = { ...get(), rules };
    set({ rules, flows: recompute(next.flows, next) });
  },
  addWatch: (ip) => {
    const trimmed = ip.trim();
    if (!trimmed || get().watchIps.includes(trimmed)) return;
    const watchIps = [trimmed, ...get().watchIps];
    const next = { ...get(), watchIps };
    set({ watchIps, flows: recompute(next.flows, next) });
  },
  removeWatch: (ip) => {
    const watchIps = get().watchIps.filter((item) => item !== ip);
    const next = { ...get(), watchIps };
    set({ watchIps, flows: recompute(next.flows, next) });
  },
  ingest: (raw) => {
    const state = get();
    const decision = classify(raw, {
      rules: state.rules,
      sensitivity: state.sensitivity,
      autoContain: state.autoContain,
      contained: false,
      watchIps: state.watchIps,
    });
    const flow: Flow = {
      ...raw,
      ...decision,
      read: decision.verdict !== "malicious",
      dismissed: false,
      contained: false,
      note: "",
      playbookStep: 0,
    };
    set({ flows: [...state.flows, flow].slice(-520) });
  },
  markRead: (id) =>
    set({
      flows: get().flows.map((flow) => (flow.id === id ? { ...flow, read: true } : flow)),
    }),
  markAllRead: () => set({ flows: get().flows.map((flow) => ({ ...flow, read: true })) }),
  dismiss: (id) =>
    set({
      flows: get().flows.map((flow) =>
        flow.id === id ? { ...flow, dismissed: true, read: true } : flow,
      ),
    }),
  contain: (id) => {
    const flows = get().flows.map((flow) =>
      flow.id === id ? { ...flow, contained: true, read: true } : flow,
    );
    set({ flows: recompute(flows, get()) });
  },
  containOpen: () => {
    const flows = get().flows.map((flow) =>
      flow.verdict === "malicious" && !flow.dismissed ? { ...flow, contained: true, read: true } : flow,
    );
    set({ flows: recompute(flows, get()) });
  },
  setNote: (id, note) =>
    set({
      flows: get().flows.map((flow) => (flow.id === id ? { ...flow, note } : flow)),
    }),
  setPlaybook: (id, step) =>
    set({
      flows: get().flows.map((flow) => (flow.id === id ? { ...flow, playbookStep: step, read: true } : flow)),
    }),
  reset: () => {
    const now = Date.now();
    const opts: EngineOpts = { rules: defaultRules(), sensitivity: 3, autoContain: false, watchIps: [] };
    set({
      ...opts,
      flows: decorateAll(buildDataset(now), opts),
      live: true,
      clock: now,
      selectedId: null,
      mapFocus: null,
      logQuery: "",
    });
  },
}));

let shifted = false;

export function shiftTimelineToNow(): void {
  if (shifted) return;
  shifted = true;
  const delta = Date.now() - ANCHOR;
  if (delta === 0) return;
  useCyber.setState((state) => ({
    clock: state.clock + delta,
    flows: state.flows.map((flow) => ({ ...flow, ts: flow.ts + delta })),
  }));
}
