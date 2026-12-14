import { FAMILY_SHORT } from "@/lib/format";
import type { Flow, Severity } from "@/lib/types";

const HOUR = 60 * 60 * 1000;
const DAY = 24 * HOUR;
const RANK: Record<Severity, number> = { low: 0, medium: 1, high: 2, critical: 3 };

export type Trend = { direction: "up" | "down" | "flat"; text: string };

function trendOf(recent: number, prior: number, noun: string): Trend {
  if (prior === 0 && recent === 0) return { direction: "flat", text: `No ${noun} in 48h` };
  if (prior === 0) return { direction: "up", text: `${recent} new in the last 24h` };
  const delta = recent - prior;
  const pct = Math.round((Math.abs(delta) / prior) * 100);
  if (delta === 0 || pct < 8) return { direction: "flat", text: "Steady vs the previous day" };
  if (delta > 0) return { direction: "up", text: `Up ${pct}% vs the previous day` };
  return { direction: "down", text: `Down ${pct}% vs the previous day` };
}

export function dashboardOf(flows: Flow[], now: number) {
  const day = flows.filter((flow) => now - flow.ts <= DAY);
  const prior = flows.filter((flow) => now - flow.ts > DAY && now - flow.ts <= DAY * 2);
  const active = day.filter((flow) => flow.verdict === "malicious" && !flow.dismissed);
  const blocked = day.filter((flow) => flow.action === "blocked");
  const unread = flows.filter((flow) => flow.verdict === "malicious" && !flow.read && !flow.dismissed);
  const priorActive = prior.filter((flow) => flow.verdict === "malicious" && !flow.dismissed).length;
  const priorBlocked = prior.filter((flow) => flow.action === "blocked").length;
  const health = Math.max(86, Math.min(99.8, 99.4 - active.length * 0.35));
  return {
    active,
    blocked,
    unread,
    health,
    cpu: Math.min(78, 22 + active.length * 3 + (day.length % 7)),
    ram: Math.min(84, 41 + Math.round(flows.length / 18)),
    network: `${(1.2 + day.length / 140).toFixed(1)} Gb/s`,
    status: (active.length >= 8 ? "alert" : active.length > 0 ? "watch" : "secure") as
      | "secure"
      | "watch"
      | "alert",
    activeTrend: trendOf(active.length, priorActive, "open threats"),
    blockedTrend: trendOf(blocked.length, priorBlocked, "blocks"),
  };
}

export type Bucket = { label: string; traffic: number; flagged: number; packets: number };

export function timelineOf(flows: Flow[], end: number): Bucket[] {
  const width = 2 * HOUR;
  const count = 12;
  const start = end - width * count;
  const buckets: Bucket[] = [];
  for (let index = 0; index < count; index += 1) {
    const from = start + index * width;
    const to = from + width;
    const slice = flows.filter((flow) => flow.ts >= from && flow.ts < to);
    const date = new Date(from);
    buckets.push({
      label: `${String(date.getUTCHours()).padStart(2, "0")}:00`,
      traffic: slice.length,
      flagged: slice.filter((flow) => flow.verdict === "malicious").length,
      packets: slice.reduce((sum, flow) => sum + flow.packets, 0),
    });
  }
  return buckets;
}

export function worstSeverity(flows: Flow[]): Severity {
  return flows.reduce<Severity>(
    (worst, flow) => (RANK[flow.severity] > RANK[worst] ? flow.severity : worst),
    "low",
  );
}

export type Quality = {
  tp: number;
  fp: number;
  fn: number;
  tn: number;
  precision: number;
  recall: number;
  f1: number;
  fpr: number;
  labeled: number;
};

export function qualityOf(flows: Flow[]): Quality {
  let tp = 0;
  let fp = 0;
  let fn = 0;
  let tn = 0;
  for (const flow of flows) {
    if (flow.truth === "unknown" || flow.family === "manual") continue;
    const bad = flow.truth === "malicious";
    const caught = flow.verdict === "malicious";
    if (bad && caught) tp += 1;
    else if (!bad && caught) fp += 1;
    else if (bad && !caught) fn += 1;
    else tn += 1;
  }
  const precision = tp + fp === 0 ? 1 : tp / (tp + fp);
  const recall = tp + fn === 0 ? 1 : tp / (tp + fn);
  const f1 = precision + recall === 0 ? 0 : (2 * precision * recall) / (precision + recall);
  const fpr = fp + tn === 0 ? 0 : fp / (fp + tn);
  return { tp, fp, fn, tn, precision, recall, f1, fpr, labeled: tp + fp + fn + tn };
}

export type Origin = {
  country: string;
  code: string;
  lat: number;
  lon: number;
  count: number;
};

export function originsOf(flows: Flow[]): Origin[] {
  const map = new Map<string, Origin>();
  for (const flow of flows) {
    if (flow.verdict !== "malicious") continue;
    const current = map.get(flow.country) ?? {
      country: flow.country,
      code: flow.countryCode,
      lat: flow.lat,
      lon: flow.lon,
      count: 0,
    };
    current.count += 1;
    map.set(flow.country, current);
  }
  return [...map.values()].sort((a, b) => b.count - a.count);
}

export type FamilyStat = {
  family: string;
  label: string;
  total: number;
  caught: number;
  missed: number;
};

export function familiesOf(flows: Flow[]): FamilyStat[] {
  const map = new Map<string, FamilyStat>();
  for (const flow of flows) {
    if (flow.truth !== "malicious") continue;
    const current = map.get(flow.family) ?? {
      family: flow.family,
      label: FAMILY_SHORT[flow.family],
      total: 0,
      caught: 0,
      missed: 0,
    };
    current.total += 1;
    if (flow.verdict === "malicious") current.caught += 1;
    else current.missed += 1;
    map.set(flow.family, current);
  }
  return [...map.values()].sort((a, b) => b.total - a.total);
}

export type AssetHit = { ip: string; hits: number; last: number };

export function assetsOf(flows: Flow[]): AssetHit[] {
  const map = new Map<string, AssetHit>();
  for (const flow of flows) {
    if (flow.verdict !== "malicious") continue;
    const current = map.get(flow.dstIp) ?? { ip: flow.dstIp, hits: 0, last: 0 };
    current.hits += 1;
    current.last = Math.max(current.last, flow.ts);
    map.set(flow.dstIp, current);
  }
  return [...map.values()].sort((a, b) => b.hits - a.hits || b.last - a.last);
}
