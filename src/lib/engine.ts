import { geoRisk } from "@/lib/geo";
import { packetRate } from "@/lib/format";
import type { Decision, RawFlow, Rule, Severity, Verdict } from "@/lib/types";

export const IOC_IPS = new Set([
  "155.31.171.33",
  "185.220.101.42",
  "45.142.212.61",
  "91.219.236.178",
]);

const BAD_PORTS: Record<number, string> = {
  4444: "Reverse-shell port 4444",
  1337: "Backdoor port 1337",
  31337: "Backdoor port 31337",
  6667: "IRC C2 port 6667",
};

const INJECTION =
  /(\bunion\s+select\b|' or\b|1\s*=\s*1|\.\.\/|<\s*script|cmd\.exe|\/etc\/passwd)/i;

/** Benign baseline the anomaly layer measures distance from. */
export const BASELINE = {
  bytesOut: { mu: 22000, sd: 26000 },
  pps: { mu: 14, sd: 22 },
  entropy: { mu: 4.05, sd: 0.85 },
  duration: { mu: 1800, sd: 2400 },
  geo: { mu: 0.25, sd: 0.28 },
};

const THRESHOLDS = [3.5, 3.0, 2.5, 2.05, 1.65] as const;

export function thresholdFor(sensitivity: number): number {
  const index = Math.min(5, Math.max(1, Math.round(sensitivity))) - 1;
  return THRESHOLDS[index] ?? 2.5;
}

export function asRaw(flow: RawFlow): RawFlow {
  return {
    id: flow.id,
    ts: flow.ts,
    srcIp: flow.srcIp,
    dstIp: flow.dstIp,
    srcPort: flow.srcPort,
    dstPort: flow.dstPort,
    protocol: flow.protocol,
    bytesIn: flow.bytesIn,
    bytesOut: flow.bytesOut,
    packets: flow.packets,
    durationMs: flow.durationMs,
    entropy: flow.entropy,
    intervalCv: flow.intervalCv,
    country: flow.country,
    countryCode: flow.countryCode,
    lat: flow.lat,
    lon: flow.lon,
    snippet: flow.snippet,
    truth: flow.truth,
    family: flow.family,
  };
}

function zScore(value: number, mu: number, sd: number): number {
  return (value - mu) / sd;
}

export function ruleMatches(rule: Rule, flow: RawFlow): boolean {
  const value = rule.value.trim().toLowerCase();
  if (!value) return false;
  if (rule.field === "srcIp") return flow.srcIp.toLowerCase() === value;
  if (rule.field === "country") return flow.country.toLowerCase() === value;
  if (rule.field === "protocol") return flow.protocol.toLowerCase() === value;
  return String(flow.dstPort) === rule.value.trim();
}

function severityFor(
  verdict: Verdict,
  signatures: string[],
  anomaly: number,
  threshold: number,
): Severity {
  if (verdict === "normal") return "low";
  const critical = signatures.some((item) =>
    /Malware|exfiltration|Injection|SYN flood|beacon/i.test(item),
  );
  if (critical || anomaly >= threshold + 1.5) return "critical";
  if (signatures.length > 0) return "high";
  return "medium";
}

export function classify(
  flow: RawFlow,
  opts: {
    rules: Rule[];
    sensitivity: number;
    autoContain: boolean;
    contained: boolean;
    watchIps?: string[];
  },
): Decision {
  const pps = packetRate(flow.packets, flow.durationMs);
  const avgBytes = flow.bytesOut / Math.max(1, flow.packets);
  const contributions = [
    { feature: "Bytes out", z: zScore(flow.bytesOut, BASELINE.bytesOut.mu, BASELINE.bytesOut.sd) },
    { feature: "Packet rate", z: zScore(pps, BASELINE.pps.mu, BASELINE.pps.sd) },
    { feature: "Entropy", z: zScore(flow.entropy, BASELINE.entropy.mu, BASELINE.entropy.sd) },
    { feature: "Duration", z: zScore(flow.durationMs, BASELINE.duration.mu, BASELINE.duration.sd) },
    { feature: "Geo risk", z: zScore(geoRisk(flow.country), BASELINE.geo.mu, BASELINE.geo.sd) },
  ].sort((a, b) => Math.abs(b.z) - Math.abs(a.z));

  const anomaly = Math.sqrt(
    contributions.reduce((sum, item) => sum + item.z * item.z, 0) / contributions.length,
  );
  const threshold = thresholdFor(opts.sensitivity);

  const signatures: string[] = [];
  if (IOC_IPS.has(flow.srcIp)) signatures.push("Malware signature: known C2 address");
  else if ((opts.watchIps ?? []).some((ip) => ip.trim() === flow.srcIp)) {
    signatures.push("Analyst watchlist hit");
  }
  const badPort = BAD_PORTS[flow.dstPort];
  if (badPort) signatures.push(badPort);
  if (flow.entropy >= 7.1 && flow.bytesOut >= 80_000) {
    signatures.push("High-entropy bulk exfiltration");
  }
  if (flow.protocol === "DNS" && flow.entropy >= 4.35 && flow.snippet.length >= 36) {
    signatures.push("DNS tunneling pattern");
  }
  if (pps >= 900 && avgBytes < 140) signatures.push("SYN flood packet rate");
  else if (pps >= 280 && avgBytes < 120) signatures.push("Port-scan packet rate");
  if (
    flow.dstPort === 22 &&
    flow.packets >= 30 &&
    flow.durationMs <= 12_000 &&
    flow.bytesOut < 20_000
  ) {
    signatures.push("SSH brute-force cadence");
  }
  if (INJECTION.test(flow.snippet)) signatures.push("Injection payload in request");
  if (flow.intervalCv < 0.08 && flow.packets >= 6 && flow.durationMs >= 15_000) {
    signatures.push("Regular C2 beacon interval");
  }

  const modelMalicious = signatures.length > 0 || anomaly >= threshold;
  let verdict: Verdict = modelMalicious ? "malicious" : "normal";
  let action: Decision["action"] =
    verdict === "normal" ? "allow-log" : opts.autoContain || opts.contained ? "blocked" : "alert-flag";
  let ruleId: string | null = null;

  const deny = opts.rules.find((rule) => rule.enabled && rule.effect === "deny" && ruleMatches(rule, flow));
  const allow = opts.rules.find((rule) => rule.enabled && rule.effect === "allow" && ruleMatches(rule, flow));

  const reasons: string[] = [];
  if (deny) {
    verdict = "malicious";
    action = "blocked";
    ruleId = deny.id;
    reasons.push(`Deny rule blocked the flow (${deny.note}). An alert was raised and it was flagged.`);
  } else if (allow) {
    verdict = "normal";
    action = "allow-log";
    ruleId = allow.id;
    reasons.push(
      modelMalicious
        ? `Allow rule overrode the model (${allow.note}). Traffic is allowed and logged.`
        : `Allow rule matched (${allow.note}). Traffic is allowed and logged.`,
    );
  } else if (verdict === "malicious" && (opts.contained || opts.autoContain)) {
    action = "blocked";
    reasons.push(
      opts.contained
        ? "Analyst contained the flow. It was blocked, alerted, and flagged."
        : "Auto-contain blocked the malicious flow, then alerted and flagged it.",
    );
  } else if (verdict === "malicious") {
    reasons.push("Malicious traffic is alerted and flagged.");
  } else {
    reasons.push("Normal traffic is allowed and logged.");
  }

  for (const signature of signatures) reasons.push(`Signature · ${signature}`);
  const hot = contributions.filter((item) => item.z >= 1.8).map((item) => item.feature.toLowerCase());
  reasons.push(
    hot.length
      ? `Anomaly ${anomaly.toFixed(2)} vs threshold ${threshold.toFixed(2)} — elevated ${hot.join(", ")}.`
      : `Anomaly ${anomaly.toFixed(2)} vs threshold ${threshold.toFixed(2)}.`,
  );

  let confidence: number;
  if (verdict === "malicious") {
    confidence = Math.min(
      0.99,
      0.66 + Math.min(0.22, signatures.length * 0.07) + Math.min(0.18, Math.max(0, anomaly - threshold) * 0.08),
    );
    if (deny) confidence = Math.max(confidence, 0.92);
  } else if (allow && modelMalicious) {
    confidence = 0.58;
  } else {
    confidence = Math.min(0.99, Math.max(0.62, 1 - anomaly / (threshold + 1.1)));
  }

  return {
    verdict,
    action,
    severity: severityFor(verdict, signatures, anomaly, threshold),
    confidence,
    anomaly,
    threshold,
    signatures,
    reasons: reasons.slice(0, 6),
    contributions,
    ruleId,
  };
}
