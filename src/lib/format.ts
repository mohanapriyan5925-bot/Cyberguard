import type { Action, Family, Severity } from "@/lib/types";

export function cn(...parts: Array<string | false | null | undefined>): string {
  return parts.filter(Boolean).join(" ");
}

export function pad(n: number): string {
  return n.toString().padStart(2, "0");
}

export function formatClock(ts: number): string {
  const date = new Date(ts);
  return `${pad(date.getUTCHours())}:${pad(date.getUTCMinutes())}`;
}

export function formatStamp(ts: number): string {
  const date = new Date(ts);
  return `${pad(date.getUTCMonth() + 1)}-${pad(date.getUTCDate())} ${pad(date.getUTCHours())}:${pad(date.getUTCMinutes())}:${pad(date.getUTCSeconds())} UTC`;
}

export function formatAgo(ts: number, now: number): string {
  const seconds = Math.max(0, Math.round((now - ts) / 1000));
  if (seconds < 60) return `${seconds}s ago`;
  const minutes = Math.round(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.round(minutes / 60);
  if (hours < 48) return `${hours}h ago`;
  return `${Math.round(hours / 24)}d ago`;
}

export function formatBytes(n: number): string {
  if (n < 1024) return `${Math.round(n)} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

export function formatPct(n: number): string {
  return `${(n * 100).toFixed(1)}%`;
}

export function packetRate(packets: number, durationMs: number): number {
  if (durationMs <= 0) return packets;
  return (packets / durationMs) * 1000;
}

export const ACTION_LABEL: Record<Action, string> = {
  "allow-log": "Allow and log",
  "alert-flag": "Alert and flag",
  blocked: "Blocked",
};

export const SEVERITY_LABEL: Record<Severity, string> = {
  low: "Low",
  medium: "Medium",
  high: "High",
  critical: "Critical",
};

export const FAMILY_LABEL: Record<Family, string> = {
  benign: "Benign",
  exfil: "Data exfiltration",
  "dns-tunnel": "DNS tunnel",
  scan: "Port scan",
  brute: "SSH brute force",
  sqli: "SQL injection",
  beacon: "C2 beacon",
  flood: "SYN flood",
  novel: "Novel anomaly",
  malware: "Malware signature",
  manual: "Analyst submission",
};

export const FAMILY_SHORT: Record<Family, string> = {
  benign: "Benign",
  exfil: "Exfil",
  "dns-tunnel": "DNS tunnel",
  scan: "Port scan",
  brute: "SSH brute",
  sqli: "SQLi",
  beacon: "Beacon",
  flood: "SYN flood",
  novel: "Novel",
  malware: "Malware",
  manual: "Manual",
};

export function headlineFor(signatures: string[], verdict: "normal" | "malicious"): string {
  if (verdict === "normal") return "Normal traffic allowed and logged";
  if (signatures.some((item) => item.startsWith("Malware"))) {
    return "Malware signature detected in network traffic";
  }
  return signatures[0] ?? "Anomalous traffic flagged by the detection model";
}
