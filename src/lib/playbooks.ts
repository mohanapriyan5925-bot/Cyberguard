import type { Family } from "@/lib/types";

export const TACTIC: Record<Family, { name: string; technique: string }> = {
  benign: { name: "Benign", technique: "" },
  malware: { name: "Command and control", technique: "T1071" },
  exfil: { name: "Exfiltration", technique: "T1041" },
  "dns-tunnel": { name: "Command and control", technique: "T1071.004" },
  scan: { name: "Discovery", technique: "T1046" },
  brute: { name: "Credential access", technique: "T1110" },
  sqli: { name: "Initial access", technique: "T1190" },
  beacon: { name: "Command and control", technique: "T1571" },
  flood: { name: "Impact", technique: "T1498" },
  novel: { name: "Exfiltration", technique: "T1048" },
  manual: { name: "Detection", technique: "" },
};

const STEPS: Record<Exclude<Family, "benign">, string[]> = {
  malware: [
    "Isolate the host that talked to this address",
    "Capture the process and the C2 indicator",
    "Contain the source, then hunt the same IP",
  ],
  exfil: [
    "Hold the session and block the destination",
    "Check that this is not an approved backup",
    "Keep the flow for the case file",
  ],
  "dns-tunnel": [
    "Block the resolver path used by the tunnel",
    "Pull the long labels for the case file",
    "Look for the same host on other ports",
  ],
  scan: [
    "Rate-limit the source address",
    "Confirm no host answered the probe",
    "Watch for a follow-up exploit",
  ],
  brute: [
    "Lock the targeted account",
    "Contain the source if the password failed repeatedly",
    "Check for a later successful login",
  ],
  sqli: [
    "Block the request pattern at the edge",
    "Review the query the app actually ran",
    "Preserve the snippet in the case note",
  ],
  beacon: [
    "Contain the host on the regular interval",
    "Block the callback port",
    "Hunt other hosts using the same cadence",
  ],
  flood: [
    "Drop the source at the edge",
    "Confirm the service stayed up",
    "Note the packet rate in the case file",
  ],
  novel: [
    "Compare the hot features with a known-good backup",
    "Contain only if the bytes are leaving the network",
    "Record why it was or was not approved",
  ],
  manual: [
    "Read the feature contributions before you act",
    "Contain the source if it is not on an allow rule",
    "Write a note for the next analyst",
  ],
};

export function playbookFor(family: Family, signatures: string[]): string[] {
  if (family !== "benign" && family !== "manual") return STEPS[family];
  if (signatures.some((item) => item.startsWith("Malware") || item.includes("watchlist"))) {
    return STEPS.malware;
  }
  if (signatures.some((item) => /exfil/i.test(item))) return STEPS.exfil;
  if (signatures.some((item) => /Injection/i.test(item))) return STEPS.sqli;
  if (signatures.some((item) => /flood|scan/i.test(item))) return STEPS.flood;
  return STEPS.manual;
}
