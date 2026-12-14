export type Protocol = "TCP" | "UDP" | "HTTP" | "HTTPS" | "DNS" | "SSH";

export type Verdict = "normal" | "malicious";

export type Truth = Verdict | "unknown";

export type Action = "allow-log" | "alert-flag" | "blocked";

export type Severity = "low" | "medium" | "high" | "critical";

export type Family =
  | "benign"
  | "exfil"
  | "dns-tunnel"
  | "scan"
  | "brute"
  | "sqli"
  | "beacon"
  | "flood"
  | "novel"
  | "malware"
  | "manual";

export type ViewId =
  | "overview"
  | "detection"
  | "monitor"
  | "analytics"
  | "map"
  | "access"
  | "incidents"
  | "logs"
  | "settings";

export type RuleField = "srcIp" | "country" | "dstPort" | "protocol";

export type Rule = {
  id: string;
  enabled: boolean;
  effect: "allow" | "deny";
  field: RuleField;
  value: string;
  note: string;
};

export type RawFlow = {
  id: string;
  ts: number;
  srcIp: string;
  dstIp: string;
  srcPort: number;
  dstPort: number;
  protocol: Protocol;
  bytesIn: number;
  bytesOut: number;
  packets: number;
  durationMs: number;
  entropy: number;
  intervalCv: number;
  country: string;
  countryCode: string;
  lat: number;
  lon: number;
  snippet: string;
  truth: Truth;
  family: Family;
};

export type Contribution = {
  feature: string;
  z: number;
};

export type Decision = {
  verdict: Verdict;
  action: Action;
  severity: Severity;
  confidence: number;
  anomaly: number;
  threshold: number;
  signatures: string[];
  reasons: string[];
  contributions: Contribution[];
  ruleId: string | null;
};

export type Flow = RawFlow &
  Decision & {
    read: boolean;
    dismissed: boolean;
    contained: boolean;
    note: string;
    playbookStep: number;
  };
