import { PLACES, UNKNOWN_PLACE, type Place } from "@/lib/geo";
import type { Family, Protocol, RawFlow } from "@/lib/types";

/** Fixed origin so server and client render the same first frame. */
export const ANCHOR = Date.UTC(2026, 11, 4, 10, 0, 0);
export const WINDOW_MS = 22 * 60 * 60 * 1000;

export function mulberry32(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) | 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

let seq = 0;

function nextId(): string {
  seq += 1;
  return `f-${seq}`;
}

function between(rng: () => number, min: number, max: number): number {
  return min + (max - min) * rng();
}

function intBetween(rng: () => number, min: number, max: number): number {
  return Math.floor(between(rng, min, max + 1));
}

function pick<T>(rng: () => number, items: readonly T[]): T {
  return items[Math.floor(rng() * items.length)] as T;
}

function pickPlace(rng: () => number, malicious: boolean): Place {
  const pool = PLACES.filter((place) => (malicious ? place.risk >= 0.55 : place.risk <= 0.42));
  return pick(rng, pool);
}

function octet(rng: () => number, min: number, max: number): number {
  return intBetween(rng, min, max);
}

function publicIp(rng: () => number): string {
  const lead = pick(rng, [23, 37, 45, 51, 66, 77, 80, 91, 103, 112, 141, 185, 193, 203] as const);
  return `${lead}.${octet(rng, 0, 255)}.${octet(rng, 0, 255)}.${octet(rng, 1, 254)}`;
}

function privateIp(rng: () => number): string {
  return `10.${octet(rng, 0, 12)}.${octet(rng, 1, 40)}.${octet(rng, 2, 250)}`;
}

const ATTACKS: Array<[Family, number]> = [
  ["exfil", 3],
  ["dns-tunnel", 2],
  ["scan", 3],
  ["brute", 2],
  ["sqli", 2],
  ["beacon", 2],
  ["flood", 1],
  ["novel", 2],
];

export function pickAttack(rng: () => number): Family {
  const total = ATTACKS.reduce((sum, item) => sum + item[1], 0);
  let roll = rng() * total;
  for (const [family, weight] of ATTACKS) {
    roll -= weight;
    if (roll <= 0) return family;
  }
  return "exfil";
}

function dnsLabel(rng: () => number, length: number): string {
  const alphabet = "abcdefghijklmnopqrstuvwxyz234567";
  let value = "";
  for (let i = 0; i < length; i += 1) value += alphabet[intBetween(rng, 0, alphabet.length - 1)];
  return value;
}

type Draft = {
  protocol: Protocol;
  dstPort: number;
  bytesIn: number;
  bytesOut: number;
  packets: number;
  durationMs: number;
  entropy: number;
  intervalCv: number;
  snippet: string;
  srcIp?: string;
  place?: Place;
};

function draftFor(rng: () => number, family: Family): Draft {
  if (family === "exfil") {
    return {
      protocol: rng() < 0.8 ? "HTTPS" : "TCP",
      dstPort: rng() < 0.75 ? 443 : 8443,
      bytesIn: intBetween(rng, 2000, 18_000),
      bytesOut: intBetween(rng, 220_000, 900_000),
      packets: intBetween(rng, 40, 110),
      durationMs: intBetween(rng, 4000, 18_000),
      entropy: between(rng, 7.25, 7.85),
      intervalCv: between(rng, 0.35, 0.9),
      snippet: "",
    };
  }
  if (family === "dns-tunnel") {
    return {
      protocol: "DNS",
      dstPort: 53,
      bytesIn: intBetween(rng, 400, 2400),
      bytesOut: intBetween(rng, 1400, 9000),
      packets: intBetween(rng, 8, 22),
      durationMs: intBetween(rng, 2000, 9000),
      entropy: between(rng, 4.55, 5.7),
      intervalCv: between(rng, 0.2, 0.7),
      snippet: `${dnsLabel(rng, intBetween(rng, 48, 72))}.tunnel.example`,
    };
  }
  if (family === "scan") {
    const packets = intBetween(rng, 130, 210);
    return {
      protocol: "TCP",
      dstPort: intBetween(rng, 20, 9000),
      bytesIn: intBetween(rng, 200, 1200),
      bytesOut: packets * intBetween(rng, 40, 70),
      packets,
      durationMs: intBetween(rng, 250, 360),
      entropy: between(rng, 2.1, 3.8),
      intervalCv: between(rng, 0.4, 1.1),
      snippet: "",
    };
  }
  if (family === "brute") {
    return {
      protocol: "SSH",
      dstPort: 22,
      bytesIn: intBetween(rng, 800, 3000),
      bytesOut: intBetween(rng, 3000, 12_000),
      packets: intBetween(rng, 40, 90),
      durationMs: intBetween(rng, 2000, 8000),
      entropy: between(rng, 3.2, 4.8),
      intervalCv: between(rng, 0.15, 0.55),
      snippet: "SSH-2.0-OpenSSH Failed password",
    };
  }
  if (family === "sqli") {
    return {
      protocol: "HTTP",
      dstPort: 80,
      bytesIn: intBetween(rng, 600, 4000),
      bytesOut: intBetween(rng, 1500, 8000),
      packets: intBetween(rng, 6, 16),
      durationMs: intBetween(rng, 400, 2200),
      entropy: between(rng, 4.1, 5.4),
      intervalCv: between(rng, 0.4, 1),
      snippet: "GET /search?id=1' OR 1=1 UNION SELECT username, password FROM users",
    };
  }
  if (family === "beacon") {
    return {
      protocol: "TCP",
      dstPort: 4444,
      bytesIn: intBetween(rng, 200, 900),
      bytesOut: intBetween(rng, 1600, 5500),
      packets: intBetween(rng, 10, 22),
      durationMs: intBetween(rng, 30_000, 90_000),
      entropy: between(rng, 5.2, 6.2),
      intervalCv: between(rng, 0.015, 0.055),
      snippet: "beacon",
      srcIp: rng() < 0.25 ? "185.220.101.42" : undefined,
    };
  }
  if (family === "flood") {
    const packets = intBetween(rng, 1800, 3600);
    return {
      protocol: "TCP",
      dstPort: 80,
      bytesIn: intBetween(rng, 1000, 8000),
      bytesOut: packets * intBetween(rng, 40, 80),
      packets,
      durationMs: intBetween(rng, 800, 1400),
      entropy: between(rng, 1.4, 2.8),
      intervalCv: between(rng, 0.05, 0.2),
      snippet: "",
    };
  }
  if (family === "novel") {
    return {
      protocol: "HTTPS",
      dstPort: 443,
      bytesIn: intBetween(rng, 1500, 6000),
      bytesOut: intBetween(rng, 170_000, 260_000),
      packets: intBetween(rng, 18, 40),
      durationMs: intBetween(rng, 3500, 8000),
      entropy: between(rng, 6.25, 6.7),
      intervalCv: between(rng, 0.4, 0.9),
      snippet: "",
    };
  }
  if (family === "malware") {
    return {
      protocol: "HTTPS",
      dstPort: 443,
      bytesIn: 880,
      bytesOut: 4200,
      packets: 14,
      durationMs: 2600,
      entropy: 6.1,
      intervalCv: 0.42,
      snippet: "MZ signature blob",
      srcIp: "155.31.171.33",
      place: UNKNOWN_PLACE,
    };
  }

  const roll = rng();
  const bulk = roll < 0.06;
  if (roll < 0.72) {
    return {
      protocol: "HTTPS",
      dstPort: 443,
      bytesIn: intBetween(rng, 800, 20_000),
      bytesOut: bulk ? intBetween(rng, 110_000, 150_000) : intBetween(rng, 1200, 62_000),
      packets: intBetween(rng, 6, 28),
      durationMs: intBetween(rng, 500, 6500),
      entropy: bulk ? between(rng, 4.7, 5.5) : between(rng, 3.3, 5.0),
      intervalCv: between(rng, 0.45, 1.25),
      snippet: "",
    };
  }
  if (roll < 0.86) {
    return {
      protocol: "HTTP",
      dstPort: 80,
      bytesIn: intBetween(rng, 400, 6000),
      bytesOut: intBetween(rng, 900, 24_000),
      packets: intBetween(rng, 4, 18),
      durationMs: intBetween(rng, 300, 4000),
      entropy: between(rng, 3.2, 4.6),
      intervalCv: between(rng, 0.4, 1.2),
      snippet: "GET /index.html HTTP/1.1",
    };
  }
  if (roll < 0.95) {
    return {
      protocol: "DNS",
      dstPort: 53,
      bytesIn: intBetween(rng, 80, 400),
      bytesOut: intBetween(rng, 90, 700),
      packets: intBetween(rng, 2, 6),
      durationMs: intBetween(rng, 40, 400),
      entropy: between(rng, 2.7, 3.7),
      intervalCv: between(rng, 0.5, 1.3),
      snippet: "cdn.example.com",
    };
  }
  return {
    protocol: "SSH",
    dstPort: 22,
    bytesIn: intBetween(rng, 400, 2000),
    bytesOut: intBetween(rng, 1500, 9000),
    packets: intBetween(rng, 4, 12),
    durationMs: intBetween(rng, 800, 5000),
    entropy: between(rng, 3.4, 4.6),
    intervalCv: between(rng, 0.4, 1.1),
    snippet: "SSH-2.0-OpenSSH",
  };
}

export function makeFlow(rng: () => number, ageMs: number, family: Family, now: number): RawFlow {
  const malicious = family !== "benign" && family !== "manual";
  const draft = draftFor(rng, family);
  const place = draft.place ?? pickPlace(rng, malicious);
  const srcIp =
    draft.srcIp ??
    (malicious && rng() < 0.04 ? "45.142.212.61" : publicIp(rng));
  return {
    id: nextId(),
    ts: now - ageMs,
    srcIp,
    dstIp: privateIp(rng),
    srcPort: intBetween(rng, 12000, 65000),
    dstPort: draft.dstPort,
    protocol: draft.protocol,
    bytesIn: draft.bytesIn,
    bytesOut: draft.bytesOut,
    packets: draft.packets,
    durationMs: draft.durationMs,
    entropy: Math.round(draft.entropy * 100) / 100,
    intervalCv: Math.round(draft.intervalCv * 1000) / 1000,
    country: place.country,
    countryCode: place.code,
    lat: place.lat,
    lon: place.lon,
    snippet: draft.snippet,
    truth: family === "benign" || family === "manual" ? (family === "manual" ? "unknown" : "normal") : "malicious",
    family,
  };
}

export function scriptedMalware(now: number): RawFlow {
  const rng = mulberry32(0x51a1);
  const flow = makeFlow(rng, 5000, "malware", now);
  return { ...flow, id: nextId(), truth: "malicious", family: "malware" };
}

export function buildDataset(now: number): RawFlow[] {
  const rng = mulberry32(0xc0ffee);
  const flows: RawFlow[] = [];
  const buckets = 22;
  for (let bucket = 0; bucket < buckets; bucket += 1) {
    const t = (bucket + 0.5) / buckets;
    const env = 0.2 + 0.8 * Math.exp(-0.5 * ((t - 0.62) / 0.2) ** 2);
    const count = Math.round(5 + env * 12);
    const ageEnd = (WINDOW_MS * (buckets - bucket)) / buckets;
    const ageStart = (WINDOW_MS * (buckets - bucket - 1)) / buckets;
    for (let i = 0; i < count; i += 1) {
      const age = between(rng, Math.max(ageStart, 25_000), Math.max(ageEnd, 26_000));
      const family = rng() < 0.05 + env * 0.16 ? pickAttack(rng) : "benign";
      flows.push(makeFlow(rng, age, family, now));
    }
  }
  flows.push(scriptedMalware(now));
  flows.sort((a, b) => a.ts - b.ts);
  return flows;
}

export function randomFlow(now: number): RawFlow {
  const rng = Math.random;
  const family = rng() < 0.86 ? "benign" : pickAttack(rng);
  return makeFlow(rng, 0, family, now);
}

export function craftedFlow(family: Family, now: number): RawFlow {
  return makeFlow(Math.random, 0, family, now);
}
