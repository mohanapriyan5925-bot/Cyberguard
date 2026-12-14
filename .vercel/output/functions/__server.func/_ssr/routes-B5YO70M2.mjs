import { i as __toESM } from "../_runtime.mjs";
import { K as require_react, b as require_jsx_runtime } from "../_libs/@tanstack/react-router+[...].mjs";
import { _ as Activity, a as ShieldAlert, c as Menu, d as Globe, f as Eye, g as ArrowDownRight, h as ArrowUpRight, i as ShieldCheck, l as LayoutDashboard, m as Ban, n as TriangleAlert, o as Settings, p as ChartLine, r as Shield, s as ScrollText, t as X, u as KeyRound } from "../_libs/lucide-react.mjs";
import { t as create } from "../_libs/zustand.mjs";
import { a as Area, c as Bar, d as Legend, i as XAxis, l as ResponsiveContainer, n as BarChart, o as Line, r as YAxis, s as CartesianGrid, t as ComposedChart, u as Tooltip } from "../_libs/recharts+[...].mjs";
//#region node_modules/.nitro/vite/services/ssr/assets/routes-B5YO70M2.js
var import_react = /* @__PURE__ */ __toESM(require_react());
var import_jsx_runtime = require_jsx_runtime();
function cn(...parts) {
	return parts.filter(Boolean).join(" ");
}
function pad(n) {
	return n.toString().padStart(2, "0");
}
function formatStamp(ts) {
	const date = new Date(ts);
	return `${pad(date.getUTCHours())}:${pad(date.getUTCMinutes())}:${pad(date.getUTCSeconds())} UTC`;
}
function formatAgo(ts, now) {
	const seconds = Math.max(0, Math.round((now - ts) / 1e3));
	if (seconds < 60) return `${seconds}s ago`;
	const minutes = Math.round(seconds / 60);
	if (minutes < 60) return `${minutes}m ago`;
	const hours = Math.round(minutes / 60);
	if (hours < 48) return `${hours}h ago`;
	return `${Math.round(hours / 24)}d ago`;
}
function formatBytes(n) {
	if (n < 1024) return `${Math.round(n)} B`;
	if (n < 1048576) return `${(n / 1024).toFixed(1)} KB`;
	return `${(n / 1048576).toFixed(2)} MB`;
}
function formatPct(n) {
	return `${(n * 100).toFixed(1)}%`;
}
function packetRate(packets, durationMs) {
	if (durationMs <= 0) return packets;
	return packets / durationMs * 1e3;
}
var ACTION_LABEL = {
	"allow-log": "Allow and log",
	"alert-flag": "Alert and flag",
	blocked: "Blocked"
};
var SEVERITY_LABEL = {
	low: "Low",
	medium: "Medium",
	high: "High",
	critical: "Critical"
};
var FAMILY_LABEL = {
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
	manual: "Analyst submission"
};
var FAMILY_SHORT = {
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
	manual: "Manual"
};
function headlineFor(signatures, verdict) {
	if (verdict === "normal") return "Normal traffic allowed and logged";
	if (signatures.some((item) => item.startsWith("Malware"))) return "Malware signature detected in network traffic";
	return signatures[0] ?? "Anomalous traffic flagged by the detection model";
}
var HOUR = 36e5;
var RANK = {
	low: 0,
	medium: 1,
	high: 2,
	critical: 3
};
function worstSeverity(flows) {
	return flows.reduce((current, flow) => {
		return RANK[flow.severity] > RANK[current] ? flow.severity : current;
	}, "low");
}
function inWindow(flows, now, startAgo, endAgo) {
	const start = now - startAgo;
	const end = now - endAgo;
	return flows.filter((flow) => flow.ts >= start && flow.ts < end);
}
function trend(current, previous) {
	if (previous === 0 && current === 0) return {
		text: "Steady vs last hour",
		direction: "flat"
	};
	if (previous === 0) return {
		text: "New this hour",
		direction: "up"
	};
	const pct = Math.round((current - previous) / previous * 100);
	if (pct === 0) return {
		text: "No change from last hour",
		direction: "flat"
	};
	return {
		text: `${Math.abs(pct)}% from last hour`,
		direction: pct > 0 ? "up" : "down"
	};
}
function qualityOf(flows) {
	let tp = 0;
	let fp = 0;
	let tn = 0;
	let fn = 0;
	for (const flow of flows) {
		if (flow.truth === "unknown") continue;
		const predicted = flow.verdict === "malicious";
		const actual = flow.truth === "malicious";
		if (predicted && actual) tp += 1;
		else if (predicted && !actual) fp += 1;
		else if (!predicted && !actual) tn += 1;
		else fn += 1;
	}
	const precision = tp + fp ? tp / (tp + fp) : 0;
	const recall = tp + fn ? tp / (tp + fn) : 0;
	const labeled = tp + fp + tn + fn;
	return {
		tp,
		fp,
		tn,
		fn,
		precision,
		recall,
		f1: precision + recall ? 2 * precision * recall / (precision + recall) : 0,
		fpr: fp + tn ? fp / (fp + tn) : 0,
		accuracy: labeled ? (tp + tn) / labeled : 0,
		labeled
	};
}
function dashboardOf(flows, now) {
	const day = inWindow(flows, now, 24 * HOUR, 0);
	const active = day.filter((flow) => flow.verdict === "malicious" && !flow.dismissed);
	const blocked = day.filter((flow) => flow.action === "blocked");
	const unread = day.filter((flow) => flow.verdict === "malicious" && !flow.read);
	const maliciousLast = inWindow(flows, now, HOUR, 0).filter((flow) => flow.verdict === "malicious").length;
	const maliciousPrev = inWindow(flows, now, 2 * HOUR, HOUR).filter((flow) => flow.verdict === "malicious").length;
	const blockedLast = inWindow(flows, now, HOUR, 0).filter((flow) => flow.action === "blocked").length;
	const blockedPrev = inWindow(flows, now, 2 * HOUR, HOUR).filter((flow) => flow.action === "blocked").length;
	const openCritical = active.filter((flow) => flow.severity === "critical").length;
	const health = Math.min(99.6, Math.max(80, 98.2 - Math.max(0, active.length - 1) * .5 - Math.max(0, openCritical - 1) * 1.2));
	const cpu = Math.min(99, Math.round(23 + Math.max(0, active.length - 1) * 2 + Math.max(0, openCritical - 1) * 3));
	const ram = Math.min(99, Math.round(45 + Math.max(0, active.length - 1)));
	let status = "secure";
	if (health < 90 || openCritical >= 4) status = "alert";
	else if (active.length > 3) status = "watch";
	return {
		active,
		blocked,
		unread,
		activeTrend: trend(maliciousLast, maliciousPrev),
		blockedTrend: trend(blockedLast, blockedPrev),
		health,
		cpu,
		ram,
		network: day.length > 0 ? "Active" : "Quiet",
		status
	};
}
function timelineOf(flows, now) {
	const span = 22 * HOUR;
	const buckets = 12;
	const size = span / buckets;
	const start = now - span;
	return Array.from({ length: buckets }, (_, index) => {
		const t0 = start + index * size;
		const slice = flows.filter((flow) => flow.ts >= t0 && flow.ts < t0 + size);
		const midpoint = t0 + size / 2;
		return {
			label: `${new Date(midpoint).getUTCHours().toString().padStart(2, "0")}:00`,
			traffic: slice.length,
			flagged: slice.filter((flow) => flow.verdict === "malicious").length,
			packets: slice.reduce((sum, flow) => sum + flow.packets, 0)
		};
	});
}
function originsOf(flows) {
	const map = /* @__PURE__ */ new Map();
	for (const flow of flows) {
		if (flow.verdict !== "malicious") continue;
		const current = map.get(flow.country) ?? {
			country: flow.country,
			code: flow.countryCode,
			lat: flow.lat,
			lon: flow.lon,
			count: 0
		};
		current.count += 1;
		map.set(flow.country, current);
	}
	return [...map.values()].sort((a, b) => b.count - a.count);
}
function familiesOf(flows) {
	const map = /* @__PURE__ */ new Map();
	for (const flow of flows) {
		if (flow.truth !== "malicious") continue;
		const current = map.get(flow.family) ?? {
			family: flow.family,
			label: FAMILY_SHORT[flow.family],
			total: 0,
			caught: 0,
			missed: 0
		};
		current.total += 1;
		if (flow.verdict === "malicious") current.caught += 1;
		else current.missed += 1;
		map.set(flow.family, current);
	}
	return [...map.values()].sort((a, b) => b.total - a.total);
}
var PLACES = [
	{
		country: "China",
		code: "CN",
		lat: 35.9,
		lon: 104.2,
		risk: .72
	},
	{
		country: "Russia",
		code: "RU",
		lat: 61.5,
		lon: 96,
		risk: .78
	},
	{
		country: "North Korea",
		code: "KP",
		lat: 40.3,
		lon: 127.5,
		risk: .92
	},
	{
		country: "Iran",
		code: "IR",
		lat: 32.4,
		lon: 53.7,
		risk: .74
	},
	{
		country: "Nigeria",
		code: "NG",
		lat: 9.1,
		lon: 8.7,
		risk: .58
	},
	{
		country: "Brazil",
		code: "BR",
		lat: -14.2,
		lon: -51.9,
		risk: .36
	},
	{
		country: "United States",
		code: "US",
		lat: 39.8,
		lon: -98.6,
		risk: .16
	},
	{
		country: "Germany",
		code: "DE",
		lat: 51.2,
		lon: 10.4,
		risk: .14
	},
	{
		country: "Netherlands",
		code: "NL",
		lat: 52.1,
		lon: 5.3,
		risk: .3
	},
	{
		country: "India",
		code: "IN",
		lat: 22.4,
		lon: 79.1,
		risk: .42
	},
	{
		country: "Vietnam",
		code: "VN",
		lat: 14.1,
		lon: 108.3,
		risk: .48
	},
	{
		country: "United Kingdom",
		code: "GB",
		lat: 54.2,
		lon: -2.5,
		risk: .15
	},
	{
		country: "Ukraine",
		code: "UA",
		lat: 49,
		lon: 31.4,
		risk: .4
	},
	{
		country: "Singapore",
		code: "SG",
		lat: 1.35,
		lon: 103.8,
		risk: .22
	}
];
var UNKNOWN_PLACE = {
	country: "Unknown",
	code: "??",
	lat: 14,
	lon: 54,
	risk: .5
};
function geoRisk(country) {
	if (country === "Unknown") return UNKNOWN_PLACE.risk;
	return PLACES.find((place) => place.country === country)?.risk ?? .3;
}
function findPlace(country) {
	if (country === "Unknown") return UNKNOWN_PLACE;
	return PLACES.find((place) => place.country === country) ?? UNKNOWN_PLACE;
}
/** Fixed origin so server and client render the same first frame. */
var ANCHOR = Date.UTC(2026, 11, 4, 10, 0, 0);
var WINDOW_MS = 792e5;
function mulberry32(seed) {
	let state = seed >>> 0;
	return () => {
		state = state + 1831565813 | 0;
		let t = Math.imul(state ^ state >>> 15, 1 | state);
		t = t + Math.imul(t ^ t >>> 7, 61 | t) ^ t;
		return ((t ^ t >>> 14) >>> 0) / 4294967296;
	};
}
var seq = 0;
function nextId() {
	seq += 1;
	return `f-${seq}`;
}
function between(rng, min, max) {
	return min + (max - min) * rng();
}
function intBetween(rng, min, max) {
	return Math.floor(between(rng, min, max + 1));
}
function pick(rng, items) {
	return items[Math.floor(rng() * items.length)];
}
function pickPlace(rng, malicious) {
	return pick(rng, PLACES.filter((place) => malicious ? place.risk >= .55 : place.risk <= .42));
}
function octet(rng, min, max) {
	return intBetween(rng, min, max);
}
function publicIp(rng) {
	return `${pick(rng, [
		23,
		37,
		45,
		51,
		66,
		77,
		80,
		91,
		103,
		112,
		141,
		185,
		193,
		203
	])}.${octet(rng, 0, 255)}.${octet(rng, 0, 255)}.${octet(rng, 1, 254)}`;
}
function privateIp(rng) {
	return `10.${octet(rng, 0, 12)}.${octet(rng, 1, 40)}.${octet(rng, 2, 250)}`;
}
var ATTACKS = [
	["exfil", 3],
	["dns-tunnel", 2],
	["scan", 3],
	["brute", 2],
	["sqli", 2],
	["beacon", 2],
	["flood", 1],
	["novel", 2]
];
function pickAttack(rng) {
	const total = ATTACKS.reduce((sum, item) => sum + item[1], 0);
	let roll = rng() * total;
	for (const [family, weight] of ATTACKS) {
		roll -= weight;
		if (roll <= 0) return family;
	}
	return "exfil";
}
function dnsLabel(rng, length) {
	const alphabet = "abcdefghijklmnopqrstuvwxyz234567";
	let value = "";
	for (let i = 0; i < length; i += 1) value += alphabet[intBetween(rng, 0, 31)];
	return value;
}
function draftFor(rng, family) {
	if (family === "exfil") return {
		protocol: rng() < .8 ? "HTTPS" : "TCP",
		dstPort: rng() < .75 ? 443 : 8443,
		bytesIn: intBetween(rng, 2e3, 18e3),
		bytesOut: intBetween(rng, 22e4, 9e5),
		packets: intBetween(rng, 40, 110),
		durationMs: intBetween(rng, 4e3, 18e3),
		entropy: between(rng, 7.25, 7.85),
		intervalCv: between(rng, .35, .9),
		snippet: ""
	};
	if (family === "dns-tunnel") return {
		protocol: "DNS",
		dstPort: 53,
		bytesIn: intBetween(rng, 400, 2400),
		bytesOut: intBetween(rng, 1400, 9e3),
		packets: intBetween(rng, 8, 22),
		durationMs: intBetween(rng, 2e3, 9e3),
		entropy: between(rng, 4.55, 5.7),
		intervalCv: between(rng, .2, .7),
		snippet: `${dnsLabel(rng, intBetween(rng, 48, 72))}.tunnel.example`
	};
	if (family === "scan") {
		const packets = intBetween(rng, 130, 210);
		return {
			protocol: "TCP",
			dstPort: intBetween(rng, 20, 9e3),
			bytesIn: intBetween(rng, 200, 1200),
			bytesOut: packets * intBetween(rng, 40, 70),
			packets,
			durationMs: intBetween(rng, 250, 360),
			entropy: between(rng, 2.1, 3.8),
			intervalCv: between(rng, .4, 1.1),
			snippet: ""
		};
	}
	if (family === "brute") return {
		protocol: "SSH",
		dstPort: 22,
		bytesIn: intBetween(rng, 800, 3e3),
		bytesOut: intBetween(rng, 3e3, 12e3),
		packets: intBetween(rng, 40, 90),
		durationMs: intBetween(rng, 2e3, 8e3),
		entropy: between(rng, 3.2, 4.8),
		intervalCv: between(rng, .15, .55),
		snippet: "SSH-2.0-OpenSSH Failed password"
	};
	if (family === "sqli") return {
		protocol: "HTTP",
		dstPort: 80,
		bytesIn: intBetween(rng, 600, 4e3),
		bytesOut: intBetween(rng, 1500, 8e3),
		packets: intBetween(rng, 6, 16),
		durationMs: intBetween(rng, 400, 2200),
		entropy: between(rng, 4.1, 5.4),
		intervalCv: between(rng, .4, 1),
		snippet: "GET /search?id=1' OR 1=1 UNION SELECT username, password FROM users"
	};
	if (family === "beacon") return {
		protocol: "TCP",
		dstPort: 4444,
		bytesIn: intBetween(rng, 200, 900),
		bytesOut: intBetween(rng, 1600, 5500),
		packets: intBetween(rng, 10, 22),
		durationMs: intBetween(rng, 3e4, 9e4),
		entropy: between(rng, 5.2, 6.2),
		intervalCv: between(rng, .015, .055),
		snippet: "beacon",
		srcIp: rng() < .25 ? "185.220.101.42" : void 0
	};
	if (family === "flood") {
		const packets = intBetween(rng, 1800, 3600);
		return {
			protocol: "TCP",
			dstPort: 80,
			bytesIn: intBetween(rng, 1e3, 8e3),
			bytesOut: packets * intBetween(rng, 40, 80),
			packets,
			durationMs: intBetween(rng, 800, 1400),
			entropy: between(rng, 1.4, 2.8),
			intervalCv: between(rng, .05, .2),
			snippet: ""
		};
	}
	if (family === "novel") return {
		protocol: "HTTPS",
		dstPort: 443,
		bytesIn: intBetween(rng, 1500, 6e3),
		bytesOut: intBetween(rng, 17e4, 26e4),
		packets: intBetween(rng, 18, 40),
		durationMs: intBetween(rng, 3500, 8e3),
		entropy: between(rng, 6.25, 6.7),
		intervalCv: between(rng, .4, .9),
		snippet: ""
	};
	if (family === "malware") return {
		protocol: "HTTPS",
		dstPort: 443,
		bytesIn: 880,
		bytesOut: 4200,
		packets: 14,
		durationMs: 2600,
		entropy: 6.1,
		intervalCv: .42,
		snippet: "MZ signature blob",
		srcIp: "155.31.171.33",
		place: UNKNOWN_PLACE
	};
	const roll = rng();
	const bulk = roll < .06;
	if (roll < .72) return {
		protocol: "HTTPS",
		dstPort: 443,
		bytesIn: intBetween(rng, 800, 2e4),
		bytesOut: bulk ? intBetween(rng, 11e4, 15e4) : intBetween(rng, 1200, 62e3),
		packets: intBetween(rng, 6, 28),
		durationMs: intBetween(rng, 500, 6500),
		entropy: bulk ? between(rng, 4.7, 5.5) : between(rng, 3.3, 5),
		intervalCv: between(rng, .45, 1.25),
		snippet: ""
	};
	if (roll < .86) return {
		protocol: "HTTP",
		dstPort: 80,
		bytesIn: intBetween(rng, 400, 6e3),
		bytesOut: intBetween(rng, 900, 24e3),
		packets: intBetween(rng, 4, 18),
		durationMs: intBetween(rng, 300, 4e3),
		entropy: between(rng, 3.2, 4.6),
		intervalCv: between(rng, .4, 1.2),
		snippet: "GET /index.html HTTP/1.1"
	};
	if (roll < .95) return {
		protocol: "DNS",
		dstPort: 53,
		bytesIn: intBetween(rng, 80, 400),
		bytesOut: intBetween(rng, 90, 700),
		packets: intBetween(rng, 2, 6),
		durationMs: intBetween(rng, 40, 400),
		entropy: between(rng, 2.7, 3.7),
		intervalCv: between(rng, .5, 1.3),
		snippet: "cdn.example.com"
	};
	return {
		protocol: "SSH",
		dstPort: 22,
		bytesIn: intBetween(rng, 400, 2e3),
		bytesOut: intBetween(rng, 1500, 9e3),
		packets: intBetween(rng, 4, 12),
		durationMs: intBetween(rng, 800, 5e3),
		entropy: between(rng, 3.4, 4.6),
		intervalCv: between(rng, .4, 1.1),
		snippet: "SSH-2.0-OpenSSH"
	};
}
function makeFlow(rng, ageMs, family, now) {
	const malicious = family !== "benign" && family !== "manual";
	const draft = draftFor(rng, family);
	const place = draft.place ?? pickPlace(rng, malicious);
	const srcIp = draft.srcIp ?? (malicious && rng() < .04 ? "45.142.212.61" : publicIp(rng));
	return {
		id: nextId(),
		ts: now - ageMs,
		srcIp,
		dstIp: privateIp(rng),
		srcPort: intBetween(rng, 12e3, 65e3),
		dstPort: draft.dstPort,
		protocol: draft.protocol,
		bytesIn: draft.bytesIn,
		bytesOut: draft.bytesOut,
		packets: draft.packets,
		durationMs: draft.durationMs,
		entropy: Math.round(draft.entropy * 100) / 100,
		intervalCv: Math.round(draft.intervalCv * 1e3) / 1e3,
		country: place.country,
		countryCode: place.code,
		lat: place.lat,
		lon: place.lon,
		snippet: draft.snippet,
		truth: family === "benign" || family === "manual" ? family === "manual" ? "unknown" : "normal" : "malicious",
		family
	};
}
function scriptedMalware(now) {
	return {
		...makeFlow(mulberry32(20897), 5e3, "malware", now),
		id: nextId(),
		truth: "malicious",
		family: "malware"
	};
}
function buildDataset(now) {
	const rng = mulberry32(12648430);
	const flows = [];
	const buckets = 22;
	for (let bucket = 0; bucket < buckets; bucket += 1) {
		const t = (bucket + .5) / buckets;
		const env = .2 + .8 * Math.exp(-.5 * ((t - .62) / .2) ** 2);
		const count = Math.round(5 + env * 12);
		const ageEnd = WINDOW_MS * (buckets - bucket) / buckets;
		const ageStart = WINDOW_MS * (buckets - bucket - 1) / buckets;
		for (let i = 0; i < count; i += 1) {
			const age = between(rng, Math.max(ageStart, 25e3), Math.max(ageEnd, 26e3));
			const family = rng() < .05 + env * .16 ? pickAttack(rng) : "benign";
			flows.push(makeFlow(rng, age, family, now));
		}
	}
	flows.push(scriptedMalware(now));
	flows.sort((a, b) => a.ts - b.ts);
	return flows;
}
function randomFlow(now) {
	const rng = Math.random;
	return makeFlow(rng, 0, rng() < .86 ? "benign" : pickAttack(rng), now);
}
function craftedFlow(family, now) {
	return makeFlow(Math.random, 0, family, now);
}
var IOC_IPS = /* @__PURE__ */ new Set([
	"155.31.171.33",
	"185.220.101.42",
	"45.142.212.61",
	"91.219.236.178"
]);
var BAD_PORTS = {
	4444: "Reverse-shell port 4444",
	1337: "Backdoor port 1337",
	31337: "Backdoor port 31337",
	6667: "IRC C2 port 6667"
};
var INJECTION = /(\bunion\s+select\b|' or\b|1\s*=\s*1|\.\.\/|<\s*script|cmd\.exe|\/etc\/passwd)/i;
/** Benign baseline the anomaly layer measures distance from. */
var BASELINE = {
	bytesOut: {
		mu: 22e3,
		sd: 26e3
	},
	pps: {
		mu: 14,
		sd: 22
	},
	entropy: {
		mu: 4.05,
		sd: .85
	},
	duration: {
		mu: 1800,
		sd: 2400
	},
	geo: {
		mu: .25,
		sd: .28
	}
};
var THRESHOLDS = [
	3.5,
	3,
	2.5,
	2.05,
	1.65
];
function thresholdFor(sensitivity) {
	return THRESHOLDS[Math.min(5, Math.max(1, Math.round(sensitivity))) - 1] ?? 2.5;
}
function zScore(value, mu, sd) {
	return (value - mu) / sd;
}
function ruleMatches(rule, flow) {
	const value = rule.value.trim().toLowerCase();
	if (!value) return false;
	if (rule.field === "srcIp") return flow.srcIp.toLowerCase() === value;
	if (rule.field === "country") return flow.country.toLowerCase() === value;
	if (rule.field === "protocol") return flow.protocol.toLowerCase() === value;
	return String(flow.dstPort) === rule.value.trim();
}
function severityFor(verdict, signatures, anomaly, threshold) {
	if (verdict === "normal") return "low";
	if (signatures.some((item) => /Malware|exfiltration|Injection|SYN flood|beacon/i.test(item)) || anomaly >= threshold + 1.5) return "critical";
	if (signatures.length > 0) return "high";
	return "medium";
}
function classify(flow, opts) {
	const pps = packetRate(flow.packets, flow.durationMs);
	const avgBytes = flow.bytesOut / Math.max(1, flow.packets);
	const contributions = [
		{
			feature: "Bytes out",
			z: zScore(flow.bytesOut, BASELINE.bytesOut.mu, BASELINE.bytesOut.sd)
		},
		{
			feature: "Packet rate",
			z: zScore(pps, BASELINE.pps.mu, BASELINE.pps.sd)
		},
		{
			feature: "Entropy",
			z: zScore(flow.entropy, BASELINE.entropy.mu, BASELINE.entropy.sd)
		},
		{
			feature: "Duration",
			z: zScore(flow.durationMs, BASELINE.duration.mu, BASELINE.duration.sd)
		},
		{
			feature: "Geo risk",
			z: zScore(geoRisk(flow.country), BASELINE.geo.mu, BASELINE.geo.sd)
		}
	].sort((a, b) => Math.abs(b.z) - Math.abs(a.z));
	const anomaly = Math.sqrt(contributions.reduce((sum, item) => sum + item.z * item.z, 0) / contributions.length);
	const threshold = thresholdFor(opts.sensitivity);
	const signatures = [];
	if (IOC_IPS.has(flow.srcIp)) signatures.push("Malware signature: known C2 address");
	const badPort = BAD_PORTS[flow.dstPort];
	if (badPort) signatures.push(badPort);
	if (flow.entropy >= 7.1 && flow.bytesOut >= 8e4) signatures.push("High-entropy bulk exfiltration");
	if (flow.protocol === "DNS" && flow.entropy >= 4.35 && flow.snippet.length >= 36) signatures.push("DNS tunneling pattern");
	if (pps >= 900 && avgBytes < 140) signatures.push("SYN flood packet rate");
	else if (pps >= 280 && avgBytes < 120) signatures.push("Port-scan packet rate");
	if (flow.dstPort === 22 && flow.packets >= 30 && flow.durationMs <= 12e3 && flow.bytesOut < 2e4) signatures.push("SSH brute-force cadence");
	if (INJECTION.test(flow.snippet)) signatures.push("Injection payload in request");
	if (flow.intervalCv < .08 && flow.packets >= 6 && flow.durationMs >= 15e3) signatures.push("Regular C2 beacon interval");
	const modelMalicious = signatures.length > 0 || anomaly >= threshold;
	let verdict = modelMalicious ? "malicious" : "normal";
	let action = verdict === "normal" ? "allow-log" : opts.autoContain || opts.contained ? "blocked" : "alert-flag";
	let ruleId = null;
	const deny = opts.rules.find((rule) => rule.enabled && rule.effect === "deny" && ruleMatches(rule, flow));
	const allow = opts.rules.find((rule) => rule.enabled && rule.effect === "allow" && ruleMatches(rule, flow));
	const reasons = [];
	if (deny) {
		verdict = "malicious";
		action = "blocked";
		ruleId = deny.id;
		reasons.push(`Deny rule blocked the flow (${deny.note}). An alert was raised and it was flagged.`);
	} else if (allow) {
		verdict = "normal";
		action = "allow-log";
		ruleId = allow.id;
		reasons.push(modelMalicious ? `Allow rule overrode the model (${allow.note}). Traffic is allowed and logged.` : `Allow rule matched (${allow.note}). Traffic is allowed and logged.`);
	} else if (verdict === "malicious" && (opts.contained || opts.autoContain)) {
		action = "blocked";
		reasons.push(opts.contained ? "Analyst contained the flow. It was blocked, alerted, and flagged." : "Auto-contain blocked the malicious flow, then alerted and flagged it.");
	} else if (verdict === "malicious") reasons.push("Malicious traffic is alerted and flagged.");
	else reasons.push("Normal traffic is allowed and logged.");
	for (const signature of signatures) reasons.push(`Signature · ${signature}`);
	const hot = contributions.filter((item) => item.z >= 1.8).map((item) => item.feature.toLowerCase());
	reasons.push(hot.length ? `Anomaly ${anomaly.toFixed(2)} vs threshold ${threshold.toFixed(2)} — elevated ${hot.join(", ")}.` : `Anomaly ${anomaly.toFixed(2)} vs threshold ${threshold.toFixed(2)}.`);
	let confidence;
	if (verdict === "malicious") {
		confidence = Math.min(.99, .66 + Math.min(.22, signatures.length * .07) + Math.min(.18, Math.max(0, anomaly - threshold) * .08));
		if (deny) confidence = Math.max(confidence, .92);
	} else if (allow && modelMalicious) confidence = .58;
	else confidence = Math.min(.99, Math.max(.62, 1 - anomaly / (threshold + 1.1)));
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
		ruleId
	};
}
function toRaw$1(flow) {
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
		family: flow.family
	};
}
function apply(flow, opts) {
	return {
		...flow,
		...classify(toRaw$1(flow), {
			...opts,
			contained: flow.contained
		})
	};
}
function recompute(flows, opts) {
	return flows.map((flow) => apply(flow, opts));
}
function defaultRules() {
	return [
		{
			id: "r-c2",
			enabled: false,
			effect: "deny",
			field: "srcIp",
			value: "155.31.171.33",
			note: "Known C2 from the open malware alert"
		},
		{
			id: "r-shell",
			enabled: false,
			effect: "deny",
			field: "dstPort",
			value: "4444",
			note: "Block reverse-shell port"
		},
		{
			id: "r-kp",
			enabled: false,
			effect: "deny",
			field: "country",
			value: "North Korea",
			note: "Deny high-risk origin"
		},
		{
			id: "r-dns",
			enabled: false,
			effect: "allow",
			field: "protocol",
			value: "DNS",
			note: "Allow DNS and override the model"
		}
	];
}
function decorateAll(raws, opts) {
	const flows = raws.map((raw) => ({
		...raw,
		...classify(raw, {
			...opts,
			contained: false
		}),
		read: true,
		dismissed: false,
		contained: false
	}));
	const openId = [...flows].reverse().find((flow) => flow.verdict === "malicious")?.id;
	return flows.map((flow) => ({
		...flow,
		dismissed: flow.verdict === "malicious" && flow.id !== openId
	}));
}
var initialOpts = {
	rules: defaultRules(),
	sensitivity: 3,
	autoContain: false
};
var useCyber = create((set, get) => ({
	...initialOpts,
	flows: decorateAll(buildDataset(ANCHOR), initialOpts),
	live: true,
	clock: ANCHOR,
	view: "overview",
	selectedId: null,
	mapFocus: null,
	setView: (view) => set({ view }),
	select: (selectedId) => set({
		selectedId,
		view: selectedId ? "logs" : get().view
	}),
	setMapFocus: (mapFocus) => set({
		mapFocus,
		view: "map"
	}),
	tick: (clock) => set({ clock }),
	setSensitivity: (sensitivity) => {
		const next = {
			...get(),
			sensitivity
		};
		set({
			sensitivity,
			flows: recompute(next.flows, next)
		});
	},
	setAutoContain: (autoContain) => {
		const next = {
			...get(),
			autoContain
		};
		set({
			autoContain,
			flows: recompute(next.flows, next)
		});
	},
	setLive: (live) => set({ live }),
	toggleRule: (id) => {
		const rules = get().rules.map((rule) => rule.id === id ? {
			...rule,
			enabled: !rule.enabled
		} : rule);
		const next = {
			...get(),
			rules
		};
		set({
			rules,
			flows: recompute(next.flows, next)
		});
	},
	addRule: (rule) => {
		const rules = [rule, ...get().rules];
		const next = {
			...get(),
			rules
		};
		set({
			rules,
			flows: recompute(next.flows, next)
		});
	},
	removeRule: (id) => {
		const rules = get().rules.filter((rule) => rule.id !== id);
		const next = {
			...get(),
			rules
		};
		set({
			rules,
			flows: recompute(next.flows, next)
		});
	},
	ingest: (raw) => {
		const state = get();
		const decision = classify(raw, {
			rules: state.rules,
			sensitivity: state.sensitivity,
			autoContain: state.autoContain,
			contained: false
		});
		const flow = {
			...raw,
			...decision,
			read: decision.verdict !== "malicious",
			dismissed: false,
			contained: false
		};
		set({ flows: [...state.flows, flow].slice(-520) });
	},
	markRead: (id) => set({ flows: get().flows.map((flow) => flow.id === id ? {
		...flow,
		read: true
	} : flow) }),
	markAllRead: () => set({ flows: get().flows.map((flow) => ({
		...flow,
		read: true
	})) }),
	dismiss: (id) => set({ flows: get().flows.map((flow) => flow.id === id ? {
		...flow,
		dismissed: true,
		read: true
	} : flow) }),
	contain: (id) => {
		set({ flows: recompute(get().flows.map((flow) => flow.id === id ? {
			...flow,
			contained: true,
			read: true
		} : flow), get()) });
	},
	reset: () => {
		const now = Date.now();
		const opts = {
			rules: defaultRules(),
			sensitivity: 3,
			autoContain: false
		};
		set({
			...opts,
			flows: decorateAll(buildDataset(now), opts),
			live: true,
			clock: now,
			selectedId: null,
			mapFocus: null
		});
	}
}));
var shifted = false;
function shiftTimelineToNow() {
	if (shifted) return;
	shifted = true;
	const delta = Date.now() - ANCHOR;
	if (delta === 0) return;
	useCyber.setState((state) => ({
		clock: state.clock + delta,
		flows: state.flows.map((flow) => ({
			...flow,
			ts: flow.ts + delta
		}))
	}));
}
var SEVERITY_TONE = {
	low: "bg-ok/15 text-ok",
	medium: "bg-warn/15 text-warn",
	high: "bg-brand/15 text-brand",
	critical: "bg-brand/20 text-brand"
};
function SeverityBadge({ severity }) {
	return /* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", {
		className: cn("inline-flex items-center rounded-md px-2 py-0.5 text-xs font-semibold tracking-wide uppercase", SEVERITY_TONE[severity]),
		children: SEVERITY_LABEL[severity]
	});
}
function Panel({ title, action, children, className }) {
	return /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("section", {
		className: cn("rounded-xl border border-border bg-surface shadow-card", className),
		children: [/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("header", {
			className: "flex items-center justify-between gap-3 px-4 pt-4",
			children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("h2", {
				className: "text-sm font-semibold",
				children: title
			}), action]
		}), /* @__PURE__ */ (0, import_jsx_runtime.jsx)("div", {
			className: "px-4 pt-3 pb-4",
			children
		})]
	});
}
function Button({ variant = "ghost", className, type = "button", ...props }) {
	return /* @__PURE__ */ (0, import_jsx_runtime.jsx)("button", {
		type,
		className: cn("inline-flex min-h-11 items-center justify-center gap-2 rounded-lg px-3 text-sm font-medium transition-colors disabled:opacity-50", variant === "solid" && "bg-brand text-fg hover:bg-brand/90", variant === "ghost" && "border border-border bg-surface-2 text-fg hover:bg-elevated", variant === "quiet" && "text-muted hover:bg-surface-2 hover:text-fg", className),
		...props
	});
}
function Field({ label, children }) {
	return /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("label", {
		className: "flex flex-col gap-1 text-xs text-muted",
		children: [label, children]
	});
}
var controlClass = "min-h-11 rounded-lg border border-border bg-bg px-3 text-sm text-fg outline-none focus-visible:border-brand";
var STATUS = {
	secure: {
		label: "System secure",
		dot: "bg-ok",
		text: "text-ok"
	},
	watch: {
		label: "Monitoring threats",
		dot: "bg-warn",
		text: "text-warn"
	},
	alert: {
		label: "Threats detected",
		dot: "bg-brand pulse-dot",
		text: "text-brand"
	}
};
function PageHeader({ title, subtitle, status = "secure" }) {
	const tone = STATUS[status];
	return /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("header", {
		className: "mb-4 flex flex-wrap items-start justify-between gap-3 rounded-xl border border-border bg-surface px-4 py-4 shadow-card",
		children: [/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
			className: "min-w-0",
			children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("h1", {
				className: "text-xl font-semibold text-balance",
				children: title
			}), /* @__PURE__ */ (0, import_jsx_runtime.jsx)("p", {
				className: "mt-1 max-w-xl text-sm text-pretty text-muted",
				children: subtitle
			})]
		}), /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("p", {
			className: cn("flex items-center gap-2 text-sm font-medium", tone.text),
			children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", { className: cn("size-2 rounded-full", tone.dot) }), tone.label]
		})]
	});
}
var FIELDS = [
	{
		id: "srcIp",
		label: "Source IP"
	},
	{
		id: "country",
		label: "Country"
	},
	{
		id: "dstPort",
		label: "Destination port"
	},
	{
		id: "protocol",
		label: "Protocol"
	}
];
function AccessView() {
	const rules = useCyber((state) => state.rules);
	const flows = useCyber((state) => state.flows);
	const clock = useCyber((state) => state.clock);
	const toggleRule = useCyber((state) => state.toggleRule);
	const addRule = useCyber((state) => state.addRule);
	const removeRule = useCyber((state) => state.removeRule);
	const board = (0, import_react.useMemo)(() => dashboardOf(flows, clock), [flows, clock]);
	const [effect, setEffect] = (0, import_react.useState)("deny");
	const [field, setField] = (0, import_react.useState)("srcIp");
	const [value, setValue] = (0, import_react.useState)("");
	const [note, setNote] = (0, import_react.useState)("");
	function submit() {
		const trimmed = value.trim();
		if (!trimmed) return;
		addRule({
			id: `rule-${Date.now()}`,
			enabled: true,
			effect,
			field,
			value: trimmed,
			note: note.trim() || (effect === "deny" ? "Analyst deny" : "Analyst allow")
		});
		setValue("");
		setNote("");
	}
	return /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", { children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)(PageHeader, {
		title: "Access Control",
		subtitle: "Allow rules pass the flow and log it. Deny rules alert, flag, and block — even if the model was unsure.",
		status: board.status
	}), /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
		className: "grid gap-4 lg:grid-cols-[1fr_18rem]",
		children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("ul", {
			className: "flex flex-col gap-3",
			children: rules.map((rule) => {
				const hits = flows.filter((flow) => flow.ruleId === rule.id).length;
				return /* @__PURE__ */ (0, import_jsx_runtime.jsx)("li", {
					className: "rounded-xl border border-border bg-surface p-4 shadow-card",
					children: /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
						className: "flex flex-wrap items-start justify-between gap-3",
						children: [/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
							className: "min-w-0",
							children: [
								/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("p", {
									className: "text-sm font-medium",
									children: [
										rule.effect === "deny" ? "Deny" : "Allow",
										" ",
										FIELDS.find((item) => item.id === rule.field)?.label,
										" ",
										/* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", {
											className: "font-mono",
											children: rule.value
										})
									]
								}),
								/* @__PURE__ */ (0, import_jsx_runtime.jsx)("p", {
									className: "mt-1 text-sm text-pretty text-muted",
									children: rule.note
								}),
								/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("p", {
									className: "mt-2 text-xs text-faint",
									children: [hits, " matching flows in this window"]
								})
							]
						}), /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
							className: "flex items-center gap-2",
							children: [/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("button", {
								type: "button",
								role: "switch",
								"aria-checked": rule.enabled,
								onClick: () => toggleRule(rule.id),
								className: `relative h-7 w-12 rounded-full ${rule.enabled ? "bg-brand" : "bg-elevated"}`,
								children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", {
									className: "sr-only",
									children: rule.enabled ? "Disable rule" : "Enable rule"
								}), /* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", { className: `absolute top-0.5 size-6 rounded-full bg-fg ${rule.enabled ? "left-5" : "left-0.5"}` })]
							}), /* @__PURE__ */ (0, import_jsx_runtime.jsx)(Button, {
								variant: "quiet",
								onClick: () => removeRule(rule.id),
								children: "Remove"
							})]
						})]
					})
				}, rule.id);
			})
		}), /* @__PURE__ */ (0, import_jsx_runtime.jsx)(Panel, {
			title: "New rule",
			children: /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
				className: "flex flex-col gap-3",
				children: [
					/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Field, {
						label: "Effect",
						children: /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("select", {
							className: controlClass,
							value: effect,
							onChange: (event) => setEffect(event.target.value),
							children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("option", {
								value: "deny",
								children: "Deny · alert, flag, block"
							}), /* @__PURE__ */ (0, import_jsx_runtime.jsx)("option", {
								value: "allow",
								children: "Allow · allow and log"
							})]
						})
					}),
					/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Field, {
						label: "Match",
						children: /* @__PURE__ */ (0, import_jsx_runtime.jsx)("select", {
							className: controlClass,
							value: field,
							onChange: (event) => setField(event.target.value),
							children: FIELDS.map((item) => /* @__PURE__ */ (0, import_jsx_runtime.jsx)("option", {
								value: item.id,
								children: item.label
							}, item.id))
						})
					}),
					/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Field, {
						label: "Value",
						children: /* @__PURE__ */ (0, import_jsx_runtime.jsx)("input", {
							className: controlClass,
							value,
							onChange: (event) => setValue(event.target.value),
							placeholder: "155.31.171.33"
						})
					}),
					/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Field, {
						label: "Note",
						children: /* @__PURE__ */ (0, import_jsx_runtime.jsx)("input", {
							className: controlClass,
							value: note,
							onChange: (event) => setNote(event.target.value),
							placeholder: "Why this rule exists"
						})
					}),
					/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Button, {
						variant: "solid",
						onClick: submit,
						disabled: !value.trim(),
						children: "Add rule"
					}),
					/* @__PURE__ */ (0, import_jsx_runtime.jsx)("p", {
						className: "text-xs text-pretty text-muted",
						children: "An allow rule short-circuits the model. Use it for known-good paths, not for everything on port 443."
					})
				]
			})
		})]
	})] });
}
function useSized() {
	const ref = (0, import_react.useRef)(null);
	const [ready, setReady] = (0, import_react.useState)(false);
	(0, import_react.useEffect)(() => {
		const el = ref.current;
		if (!el) return;
		const update = () => setReady(el.clientWidth > 20 && el.clientHeight > 20);
		update();
		const observer = new ResizeObserver(update);
		observer.observe(el);
		return () => observer.disconnect();
	}, []);
	return [ref, ready];
}
function Frame({ className, children }) {
	const [ref, ready] = useSized();
	return /* @__PURE__ */ (0, import_jsx_runtime.jsx)("div", {
		ref,
		className,
		children: ready ? children : /* @__PURE__ */ (0, import_jsx_runtime.jsx)("div", { className: "h-full w-full rounded-lg bg-bg" })
	});
}
function ChartTip({ active, payload, label }) {
	if (!active || !payload?.length) return null;
	return /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
		className: "rounded-lg border border-border bg-elevated px-3 py-2 text-xs",
		children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("p", {
			className: "mb-1 text-muted",
			children: label
		}), payload.map((row) => /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("p", {
			style: { color: row.color },
			children: [
				row.name,
				": ",
				row.value
			]
		}, String(row.dataKey)))]
	});
}
var tick = {
	fill: "var(--color-faint)",
	fontSize: 11
};
function TimelineChart({ data }) {
	return /* @__PURE__ */ (0, import_jsx_runtime.jsx)(Frame, {
		className: "h-56 w-full min-w-0",
		children: /* @__PURE__ */ (0, import_jsx_runtime.jsx)(ResponsiveContainer, {
			width: "100%",
			height: "100%",
			children: /* @__PURE__ */ (0, import_jsx_runtime.jsxs)(ComposedChart, {
				data,
				margin: {
					top: 8,
					right: 4,
					left: -18,
					bottom: 0
				},
				children: [
					/* @__PURE__ */ (0, import_jsx_runtime.jsx)("defs", { children: /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("linearGradient", {
						id: "trafficFill",
						x1: "0",
						y1: "0",
						x2: "0",
						y2: "1",
						children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("stop", {
							offset: "0%",
							stopColor: "var(--color-ok)",
							stopOpacity: .45
						}), /* @__PURE__ */ (0, import_jsx_runtime.jsx)("stop", {
							offset: "100%",
							stopColor: "var(--color-ok)",
							stopOpacity: .02
						})]
					}) }),
					/* @__PURE__ */ (0, import_jsx_runtime.jsx)(CartesianGrid, {
						stroke: "var(--color-border)",
						vertical: false
					}),
					/* @__PURE__ */ (0, import_jsx_runtime.jsx)(XAxis, {
						dataKey: "label",
						tick,
						axisLine: false,
						tickLine: false,
						interval: 1
					}),
					/* @__PURE__ */ (0, import_jsx_runtime.jsx)(YAxis, {
						yAxisId: "left",
						tick,
						axisLine: false,
						tickLine: false,
						width: 36
					}),
					/* @__PURE__ */ (0, import_jsx_runtime.jsx)(YAxis, {
						yAxisId: "right",
						orientation: "right",
						tick,
						axisLine: false,
						tickLine: false,
						width: 28
					}),
					/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Tooltip, { content: /* @__PURE__ */ (0, import_jsx_runtime.jsx)(ChartTip, {}) }),
					/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Area, {
						yAxisId: "left",
						type: "monotone",
						dataKey: "traffic",
						name: "Traffic",
						stroke: "var(--color-ok)",
						fill: "url(#trafficFill)",
						strokeWidth: 2,
						dot: false,
						isAnimationActive: false
					}),
					/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Line, {
						yAxisId: "right",
						type: "monotone",
						dataKey: "flagged",
						name: "Flagged",
						stroke: "var(--color-brand)",
						strokeWidth: 2,
						dot: false,
						isAnimationActive: false
					})
				]
			})
		})
	});
}
function NetworkChart({ data }) {
	return /* @__PURE__ */ (0, import_jsx_runtime.jsx)(Frame, {
		className: "h-52 w-full min-w-0",
		children: /* @__PURE__ */ (0, import_jsx_runtime.jsx)(ResponsiveContainer, {
			width: "100%",
			height: "100%",
			children: /* @__PURE__ */ (0, import_jsx_runtime.jsxs)(ComposedChart, {
				data,
				margin: {
					top: 8,
					right: 8,
					left: -12,
					bottom: 0
				},
				children: [
					/* @__PURE__ */ (0, import_jsx_runtime.jsx)(CartesianGrid, {
						stroke: "var(--color-border)",
						vertical: false
					}),
					/* @__PURE__ */ (0, import_jsx_runtime.jsx)(XAxis, {
						dataKey: "label",
						tick,
						axisLine: false,
						tickLine: false,
						interval: 1
					}),
					/* @__PURE__ */ (0, import_jsx_runtime.jsx)(YAxis, {
						tick,
						axisLine: false,
						tickLine: false,
						width: 40
					}),
					/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Tooltip, { content: /* @__PURE__ */ (0, import_jsx_runtime.jsx)(ChartTip, {}) }),
					/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Line, {
						type: "monotone",
						dataKey: "packets",
						name: "Packets",
						stroke: "var(--color-fg)",
						strokeWidth: 2,
						dot: false,
						isAnimationActive: false
					})
				]
			})
		})
	});
}
function FamilyChart({ data }) {
	return /* @__PURE__ */ (0, import_jsx_runtime.jsx)(Frame, {
		className: "h-64 w-full min-w-0",
		children: /* @__PURE__ */ (0, import_jsx_runtime.jsx)(ResponsiveContainer, {
			width: "100%",
			height: "100%",
			children: /* @__PURE__ */ (0, import_jsx_runtime.jsxs)(BarChart, {
				data,
				layout: "vertical",
				margin: {
					top: 4,
					right: 8,
					left: 8,
					bottom: 0
				},
				children: [
					/* @__PURE__ */ (0, import_jsx_runtime.jsx)(XAxis, {
						type: "number",
						tick,
						axisLine: false,
						tickLine: false
					}),
					/* @__PURE__ */ (0, import_jsx_runtime.jsx)(YAxis, {
						type: "category",
						dataKey: "label",
						width: 84,
						tick,
						axisLine: false,
						tickLine: false
					}),
					/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Tooltip, { content: /* @__PURE__ */ (0, import_jsx_runtime.jsx)(ChartTip, {}) }),
					/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Legend, { wrapperStyle: {
						fontSize: 12,
						color: "var(--color-muted)"
					} }),
					/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Bar, {
						dataKey: "caught",
						name: "Caught",
						stackId: "a",
						fill: "var(--color-brand)",
						isAnimationActive: false
					}),
					/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Bar, {
						dataKey: "missed",
						name: "Missed",
						stackId: "a",
						fill: "var(--color-border)",
						isAnimationActive: false
					})
				]
			})
		})
	});
}
function downloadReport(rows) {
	const blob = new Blob([rows], { type: "text/csv" });
	const url = URL.createObjectURL(blob);
	const link = document.createElement("a");
	link.href = url;
	link.download = "cyberguard-threat-report.csv";
	link.click();
	URL.revokeObjectURL(url);
}
function Analytics() {
	const flows = useCyber((state) => state.flows);
	const clock = useCyber((state) => state.clock);
	const select = useCyber((state) => state.select);
	const [query, setQuery] = (0, import_react.useState)("");
	const board = (0, import_react.useMemo)(() => dashboardOf(flows, clock), [flows, clock]);
	const quality = (0, import_react.useMemo)(() => qualityOf(flows), [flows]);
	const families = (0, import_react.useMemo)(() => familiesOf(flows), [flows]);
	const attacks = (0, import_react.useMemo)(() => {
		const needle = query.trim().toLowerCase();
		return [...flows].reverse().filter((flow) => flow.verdict === "malicious" || flow.truth === "malicious").filter((flow) => {
			if (!needle) return true;
			return `${flow.srcIp} ${flow.country} ${flow.family} ${flow.signatures.join(" ")}`.toLowerCase().includes(needle);
		}).slice(0, 40);
	}, [flows, query]);
	function exportCsv() {
		downloadReport(["time,src,country,protocol,port,family,verdict,action,severity,anomaly,confidence,signatures", ...flows.filter((flow) => flow.verdict === "malicious").map((flow) => [
			new Date(flow.ts).toISOString(),
			flow.srcIp,
			flow.country,
			flow.protocol,
			flow.dstPort,
			flow.family,
			flow.verdict,
			flow.action,
			flow.severity,
			flow.anomaly.toFixed(2),
			flow.confidence.toFixed(2),
			`"${flow.signatures.join("; ")}"`
		].join(","))].join("\n"));
	}
	return /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", { children: [
		/* @__PURE__ */ (0, import_jsx_runtime.jsx)(PageHeader, {
			title: "Security Analytics",
			subtitle: "Threat reports, attack history, and how often the model is right.",
			status: board.status
		}),
		/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
			className: "mb-4 grid grid-cols-2 gap-3 lg:grid-cols-4",
			children: [
				/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Tile, {
					label: "Open threats",
					value: String(board.active.length)
				}),
				/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Tile, {
					label: "Caught",
					value: formatPct(quality.recall)
				}),
				/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Tile, {
					label: "Precision",
					value: formatPct(quality.precision)
				}),
				/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Tile, {
					label: "Blocked",
					value: String(board.blocked.length)
				})
			]
		}),
		/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
			className: "grid gap-4 lg:grid-cols-2",
			children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Panel, {
				title: "Attacks by family",
				children: /* @__PURE__ */ (0, import_jsx_runtime.jsx)(FamilyChart, { data: families })
			}), /* @__PURE__ */ (0, import_jsx_runtime.jsxs)(Panel, {
				title: "Report",
				children: [/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("p", {
					className: "text-sm text-pretty text-muted",
					children: [
						quality.labeled,
						" labeled flows in the window. The engine caught ",
						quality.tp,
						" attacks and allowed",
						" ",
						quality.tn,
						" benign flows. ",
						quality.fn,
						" attacks were missed and ",
						quality.fp,
						" benign flows were flagged. Mean F1 is ",
						formatPct(quality.f1),
						"."
					]
				}), /* @__PURE__ */ (0, import_jsx_runtime.jsx)(Button, {
					className: "mt-4",
					variant: "solid",
					onClick: exportCsv,
					children: "Download threat report"
				})]
			})]
		}),
		/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Panel, {
			className: "mt-4",
			title: "Attack history",
			action: /* @__PURE__ */ (0, import_jsx_runtime.jsx)("input", {
				value: query,
				onChange: (event) => setQuery(event.target.value),
				placeholder: "Filter IP, country, family",
				"aria-label": "Filter attack history",
				className: "min-h-11 w-full rounded-lg border border-border bg-bg px-3 text-sm sm:w-64"
			}),
			children: attacks.length === 0 ? /* @__PURE__ */ (0, import_jsx_runtime.jsx)("p", {
				className: "text-sm text-muted",
				children: "No attacks match that filter."
			}) : /* @__PURE__ */ (0, import_jsx_runtime.jsx)("ul", {
				className: "flex flex-col gap-2",
				children: attacks.map((flow) => /* @__PURE__ */ (0, import_jsx_runtime.jsx)("li", { children: /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("button", {
					type: "button",
					onClick: () => select(flow.id),
					className: "grid w-full gap-1 rounded-lg border border-border bg-bg px-3 py-3 text-left sm:grid-cols-[9rem_1fr_auto]",
					children: [
						/* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", {
							className: "font-mono text-xs text-muted",
							children: formatStamp(flow.ts)
						}),
						/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("span", { children: [/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("span", {
							className: "block text-sm",
							children: [
								FAMILY_LABEL[flow.family],
								" · ",
								flow.country
							]
						}), /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("span", {
							className: "font-mono text-xs break-all text-faint",
							children: [
								flow.srcIp,
								" · ",
								flow.protocol,
								"/",
								flow.dstPort
							]
						})] }),
						/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("span", {
							className: "flex items-center gap-2",
							children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)(SeverityBadge, { severity: flow.severity }), /* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", {
								className: "text-xs text-muted",
								children: ACTION_LABEL[flow.action]
							})]
						})
					]
				}) }, flow.id))
			})
		})
	] });
}
function Tile({ label, value }) {
	return /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("article", {
		className: "rounded-xl border border-border bg-surface px-4 py-3 shadow-card",
		children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("p", {
			className: "text-xs text-muted",
			children: label
		}), /* @__PURE__ */ (0, import_jsx_runtime.jsx)("p", {
			className: "mt-1 text-2xl font-semibold tabular-nums",
			children: value
		})]
	});
}
function barTone(z) {
	const mag = Math.abs(z);
	if (mag >= 3) return "bg-brand";
	if (mag >= 1.8) return "bg-warn";
	return "bg-ok";
}
function FlowDetail({ flow, actionable = true }) {
	const contain = useCyber((state) => state.contain);
	const dismiss = useCyber((state) => state.dismiss);
	const markRead = useCyber((state) => state.markRead);
	return /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("article", {
		className: "rounded-xl border border-border bg-surface p-4 shadow-card",
		children: [
			/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
				className: "flex flex-wrap items-start justify-between gap-3",
				children: [/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
					className: "min-w-0",
					children: [
						/* @__PURE__ */ (0, import_jsx_runtime.jsx)("p", {
							className: "text-xs tracking-wide text-muted uppercase",
							children: "Engine decision"
						}),
						/* @__PURE__ */ (0, import_jsx_runtime.jsx)("h3", {
							className: "mt-1 text-lg font-semibold text-balance",
							children: headlineFor(flow.signatures, flow.verdict)
						}),
						/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("p", {
							className: "mt-1 font-mono text-xs break-all text-muted",
							children: [
								flow.srcIp,
								" → ",
								flow.dstIp,
								":",
								flow.dstPort,
								" · ",
								formatStamp(flow.ts)
							]
						})
					]
				}), /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
					className: "flex flex-wrap items-center gap-2",
					children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)(SeverityBadge, { severity: flow.severity }), /* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", {
						className: "rounded-md bg-elevated px-2 py-1 text-xs font-semibold tracking-wide uppercase",
						children: ACTION_LABEL[flow.action]
					})]
				})]
			}),
			/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("dl", {
				className: "mt-4 grid grid-cols-2 gap-3 text-sm sm:grid-cols-4",
				children: [
					/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", { children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("dt", {
						className: "text-xs text-muted",
						children: "Anomaly"
					}), /* @__PURE__ */ (0, import_jsx_runtime.jsx)("dd", {
						className: "font-mono tabular-nums",
						children: flow.anomaly.toFixed(2)
					})] }),
					/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", { children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("dt", {
						className: "text-xs text-muted",
						children: "Threshold"
					}), /* @__PURE__ */ (0, import_jsx_runtime.jsx)("dd", {
						className: "font-mono tabular-nums",
						children: flow.threshold.toFixed(2)
					})] }),
					/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", { children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("dt", {
						className: "text-xs text-muted",
						children: "Confidence"
					}), /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("dd", {
						className: "font-mono tabular-nums",
						children: [Math.round(flow.confidence * 100), "%"]
					})] }),
					/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", { children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("dt", {
						className: "text-xs text-muted",
						children: "Label"
					}), /* @__PURE__ */ (0, import_jsx_runtime.jsx)("dd", { children: flow.truth === "unknown" ? "Unlabeled" : `${flow.truth} · ${FAMILY_LABEL[flow.family]}` })] }),
					/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", { children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("dt", {
						className: "text-xs text-muted",
						children: "Bytes out"
					}), /* @__PURE__ */ (0, import_jsx_runtime.jsx)("dd", {
						className: "font-mono tabular-nums",
						children: formatBytes(flow.bytesOut)
					})] }),
					/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", { children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("dt", {
						className: "text-xs text-muted",
						children: "Packet rate"
					}), /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("dd", {
						className: "font-mono tabular-nums",
						children: [packetRate(flow.packets, flow.durationMs).toFixed(1), " /s"]
					})] }),
					/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", { children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("dt", {
						className: "text-xs text-muted",
						children: "Entropy"
					}), /* @__PURE__ */ (0, import_jsx_runtime.jsx)("dd", {
						className: "font-mono tabular-nums",
						children: flow.entropy.toFixed(2)
					})] }),
					/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", { children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("dt", {
						className: "text-xs text-muted",
						children: "Origin"
					}), /* @__PURE__ */ (0, import_jsx_runtime.jsx)("dd", { children: flow.country })] })
				]
			}),
			flow.snippet ? /* @__PURE__ */ (0, import_jsx_runtime.jsx)("p", {
				className: "mt-3 rounded-lg bg-bg px-3 py-2 font-mono text-xs break-all text-muted",
				children: flow.snippet
			}) : null,
			/* @__PURE__ */ (0, import_jsx_runtime.jsx)("ul", {
				className: "mt-4 flex flex-col gap-2",
				children: flow.reasons.map((reason) => /* @__PURE__ */ (0, import_jsx_runtime.jsx)("li", {
					className: "text-sm text-pretty text-muted",
					children: reason
				}, reason))
			}),
			/* @__PURE__ */ (0, import_jsx_runtime.jsx)("div", {
				className: "mt-4 flex flex-col gap-2",
				children: flow.contributions.map((item) => /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
					className: "grid grid-cols-[7rem_1fr_3rem] items-center gap-2 text-xs",
					children: [
						/* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", {
							className: "text-muted",
							children: item.feature
						}),
						/* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", {
							className: "h-1.5 rounded-full bg-bg",
							children: /* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", {
								className: `block h-full rounded-full ${barTone(item.z)}`,
								style: { width: `${Math.min(100, Math.abs(item.z) / 6 * 100)}%` }
							})
						}),
						/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("span", {
							className: "text-right font-mono tabular-nums text-faint",
							children: [item.z >= 0 ? "+" : "", item.z.toFixed(1)]
						})
					]
				}, item.feature))
			}),
			actionable && flow.verdict === "malicious" ? /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
				className: "mt-4 flex flex-wrap gap-2",
				children: [
					/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Button, {
						variant: "solid",
						onClick: () => contain(flow.id),
						disabled: flow.action === "blocked",
						children: "Contain"
					}),
					/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Button, {
						onClick: () => dismiss(flow.id),
						disabled: flow.dismissed,
						children: "Dismiss alert"
					}),
					/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Button, {
						variant: "quiet",
						onClick: () => markRead(flow.id),
						disabled: flow.read,
						children: "Mark read"
					})
				]
			}) : null
		]
	});
}
var PROTOCOLS = [
	"HTTPS",
	"HTTP",
	"DNS",
	"SSH",
	"TCP",
	"UDP"
];
var EMPTY = {
	protocol: "HTTPS",
	dstPort: "443",
	bytesOut: "24000",
	packets: "12",
	durationMs: "1800",
	entropy: "4.1",
	country: "Germany",
	srcIp: "104.18.22.14",
	snippet: ""
};
var PRESETS = [
	{
		id: "https",
		label: "Normal HTTPS",
		draft: EMPTY
	},
	{
		id: "exfil",
		label: "Exfiltration",
		draft: {
			protocol: "HTTPS",
			dstPort: "443",
			bytesOut: "480000",
			packets: "64",
			durationMs: "9000",
			entropy: "7.6",
			country: "Russia",
			srcIp: "91.240.12.8",
			snippet: ""
		}
	},
	{
		id: "tunnel",
		label: "DNS tunnel",
		draft: {
			protocol: "DNS",
			dstPort: "53",
			bytesOut: "4200",
			packets: "14",
			durationMs: "4000",
			entropy: "5.1",
			country: "Iran",
			srcIp: "185.12.44.9",
			snippet: "mfzwk4tbnz2gs3tbnzqws3banzxw443f.tunnel.example"
		}
	},
	{
		id: "novel",
		label: "Novel anomaly",
		draft: {
			protocol: "HTTPS",
			dstPort: "443",
			bytesOut: "210000",
			packets: "28",
			durationMs: "5000",
			entropy: "6.4",
			country: "China",
			srcIp: "103.44.20.17",
			snippet: ""
		}
	},
	{
		id: "sqli",
		label: "SQL injection",
		draft: {
			protocol: "HTTP",
			dstPort: "80",
			bytesOut: "2400",
			packets: "8",
			durationMs: "700",
			entropy: "4.4",
			country: "Nigeria",
			srcIp: "41.58.12.90",
			snippet: "GET /search?id=1' OR 1=1 UNION SELECT password FROM users"
		}
	}
];
function toRaw(draft) {
	const place = findPlace(draft.country);
	return {
		id: `inspect-${draft.srcIp}`,
		ts: Date.now(),
		srcIp: draft.srcIp.trim() || "0.0.0.0",
		dstIp: "10.0.4.12",
		srcPort: 51422,
		dstPort: Number(draft.dstPort) || 0,
		protocol: draft.protocol,
		bytesIn: 1200,
		bytesOut: Number(draft.bytesOut) || 0,
		packets: Number(draft.packets) || 1,
		durationMs: Number(draft.durationMs) || 1,
		entropy: Number(draft.entropy) || 0,
		intervalCv: .6,
		country: place.country,
		countryCode: place.code,
		lat: place.lat,
		lon: place.lon,
		snippet: draft.snippet,
		truth: "unknown",
		family: "manual"
	};
}
function Detection() {
	const flows = useCyber((state) => state.flows);
	const rules = useCyber((state) => state.rules);
	const sensitivity = useCyber((state) => state.sensitivity);
	const autoContain = useCyber((state) => state.autoContain);
	const setSensitivity = useCyber((state) => state.setSensitivity);
	const clock = useCyber((state) => state.clock);
	const ingest = useCyber((state) => state.ingest);
	const [draft, setDraft] = (0, import_react.useState)(EMPTY);
	const [result, setResult] = (0, import_react.useState)(null);
	const [preview, setPreview] = (0, import_react.useState)(null);
	const [missOnly, setMissOnly] = (0, import_react.useState)(false);
	const quality = (0, import_react.useMemo)(() => qualityOf(flows), [flows]);
	const board = (0, import_react.useMemo)(() => dashboardOf(flows, clock), [flows, clock]);
	const recent = (0, import_react.useMemo)(() => {
		const rows = [...flows].reverse();
		if (!missOnly) return rows.slice(0, 8);
		return rows.filter((flow) => flow.truth !== "unknown" && flow.truth === "malicious" !== (flow.verdict === "malicious")).slice(0, 8);
	}, [flows, missOnly]);
	function score(next = draft) {
		const raw = toRaw(next);
		setPreview(raw);
		setResult(classify(raw, {
			rules,
			sensitivity,
			autoContain,
			contained: false
		}));
	}
	function applyPreset(next) {
		setDraft(next);
		score(next);
	}
	return /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", { children: [
		/* @__PURE__ */ (0, import_jsx_runtime.jsx)(PageHeader, {
			title: "AI / ML Detection Engine",
			subtitle: "Every flow is classified by signatures and an anomaly score. Normal traffic is allowed and logged. Malicious traffic is alerted and flagged.",
			status: board.status
		}),
		/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
			className: "grid gap-4 lg:grid-cols-5",
			children: [/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
				className: "flex flex-col gap-4 lg:col-span-3",
				children: [/* @__PURE__ */ (0, import_jsx_runtime.jsxs)(Panel, {
					title: "How a flow is scored",
					children: [
						/* @__PURE__ */ (0, import_jsx_runtime.jsx)("ol", {
							className: "grid gap-2 sm:grid-cols-5",
							children: [
								"Ingest",
								"Features",
								"Signatures",
								"Anomaly",
								"Action"
							].map((step, index) => /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("li", {
								className: "rounded-lg border border-border bg-bg px-3 py-3",
								children: [/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("p", {
									className: "text-xs text-faint",
									children: ["0", index + 1]
								}), /* @__PURE__ */ (0, import_jsx_runtime.jsx)("p", {
									className: "text-sm font-medium",
									children: step
								})]
							}, step))
						}),
						/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("p", {
							className: "mt-3 text-sm text-pretty text-muted",
							children: [
								"Signatures catch known bad ports, C2 addresses, injection strings, tunnels, scans, floods, and beacons. The anomaly layer is an RMS z-score against a benign baseline (about 22,000 bytes out, entropy ",
								BASELINE.entropy.mu,
								", ",
								BASELINE.pps.mu,
								" pkt/s). Sensitivity ",
								sensitivity,
								" sets the threshold at ",
								thresholdFor(sensitivity).toFixed(2),
								"."
							]
						}),
						/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("label", {
							className: "mt-4 block text-xs text-muted",
							children: [
								"Sensitivity",
								/* @__PURE__ */ (0, import_jsx_runtime.jsx)("input", {
									type: "range",
									min: 1,
									max: 5,
									step: 1,
									value: sensitivity,
									onChange: (event) => setSensitivity(Number(event.target.value)),
									className: "mt-2 w-full"
								}),
								/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("span", {
									className: "mt-1 flex justify-between text-faint",
									children: [
										/* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", { children: "Conservative" }),
										/* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", { children: "Balanced" }),
										/* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", { children: "Aggressive" })
									]
								})
							]
						})
					]
				}), /* @__PURE__ */ (0, import_jsx_runtime.jsxs)(Panel, {
					title: "Rolling evaluation",
					children: [
						/* @__PURE__ */ (0, import_jsx_runtime.jsx)("p", {
							className: "mb-3 text-xs text-muted",
							children: "Scored against simulator ground truth. The model never sees the label. Analyst submissions are excluded."
						}),
						/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
							className: "grid grid-cols-2 gap-2 sm:grid-cols-4",
							children: [
								/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Metric, {
									label: "Precision",
									value: formatPct(quality.precision)
								}),
								/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Metric, {
									label: "Recall",
									value: formatPct(quality.recall)
								}),
								/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Metric, {
									label: "F1",
									value: formatPct(quality.f1)
								}),
								/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Metric, {
									label: "False positive rate",
									value: formatPct(quality.fpr)
								})
							]
						}),
						/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
							className: "mt-3 grid grid-cols-2 gap-2 text-sm",
							children: [
								/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Count, {
									label: "True positive",
									value: quality.tp,
									hint: "Malicious caught"
								}),
								/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Count, {
									label: "False positive",
									value: quality.fp,
									hint: "Benign flagged"
								}),
								/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Count, {
									label: "False negative",
									value: quality.fn,
									hint: "Malicious missed"
								}),
								/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Count, {
									label: "True negative",
									value: quality.tn,
									hint: "Benign allowed"
								})
							]
						})
					]
				})]
			}), /* @__PURE__ */ (0, import_jsx_runtime.jsxs)(Panel, {
				className: "lg:col-span-2",
				title: "Score a flow",
				children: [
					/* @__PURE__ */ (0, import_jsx_runtime.jsx)("div", {
						className: "mb-3 flex flex-wrap gap-2",
						children: PRESETS.map((preset) => /* @__PURE__ */ (0, import_jsx_runtime.jsx)(Button, {
							className: "min-h-9 px-2 text-xs",
							onClick: () => applyPreset(preset.draft),
							children: preset.label
						}, preset.id))
					}),
					/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
						className: "grid gap-3 sm:grid-cols-2",
						children: [
							/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Field, {
								label: "Protocol",
								children: /* @__PURE__ */ (0, import_jsx_runtime.jsx)("select", {
									className: controlClass,
									value: draft.protocol,
									onChange: (event) => setDraft({
										...draft,
										protocol: event.target.value
									}),
									children: PROTOCOLS.map((protocol) => /* @__PURE__ */ (0, import_jsx_runtime.jsx)("option", { children: protocol }, protocol))
								})
							}),
							/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Field, {
								label: "Destination port",
								children: /* @__PURE__ */ (0, import_jsx_runtime.jsx)("input", {
									className: controlClass,
									value: draft.dstPort,
									onChange: (event) => setDraft({
										...draft,
										dstPort: event.target.value
									})
								})
							}),
							/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Field, {
								label: "Bytes out",
								children: /* @__PURE__ */ (0, import_jsx_runtime.jsx)("input", {
									className: controlClass,
									value: draft.bytesOut,
									onChange: (event) => setDraft({
										...draft,
										bytesOut: event.target.value
									})
								})
							}),
							/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Field, {
								label: "Packets",
								children: /* @__PURE__ */ (0, import_jsx_runtime.jsx)("input", {
									className: controlClass,
									value: draft.packets,
									onChange: (event) => setDraft({
										...draft,
										packets: event.target.value
									})
								})
							}),
							/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Field, {
								label: "Duration (ms)",
								children: /* @__PURE__ */ (0, import_jsx_runtime.jsx)("input", {
									className: controlClass,
									value: draft.durationMs,
									onChange: (event) => setDraft({
										...draft,
										durationMs: event.target.value
									})
								})
							}),
							/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Field, {
								label: "Payload entropy",
								children: /* @__PURE__ */ (0, import_jsx_runtime.jsx)("input", {
									className: controlClass,
									value: draft.entropy,
									onChange: (event) => setDraft({
										...draft,
										entropy: event.target.value
									})
								})
							}),
							/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Field, {
								label: "Origin",
								children: /* @__PURE__ */ (0, import_jsx_runtime.jsx)("select", {
									className: controlClass,
									value: draft.country,
									onChange: (event) => setDraft({
										...draft,
										country: event.target.value
									}),
									children: [
										"Germany",
										"United States",
										"China",
										"Russia",
										"Iran",
										"North Korea",
										"Nigeria",
										"Unknown"
									].map((country) => /* @__PURE__ */ (0, import_jsx_runtime.jsx)("option", { children: country }, country))
								})
							}),
							/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Field, {
								label: "Source IP",
								children: /* @__PURE__ */ (0, import_jsx_runtime.jsx)("input", {
									className: controlClass,
									value: draft.srcIp,
									onChange: (event) => setDraft({
										...draft,
										srcIp: event.target.value
									})
								})
							})
						]
					}),
					/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Field, {
						label: "Request snippet",
						children: /* @__PURE__ */ (0, import_jsx_runtime.jsx)("textarea", {
							className: `${controlClass} mt-1 min-h-20 py-2`,
							value: draft.snippet,
							onChange: (event) => setDraft({
								...draft,
								snippet: event.target.value
							})
						})
					}),
					/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
						className: "mt-3 flex flex-wrap gap-2",
						children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Button, {
							variant: "solid",
							onClick: () => score(),
							children: "Classify"
						}), /* @__PURE__ */ (0, import_jsx_runtime.jsx)(Button, {
							onClick: () => {
								const raw = {
									...toRaw(draft),
									id: `manual-${Date.now()}`,
									ts: Date.now()
								};
								ingest(raw);
								setPreview(raw);
								setResult(classify(raw, {
									rules,
									sensitivity,
									autoContain,
									contained: false
								}));
							},
							children: "Ingest into pipeline"
						})]
					}),
					result && preview ? /* @__PURE__ */ (0, import_jsx_runtime.jsx)("div", {
						className: "mt-4",
						children: /* @__PURE__ */ (0, import_jsx_runtime.jsx)(FlowDetail, {
							actionable: false,
							flow: {
								...preview,
								...result,
								read: true,
								dismissed: false,
								contained: false
							}
						})
					}) : /* @__PURE__ */ (0, import_jsx_runtime.jsx)("p", {
						className: "mt-4 text-sm text-muted",
						children: "Classify a preset or your own flow to see the decision and why."
					})
				]
			})]
		}),
		/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Panel, {
			className: "mt-4",
			title: "Recent decisions",
			action: /* @__PURE__ */ (0, import_jsx_runtime.jsx)(Button, {
				className: "min-h-9",
				onClick: () => setMissOnly((value) => !value),
				children: missOnly ? "Show all" : "Mismatches only"
			}),
			children: recent.length === 0 ? /* @__PURE__ */ (0, import_jsx_runtime.jsx)("p", {
				className: "text-sm text-muted",
				children: "No mismatches in the current window. The model agrees with the labels."
			}) : /* @__PURE__ */ (0, import_jsx_runtime.jsx)("ul", {
				className: "flex flex-col gap-2",
				children: recent.map((flow) => {
					const mismatch = flow.truth !== "unknown" && flow.truth === "malicious" !== (flow.verdict === "malicious");
					return /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("li", {
						className: "grid gap-2 rounded-lg border border-border bg-bg px-3 py-3 text-sm sm:grid-cols-[8rem_1fr_auto_auto]",
						children: [
							/* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", {
								className: "font-mono text-xs text-muted",
								children: formatStamp(flow.ts)
							}),
							/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("span", {
								className: "min-w-0",
								children: [/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("span", {
									className: "block truncate",
									children: [
										flow.protocol,
										" ",
										flow.dstPort,
										" · ",
										flow.country
									]
								}), /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("span", {
									className: "text-xs text-faint",
									children: [flow.truth === "unknown" ? "Unlabeled" : FAMILY_LABEL[flow.family], mismatch ? " · disagreement" : ""]
								})]
							}),
							/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("span", {
								className: "font-mono text-xs text-muted tabular-nums",
								children: ["z ", flow.anomaly.toFixed(2)]
							}),
							/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("span", {
								className: "flex items-center gap-2",
								children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)(SeverityBadge, { severity: flow.severity }), /* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", {
									className: "text-xs text-muted",
									children: ACTION_LABEL[flow.action]
								})]
							})
						]
					}, flow.id);
				})
			})
		})
	] });
}
function Metric({ label, value }) {
	return /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
		className: "rounded-lg bg-bg px-3 py-3",
		children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("p", {
			className: "text-xs text-muted",
			children: label
		}), /* @__PURE__ */ (0, import_jsx_runtime.jsx)("p", {
			className: "mt-1 text-xl font-semibold tabular-nums",
			children: value
		})]
	});
}
function Count({ label, value, hint }) {
	return /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
		className: "rounded-lg border border-border px-3 py-2",
		children: [
			/* @__PURE__ */ (0, import_jsx_runtime.jsx)("p", {
				className: "text-xs text-muted",
				children: label
			}),
			/* @__PURE__ */ (0, import_jsx_runtime.jsx)("p", {
				className: "text-lg font-semibold tabular-nums",
				children: value
			}),
			/* @__PURE__ */ (0, import_jsx_runtime.jsx)("p", {
				className: "text-xs text-faint",
				children: hint
			})
		]
	});
}
var TABS = [
	{
		id: "all",
		label: "All"
	},
	{
		id: "allowed",
		label: "Allowed"
	},
	{
		id: "flagged",
		label: "Flagged"
	},
	{
		id: "blocked",
		label: "Blocked"
	}
];
function LogsView() {
	const flows = useCyber((state) => state.flows);
	const clock = useCyber((state) => state.clock);
	const selectedId = useCyber((state) => state.selectedId);
	const select = useCyber((state) => state.select);
	const markRead = useCyber((state) => state.markRead);
	const [tab, setTab] = (0, import_react.useState)("all");
	const [query, setQuery] = (0, import_react.useState)("");
	const [limit, setLimit] = (0, import_react.useState)(30);
	const board = (0, import_react.useMemo)(() => dashboardOf(flows, clock), [flows, clock]);
	const selected = flows.find((flow) => flow.id === selectedId) ?? null;
	(0, import_react.useEffect)(() => {
		if (selected && !selected.read) markRead(selected.id);
	}, [selected, markRead]);
	const rows = (0, import_react.useMemo)(() => {
		const needle = query.trim().toLowerCase();
		return [...flows].reverse().filter((flow) => {
			if (tab === "allowed" && flow.verdict !== "normal") return false;
			if (tab === "flagged" && flow.verdict !== "malicious") return false;
			if (tab === "blocked" && flow.action !== "blocked") return false;
			if (!needle) return true;
			return `${flow.srcIp} ${flow.dstIp} ${flow.country} ${flow.protocol} ${flow.family} ${flow.signatures.join(" ")} ${flow.snippet}`.toLowerCase().includes(needle);
		});
	}, [
		flows,
		tab,
		query
	]);
	return /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", { children: [
		/* @__PURE__ */ (0, import_jsx_runtime.jsx)(PageHeader, {
			title: "Activity Logs",
			subtitle: "Allowed flows are written here quietly. Flagged flows stay until you dismiss them.",
			status: board.status
		}),
		/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
			className: "mb-4 flex flex-col gap-3 sm:flex-row sm:items-center",
			children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("div", {
				className: "flex flex-wrap gap-2",
				children: TABS.map((item) => /* @__PURE__ */ (0, import_jsx_runtime.jsx)(Button, {
					variant: tab === item.id ? "solid" : "ghost",
					onClick: () => setTab(item.id),
					children: item.label
				}, item.id))
			}), /* @__PURE__ */ (0, import_jsx_runtime.jsx)("input", {
				value: query,
				onChange: (event) => setQuery(event.target.value),
				placeholder: "Search IP, country, signature",
				"aria-label": "Search logs",
				className: "min-h-11 w-full rounded-lg border border-border bg-surface px-3 text-sm sm:max-w-xs"
			})]
		}),
		selected ? /* @__PURE__ */ (0, import_jsx_runtime.jsx)("div", {
			className: "mb-4",
			children: /* @__PURE__ */ (0, import_jsx_runtime.jsx)(FlowDetail, { flow: selected })
		}) : null,
		rows.length === 0 ? /* @__PURE__ */ (0, import_jsx_runtime.jsx)("p", {
			className: "rounded-xl border border-border bg-surface px-4 py-8 text-sm text-muted",
			children: "Nothing in this log yet."
		}) : /* @__PURE__ */ (0, import_jsx_runtime.jsx)("ul", {
			className: "flex flex-col gap-2",
			children: rows.slice(0, limit).map((flow) => /* @__PURE__ */ (0, import_jsx_runtime.jsx)("li", { children: /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("button", {
				type: "button",
				onClick: () => select(flow.id === selectedId ? null : flow.id),
				className: cn("grid w-full gap-1 rounded-xl border bg-surface px-4 py-3 text-left shadow-card", flow.id === selectedId ? "border-brand" : "border-border"),
				children: [
					/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("span", {
						className: "flex flex-wrap items-center justify-between gap-2",
						children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", {
							className: "text-sm font-medium",
							children: headlineFor(flow.signatures, flow.verdict)
						}), /* @__PURE__ */ (0, import_jsx_runtime.jsx)(SeverityBadge, { severity: flow.severity })]
					}),
					/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("span", {
						className: "font-mono text-xs break-all text-muted",
						children: [
							formatStamp(flow.ts),
							" · ",
							flow.srcIp,
							" → ",
							flow.dstIp,
							":",
							flow.dstPort
						]
					}),
					/* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", {
						className: "text-xs text-faint",
						children: ACTION_LABEL[flow.action]
					})
				]
			}) }, flow.id))
		}),
		rows.length > limit ? /* @__PURE__ */ (0, import_jsx_runtime.jsx)(Button, {
			className: "mt-3",
			onClick: () => setLimit((value) => value + 30),
			children: "Show more"
		}) : null
	] });
}
var INJECT = [
	{
		family: "exfil",
		label: "Inject exfil"
	},
	{
		family: "flood",
		label: "Inject flood"
	},
	{
		family: "beacon",
		label: "Inject beacon"
	},
	{
		family: "novel",
		label: "Inject anomaly"
	},
	{
		family: "sqli",
		label: "Inject SQLi"
	}
];
function Monitor() {
	const flows = useCyber((state) => state.flows);
	const clock = useCyber((state) => state.clock);
	const live = useCyber((state) => state.live);
	const setLive = useCyber((state) => state.setLive);
	const ingest = useCyber((state) => state.ingest);
	const select = useCyber((state) => state.select);
	const markAllRead = useCyber((state) => state.markAllRead);
	const board = (0, import_react.useMemo)(() => dashboardOf(flows, clock), [flows, clock]);
	const recent = [...flows].reverse().slice(0, 24);
	const allowed = flows.filter((flow) => flow.action === "allow-log").length;
	const flagged = flows.filter((flow) => flow.verdict === "malicious").length;
	const total = Math.max(1, allowed + flagged);
	const allowDeg = Math.round(allowed / total * 360);
	return /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", { children: [
		/* @__PURE__ */ (0, import_jsx_runtime.jsx)(PageHeader, {
			title: "Real-time Monitor",
			subtitle: "Normal traffic is allowed and logged. Malicious traffic is alerted and flagged.",
			status: board.status
		}),
		/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
			className: "mb-4 flex flex-wrap gap-2",
			children: [
				/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Button, {
					variant: live ? "solid" : "ghost",
					onClick: () => setLive(!live),
					children: live ? "Pause live ingest" : "Resume live ingest"
				}),
				INJECT.map((item) => /* @__PURE__ */ (0, import_jsx_runtime.jsx)(Button, {
					onClick: () => ingest(craftedFlow(item.family, Date.now())),
					children: item.label
				}, item.family)),
				/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Button, {
					variant: "quiet",
					onClick: markAllRead,
					children: "Mark alerts read"
				})
			]
		}),
		/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
			className: "grid gap-4 lg:grid-cols-[16rem_1fr]",
			children: [/* @__PURE__ */ (0, import_jsx_runtime.jsxs)(Panel, {
				title: "This window",
				children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("div", {
					className: "mx-auto grid size-36 place-items-center rounded-full",
					style: { background: `conic-gradient(var(--color-ok) 0deg ${allowDeg}deg, var(--color-brand) ${allowDeg}deg 360deg)` },
					"aria-hidden": "true",
					children: /* @__PURE__ */ (0, import_jsx_runtime.jsx)("div", {
						className: "grid size-24 place-items-center rounded-full bg-surface text-center",
						children: /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("span", { children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", {
							className: "block text-xl font-semibold tabular-nums",
							children: flows.length
						}), /* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", {
							className: "text-xs text-muted",
							children: "flows"
						})] })
					})
				}), /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("dl", {
					className: "mt-4 flex flex-col gap-2 text-sm",
					children: [
						/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
							className: "flex justify-between gap-3",
							children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("dt", {
								className: "text-muted",
								children: "Allow and log"
							}), /* @__PURE__ */ (0, import_jsx_runtime.jsx)("dd", {
								className: "font-mono tabular-nums text-ok",
								children: allowed
							})]
						}),
						/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
							className: "flex justify-between gap-3",
							children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("dt", {
								className: "text-muted",
								children: "Alert and flag"
							}), /* @__PURE__ */ (0, import_jsx_runtime.jsx)("dd", {
								className: "font-mono tabular-nums text-brand",
								children: flagged
							})]
						}),
						/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
							className: "flex justify-between gap-3",
							children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("dt", {
								className: "text-muted",
								children: "Blocked"
							}), /* @__PURE__ */ (0, import_jsx_runtime.jsx)("dd", {
								className: "font-mono tabular-nums",
								children: board.blocked.length
							})]
						})
					]
				})]
			}), /* @__PURE__ */ (0, import_jsx_runtime.jsxs)(Panel, {
				title: live ? "Live decisions" : "Ingest paused",
				children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("p", {
					className: "sr-only",
					"aria-live": "polite",
					children: recent[0] ? `${recent[0].verdict} from ${recent[0].srcIp}` : "Waiting for traffic"
				}), /* @__PURE__ */ (0, import_jsx_runtime.jsx)("ul", {
					className: "flex max-h-[32rem] flex-col gap-2 overflow-auto",
					children: recent.map((flow) => /* @__PURE__ */ (0, import_jsx_runtime.jsx)("li", { children: /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("button", {
						type: "button",
						onClick: () => select(flow.id),
						className: cn("flex w-full flex-wrap items-center gap-3 rounded-lg border border-border bg-bg px-3 py-3 text-left", flow.verdict === "malicious" ? "border-l-4 border-l-brand" : "border-l-4 border-l-ok"),
						children: [
							/* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", {
								className: "w-16 font-mono text-xs text-faint",
								children: formatAgo(flow.ts, clock)
							}),
							/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("span", {
								className: "min-w-0 flex-1",
								children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", {
									className: "block text-sm",
									children: headlineFor(flow.signatures, flow.verdict)
								}), /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("span", {
									className: "block font-mono text-xs break-all text-muted",
									children: [
										flow.srcIp,
										" → :",
										flow.dstPort,
										" · ",
										flow.protocol
									]
								})]
							}),
							/* @__PURE__ */ (0, import_jsx_runtime.jsx)(SeverityBadge, { severity: flow.severity }),
							/* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", {
								className: "text-xs text-muted",
								children: ACTION_LABEL[flow.action]
							})
						]
					}) }, flow.id))
				})]
			})]
		})
	] });
}
function dotColor(index) {
	if (index === 0) return "var(--color-brand)";
	if (index < 3) return "var(--color-warn)";
	return "color-mix(in srgb, var(--color-warn) 55%, var(--color-fg))";
}
function ThreatMap({ origins, onSelect }) {
	const top = origins.slice(0, 8);
	const max = top[0]?.count ?? 1;
	return /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
		className: "rounded-lg bg-bg p-3",
		children: [
			/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
				className: "mb-2 flex items-center justify-end gap-2 text-xs text-muted",
				children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", { className: "pulse-dot size-2 rounded-full bg-brand" }), "Live attacks"]
			}),
			/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("svg", {
				viewBox: "0 0 360 180",
				className: "h-44 w-full",
				role: "img",
				"aria-label": "Attack origins",
				children: [
					Array.from({ length: 7 }, (_, index) => /* @__PURE__ */ (0, import_jsx_runtime.jsx)("line", {
						x1: index * 60,
						y1: 0,
						x2: index * 60,
						y2: 180,
						stroke: "var(--color-border)",
						strokeWidth: .6
					}, `v${index}`)),
					Array.from({ length: 4 }, (_, index) => /* @__PURE__ */ (0, import_jsx_runtime.jsx)("line", {
						x1: 0,
						y1: index * 60,
						x2: 360,
						y2: index * 60,
						stroke: "var(--color-border)",
						strokeWidth: .6
					}, `h${index}`)),
					top.map((origin, index) => {
						const radius = 3.2 + origin.count / max * 5;
						return /* @__PURE__ */ (0, import_jsx_runtime.jsx)("circle", {
							cx: origin.lon + 180,
							cy: 90 - origin.lat,
							r: radius,
							fill: dotColor(index),
							opacity: .92,
							role: onSelect ? "button" : void 0,
							tabIndex: onSelect ? 0 : void 0,
							"aria-label": `${origin.country}, ${origin.count} attacks`,
							className: onSelect ? "cursor-pointer" : void 0,
							onClick: () => onSelect?.(origin.country),
							onKeyDown: (event) => {
								if (!onSelect) return;
								if (event.key === "Enter" || event.key === " ") {
									event.preventDefault();
									onSelect(origin.country);
								}
							},
							children: /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("title", { children: [
								origin.country,
								": ",
								origin.count
							] })
						}, origin.country);
					})
				]
			}),
			/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
				className: "mt-3",
				children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("p", {
					className: "text-sm font-medium",
					children: "Top attack sources"
				}), top.length === 0 ? /* @__PURE__ */ (0, import_jsx_runtime.jsx)("p", {
					className: "mt-2 text-sm text-muted",
					children: "No flagged origins in this window."
				}) : /* @__PURE__ */ (0, import_jsx_runtime.jsx)("ul", {
					className: "mt-2 flex flex-col gap-2",
					children: top.slice(0, 5).map((origin, index) => /* @__PURE__ */ (0, import_jsx_runtime.jsx)("li", { children: /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("button", {
						type: "button",
						onClick: () => onSelect?.(origin.country),
						className: "flex min-h-11 w-full items-center gap-2 text-left text-sm",
						children: [
							/* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", {
								className: "size-2.5 rounded-full",
								style: { background: dotColor(index) }
							}),
							/* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", {
								className: "flex-1",
								children: origin.country
							}),
							/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("span", {
								className: "font-mono text-xs text-muted tabular-nums",
								children: [origin.count, " attacks"]
							})
						]
					}) }, origin.country))
				})]
			})
		]
	});
}
function NetworkView() {
	const flows = useCyber((state) => state.flows);
	const clock = useCyber((state) => state.clock);
	const mapFocus = useCyber((state) => state.mapFocus);
	const setMapFocus = useCyber((state) => state.setMapFocus);
	const select = useCyber((state) => state.select);
	const board = (0, import_react.useMemo)(() => dashboardOf(flows, clock), [flows, clock]);
	const origins = (0, import_react.useMemo)(() => originsOf(flows), [flows]);
	const focused = mapFocus ? [...flows].reverse().filter((flow) => flow.country === mapFocus && flow.verdict === "malicious").slice(0, 8) : [];
	return /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", { children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)(PageHeader, {
		title: "Network Map",
		subtitle: "Flagged sources plotted by origin. Choose a country to read the flows behind the dot.",
		status: board.status
	}), /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
		className: "grid gap-4 lg:grid-cols-[1.4fr_1fr]",
		children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Panel, {
			title: "Global threat map",
			action: mapFocus ? /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("button", {
				type: "button",
				className: "min-h-11 text-sm text-muted",
				onClick: () => setMapFocus(null),
				children: ["Clear ", mapFocus]
			}) : null,
			children: /* @__PURE__ */ (0, import_jsx_runtime.jsx)(ThreatMap, {
				origins,
				onSelect: (country) => setMapFocus(country === mapFocus ? null : country)
			})
		}), /* @__PURE__ */ (0, import_jsx_runtime.jsx)(Panel, {
			title: mapFocus ? `Flows from ${mapFocus}` : "Select a source",
			children: focused.length === 0 ? /* @__PURE__ */ (0, import_jsx_runtime.jsx)("p", {
				className: "text-sm text-muted",
				children: mapFocus ? "Nothing flagged from that origin right now." : "Pick a dot or a country in the list."
			}) : /* @__PURE__ */ (0, import_jsx_runtime.jsx)("ul", {
				className: "flex flex-col gap-2",
				children: focused.map((flow) => /* @__PURE__ */ (0, import_jsx_runtime.jsx)("li", { children: /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("button", {
					type: "button",
					onClick: () => select(flow.id),
					className: "w-full rounded-lg border border-border bg-bg px-3 py-3 text-left",
					children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", {
						className: "block text-sm",
						children: flow.signatures[0] ?? "Anomalous flow"
					}), /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("span", {
						className: "mt-1 block font-mono text-xs break-all text-muted",
						children: [
							flow.srcIp,
							" · ",
							formatStamp(flow.ts)
						]
					})]
				}) }, flow.id))
			})
		})]
	})] });
}
function TrendLine({ direction, text, goodDown = true }) {
	const good = direction === "flat" || (goodDown ? direction === "down" : direction === "up");
	const Icon = direction === "down" ? ArrowDownRight : ArrowUpRight;
	return /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("p", {
		className: cn("mt-2 flex items-center gap-1 text-xs", good ? "text-ok" : "text-brand"),
		children: [direction === "flat" ? null : /* @__PURE__ */ (0, import_jsx_runtime.jsx)(Icon, {
			className: "size-3.5",
			"aria-hidden": "true"
		}), text]
	});
}
function Overview() {
	const flows = useCyber((state) => state.flows);
	const clock = useCyber((state) => state.clock);
	const select = useCyber((state) => state.select);
	const setView = useCyber((state) => state.setView);
	const setMapFocus = useCyber((state) => state.setMapFocus);
	const minute = Math.floor(clock / 6e4);
	const board = (0, import_react.useMemo)(() => dashboardOf(flows, clock), [flows, clock]);
	const series = (0, import_react.useMemo)(() => timelineOf(flows, minute * 6e4), [flows, minute]);
	const origins = (0, import_react.useMemo)(() => originsOf(flows), [flows]);
	const feed = [...flows].reverse().slice(0, 4);
	const activeBadge = board.active.length ? worstSeverity(board.active) : "low";
	const blockedBadge = board.blocked.length ? worstSeverity(board.blocked) : "low";
	return /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", { children: [
		/* @__PURE__ */ (0, import_jsx_runtime.jsx)(PageHeader, {
			title: "Security Dashboard",
			subtitle: "Real-time monitoring and threat analysis powered by AI",
			status: board.status
		}),
		/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
			className: "grid grid-cols-2 gap-3 xl:grid-cols-4",
			children: [
				/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Stat, {
					label: "Active threats",
					value: String(board.active.length),
					detail: "Detected in last 24h",
					badge: activeBadge,
					icon: /* @__PURE__ */ (0, import_jsx_runtime.jsx)(TriangleAlert, { className: "size-4" }),
					tone: "text-warn bg-warn/15",
					trend: /* @__PURE__ */ (0, import_jsx_runtime.jsx)(TrendLine, {
						direction: board.activeTrend.direction,
						text: board.activeTrend.text
					})
				}),
				/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Stat, {
					label: "Blocked attacks",
					value: String(board.blocked.length),
					detail: "Successfully prevented",
					badge: blockedBadge,
					icon: /* @__PURE__ */ (0, import_jsx_runtime.jsx)(Ban, { className: "size-4" }),
					tone: "text-brand bg-brand/15",
					trend: /* @__PURE__ */ (0, import_jsx_runtime.jsx)(TrendLine, {
						direction: board.blockedTrend.direction,
						text: board.blockedTrend.text
					})
				}),
				/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Stat, {
					label: "Unread alerts",
					value: String(board.unread.length),
					detail: "Require attention",
					badge: board.unread.length ? "medium" : "low",
					icon: /* @__PURE__ */ (0, import_jsx_runtime.jsx)(Eye, { className: "size-4" }),
					tone: "text-warn bg-warn/15"
				}),
				/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Stat, {
					label: "System health",
					value: `${board.health.toFixed(1)}%`,
					detail: board.health >= 95 ? "All systems operational" : "Elevated threat load",
					badge: board.health >= 95 ? "low" : board.health >= 90 ? "medium" : "high",
					icon: /* @__PURE__ */ (0, import_jsx_runtime.jsx)(ShieldCheck, { className: "size-4" }),
					tone: "text-ok bg-ok/15"
				})
			]
		}),
		/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
			className: "mt-4 grid gap-4 xl:grid-cols-5",
			children: [/* @__PURE__ */ (0, import_jsx_runtime.jsxs)(Panel, {
				className: "xl:col-span-3",
				title: "Threat detection timeline",
				action: /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("span", {
					className: "flex items-center gap-3 text-xs text-muted",
					children: [/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("span", {
						className: "flex items-center gap-1.5",
						children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("i", { className: "size-2 rounded-full bg-ok" }), " Traffic"]
					}), /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("span", {
						className: "flex items-center gap-1.5",
						children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("i", { className: "size-2 rounded-full bg-brand" }), " Flagged"]
					})]
				}),
				children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("p", {
					className: "mb-2 text-xs text-faint",
					children: "UTC · left axis connections, right axis flagged"
				}), /* @__PURE__ */ (0, import_jsx_runtime.jsx)(TimelineChart, { data: series })]
			}), /* @__PURE__ */ (0, import_jsx_runtime.jsx)(Panel, {
				className: "xl:col-span-2",
				title: "Global threat map",
				children: /* @__PURE__ */ (0, import_jsx_runtime.jsx)(ThreatMap, {
					origins,
					onSelect: setMapFocus
				})
			})]
		}),
		/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
			className: "mt-4 grid gap-4 xl:grid-cols-2",
			children: [/* @__PURE__ */ (0, import_jsx_runtime.jsxs)(Panel, {
				title: "Real-time activity feed",
				action: /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("span", {
					className: "flex items-center gap-1.5 text-xs text-ok",
					children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", { className: "pulse-dot size-2 rounded-full bg-ok" }), " Live"]
				}),
				children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("ul", {
					className: "flex flex-col gap-2",
					children: feed.map((flow) => /* @__PURE__ */ (0, import_jsx_runtime.jsx)("li", { children: /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("button", {
						type: "button",
						onClick: () => select(flow.id),
						className: "flex w-full gap-3 rounded-lg border border-border bg-bg px-3 py-3 text-left hover:bg-surface-2",
						children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", {
							className: cn("mt-0.5 grid size-8 shrink-0 place-items-center rounded-full", flow.verdict === "malicious" ? "bg-brand/15 text-brand" : "bg-ok/15 text-ok"),
							children: flow.verdict === "malicious" ? /* @__PURE__ */ (0, import_jsx_runtime.jsx)(TriangleAlert, { className: "size-4" }) : /* @__PURE__ */ (0, import_jsx_runtime.jsx)(ShieldCheck, { className: "size-4" })
						}), /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("span", {
							className: "min-w-0 flex-1",
							children: [
								/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("span", {
									className: "flex items-start justify-between gap-2",
									children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", {
										className: "text-sm font-medium text-pretty",
										children: headlineFor(flow.signatures, flow.verdict)
									}), /* @__PURE__ */ (0, import_jsx_runtime.jsx)(SeverityBadge, { severity: flow.severity })]
								}),
								/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("span", {
									className: "mt-1 block font-mono text-xs break-all text-muted",
									children: [
										"from ",
										flow.srcIp,
										" (",
										flow.country,
										")"
									]
								}),
								/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("span", {
									className: "mt-1 block text-xs text-faint",
									children: ["AI Detection System · ", formatAgo(flow.ts, clock)]
								})
							]
						})]
					}) }, flow.id))
				}), /* @__PURE__ */ (0, import_jsx_runtime.jsx)("button", {
					type: "button",
					onClick: () => setView("logs"),
					className: "mt-3 min-h-11 w-full text-sm font-medium text-brand",
					children: "View all activity"
				})]
			}), /* @__PURE__ */ (0, import_jsx_runtime.jsxs)(Panel, {
				title: "Network activity monitor",
				children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("p", {
					className: "mb-2 text-xs text-faint",
					children: "Packets observed per window, UTC"
				}), /* @__PURE__ */ (0, import_jsx_runtime.jsx)(NetworkChart, { data: series })]
			})]
		})
	] });
}
function Stat({ label, value, detail, badge, icon, tone, trend }) {
	return /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("article", {
		className: "rounded-xl border border-border bg-surface p-4 shadow-card",
		children: [
			/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
				className: "flex items-start justify-between gap-2",
				children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("p", {
					className: "text-sm text-muted",
					children: label
				}), /* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", {
					className: cn("grid size-8 place-items-center rounded-full", tone),
					children: icon
				})]
			}),
			/* @__PURE__ */ (0, import_jsx_runtime.jsx)("p", {
				className: "mt-3 text-3xl font-semibold tabular-nums",
				children: value
			}),
			/* @__PURE__ */ (0, import_jsx_runtime.jsx)("p", {
				className: "mt-1 text-xs text-muted",
				children: detail
			}),
			trend,
			/* @__PURE__ */ (0, import_jsx_runtime.jsx)("div", {
				className: "mt-3",
				children: /* @__PURE__ */ (0, import_jsx_runtime.jsx)(SeverityBadge, { severity: badge })
			})
		]
	});
}
function SettingsView() {
	const sensitivity = useCyber((state) => state.sensitivity);
	const autoContain = useCyber((state) => state.autoContain);
	const live = useCyber((state) => state.live);
	const setSensitivity = useCyber((state) => state.setSensitivity);
	const setAutoContain = useCyber((state) => state.setAutoContain);
	const setLive = useCyber((state) => state.setLive);
	const reset = useCyber((state) => state.reset);
	const flows = useCyber((state) => state.flows);
	const clock = useCyber((state) => state.clock);
	const board = (0, import_react.useMemo)(() => dashboardOf(flows, clock), [flows, clock]);
	return /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", { children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)(PageHeader, {
		title: "System Settings",
		subtitle: "Tune how aggressive the detector is, and whether malicious flows are contained automatically.",
		status: board.status
	}), /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
		className: "grid gap-4 lg:grid-cols-2",
		children: [/* @__PURE__ */ (0, import_jsx_runtime.jsxs)(Panel, {
			title: "Detection threshold",
			children: [
				/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("p", {
					className: "text-sm text-pretty text-muted",
					children: [
						"Sensitivity ",
						sensitivity,
						" flags a flow when its anomaly score reaches",
						" ",
						/* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", {
							className: "font-mono text-fg",
							children: thresholdFor(sensitivity).toFixed(2)
						}),
						", or when a signature hits. Lower is quieter. Higher starts treating large backups as suspicious."
					]
				}),
				/* @__PURE__ */ (0, import_jsx_runtime.jsx)("input", {
					type: "range",
					min: 1,
					max: 5,
					step: 1,
					value: sensitivity,
					"aria-label": "Detection sensitivity",
					onChange: (event) => setSensitivity(Number(event.target.value)),
					className: "mt-4 w-full"
				}),
				/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
					className: "mt-1 flex justify-between text-xs text-faint",
					children: [
						/* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", { children: "1 Conservative" }),
						/* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", { children: "3 Balanced" }),
						/* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", { children: "5 Aggressive" })
					]
				}),
				/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("dl", {
					className: "mt-4 grid grid-cols-2 gap-2 text-sm",
					children: [
						/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
							className: "rounded-lg bg-bg px-3 py-2",
							children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("dt", {
								className: "text-xs text-muted",
								children: "Baseline bytes out"
							}), /* @__PURE__ */ (0, import_jsx_runtime.jsx)("dd", {
								className: "font-mono tabular-nums",
								children: BASELINE.bytesOut.mu
							})]
						}),
						/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
							className: "rounded-lg bg-bg px-3 py-2",
							children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("dt", {
								className: "text-xs text-muted",
								children: "Baseline entropy"
							}), /* @__PURE__ */ (0, import_jsx_runtime.jsx)("dd", {
								className: "font-mono tabular-nums",
								children: BASELINE.entropy.mu
							})]
						}),
						/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
							className: "rounded-lg bg-bg px-3 py-2",
							children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("dt", {
								className: "text-xs text-muted",
								children: "Baseline packet rate"
							}), /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("dd", {
								className: "font-mono tabular-nums",
								children: [BASELINE.pps.mu, " /s"]
							})]
						}),
						/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
							className: "rounded-lg bg-bg px-3 py-2",
							children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("dt", {
								className: "text-xs text-muted",
								children: "Baseline duration"
							}), /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("dd", {
								className: "font-mono tabular-nums",
								children: [BASELINE.duration.mu, " ms"]
							})]
						})
					]
				})
			]
		}), /* @__PURE__ */ (0, import_jsx_runtime.jsxs)(Panel, {
			title: "Response policy",
			children: [
				/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
					className: "flex items-center justify-between gap-3",
					children: [/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", { children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("p", {
						className: "text-sm font-medium",
						children: "Live ingest"
					}), /* @__PURE__ */ (0, import_jsx_runtime.jsx)("p", {
						className: "text-sm text-muted",
						children: "Keep classifying new traffic as it arrives."
					})] }), /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("button", {
						type: "button",
						role: "switch",
						"aria-checked": live,
						onClick: () => setLive(!live),
						className: `relative h-7 w-12 shrink-0 rounded-full ${live ? "bg-ok" : "bg-elevated"}`,
						children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", {
							className: "sr-only",
							children: "Toggle live ingest"
						}), /* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", { className: `absolute top-0.5 size-6 rounded-full bg-fg ${live ? "left-5" : "left-0.5"}` })]
					})]
				}),
				/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
					className: "mt-4 flex items-center justify-between gap-3",
					children: [/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", { children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("p", {
						className: "text-sm font-medium",
						children: "Auto-contain"
					}), /* @__PURE__ */ (0, import_jsx_runtime.jsx)("p", {
						className: "text-sm text-pretty text-muted",
						children: "Block malicious flows instead of only alerting and flagging them."
					})] }), /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("button", {
						type: "button",
						role: "switch",
						"aria-checked": autoContain,
						onClick: () => setAutoContain(!autoContain),
						className: `relative h-7 w-12 shrink-0 rounded-full ${autoContain ? "bg-brand" : "bg-elevated"}`,
						children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", {
							className: "sr-only",
							children: "Toggle auto-contain"
						}), /* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", { className: `absolute top-0.5 size-6 rounded-full bg-fg ${autoContain ? "left-5" : "left-0.5"}` })]
					})]
				}),
				/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Button, {
					className: "mt-6",
					onClick: reset,
					children: "Reset demo traffic"
				})
			]
		})]
	})] });
}
var NAV = [
	{
		id: "overview",
		label: "Overview",
		icon: LayoutDashboard
	},
	{
		id: "detection",
		label: "Threat Detection",
		icon: ShieldAlert
	},
	{
		id: "monitor",
		label: "Real-time Monitor",
		icon: Activity
	},
	{
		id: "analytics",
		label: "Security Analytics",
		icon: ChartLine
	},
	{
		id: "map",
		label: "Network Map",
		icon: Globe
	},
	{
		id: "access",
		label: "Access Control",
		icon: KeyRound
	},
	{
		id: "logs",
		label: "Activity Logs",
		icon: ScrollText
	},
	{
		id: "settings",
		label: "System Settings",
		icon: Settings
	}
];
function Sidebar({ onNavigate }) {
	const view = useCyber((state) => state.view);
	const setView = useCyber((state) => state.setView);
	const flows = useCyber((state) => state.flows);
	const clock = useCyber((state) => state.clock);
	const board = (0, import_react.useMemo)(() => dashboardOf(flows, clock), [flows, clock]);
	const healthy = board.health >= 95;
	return /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
		className: "flex h-full flex-col bg-surface",
		children: [
			/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
				className: "flex items-center gap-3 px-4 py-4",
				children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", {
					className: "grid size-10 place-items-center rounded-lg bg-brand text-fg",
					children: /* @__PURE__ */ (0, import_jsx_runtime.jsx)(Shield, {
						className: "size-5",
						"aria-hidden": "true"
					})
				}), /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("span", { children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", {
					className: "block text-sm font-semibold",
					children: "CyberGuard AI"
				}), /* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", {
					className: "block text-xs text-muted",
					children: "Intrusion Detection System"
				})] })]
			}),
			/* @__PURE__ */ (0, import_jsx_runtime.jsx)("nav", {
				className: "flex flex-1 flex-col gap-1 overflow-auto px-3",
				"aria-label": "Primary",
				children: NAV.map((item) => {
					const Icon = item.icon;
					const active = view === item.id;
					return /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("button", {
						type: "button",
						onClick: () => {
							setView(item.id);
							onNavigate?.();
						},
						className: cn("flex min-h-11 items-center gap-3 rounded-lg px-3 text-left text-sm font-medium", active ? "bg-elevated text-fg" : "text-muted hover:bg-surface-2 hover:text-fg"),
						"aria-current": active ? "page" : void 0,
						children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Icon, {
							className: "size-4 shrink-0",
							"aria-hidden": "true"
						}), item.label]
					}, item.id);
				})
			}),
			/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
				className: "m-3 rounded-xl border border-border bg-surface-2 p-3",
				children: [
					/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
						className: "flex items-center justify-between text-sm",
						children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", {
							className: "font-medium",
							children: "System status"
						}), /* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", { className: cn("size-2 rounded-full", healthy ? "bg-ok" : "bg-warn") })]
					}),
					/* @__PURE__ */ (0, import_jsx_runtime.jsx)("p", {
						className: "mt-1 text-xs text-muted",
						children: healthy ? "All systems operational" : "Elevated threat load"
					}),
					/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("p", {
						className: "mt-2 text-xs text-faint tabular-nums",
						children: [
							"CPU: ",
							board.cpu,
							"% · RAM: ",
							board.ram,
							"% · Network: ",
							board.network
						]
					})
				]
			})
		]
	});
}
function AppShell() {
	const view = useCyber((state) => state.view);
	const [open, setOpen] = (0, import_react.useState)(false);
	(0, import_react.useEffect)(() => {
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
		}, 1e3);
		return () => window.clearInterval(id);
	}, []);
	return /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
		className: "flex h-dvh overflow-hidden bg-bg text-fg",
		children: [
			/* @__PURE__ */ (0, import_jsx_runtime.jsx)("aside", {
				className: "hidden w-60 shrink-0 border-r border-border md:block",
				children: /* @__PURE__ */ (0, import_jsx_runtime.jsx)(Sidebar, {})
			}),
			open ? /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
				className: "fixed inset-0 z-40 md:hidden",
				children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("button", {
					type: "button",
					className: "absolute inset-0 bg-bg/70",
					"aria-label": "Close menu",
					onClick: () => setOpen(false)
				}), /* @__PURE__ */ (0, import_jsx_runtime.jsx)("aside", {
					className: "relative z-10 h-full w-72 max-w-[85%] border-r border-border",
					children: /* @__PURE__ */ (0, import_jsx_runtime.jsx)(Sidebar, { onNavigate: () => setOpen(false) })
				})]
			}) : null,
			/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
				className: "flex min-w-0 flex-1 flex-col",
				children: [/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
					className: "flex items-center gap-3 border-b border-border px-3 py-2 md:hidden",
					children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("button", {
						type: "button",
						className: "grid size-11 place-items-center rounded-lg border border-border",
						"aria-label": open ? "Close menu" : "Open menu",
						onClick: () => setOpen((value) => !value),
						children: open ? /* @__PURE__ */ (0, import_jsx_runtime.jsx)(X, { className: "size-5" }) : /* @__PURE__ */ (0, import_jsx_runtime.jsx)(Menu, { className: "size-5" })
					}), /* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", {
						className: "text-sm font-semibold",
						children: "CyberGuard AI"
					})]
				}), /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("main", {
					className: "min-h-0 flex-1 overflow-auto px-3 py-4 sm:px-5",
					children: [
						view === "overview" && /* @__PURE__ */ (0, import_jsx_runtime.jsx)(Overview, {}),
						view === "detection" && /* @__PURE__ */ (0, import_jsx_runtime.jsx)(Detection, {}),
						view === "monitor" && /* @__PURE__ */ (0, import_jsx_runtime.jsx)(Monitor, {}),
						view === "analytics" && /* @__PURE__ */ (0, import_jsx_runtime.jsx)(Analytics, {}),
						view === "map" && /* @__PURE__ */ (0, import_jsx_runtime.jsx)(NetworkView, {}),
						view === "access" && /* @__PURE__ */ (0, import_jsx_runtime.jsx)(AccessView, {}),
						view === "logs" && /* @__PURE__ */ (0, import_jsx_runtime.jsx)(LogsView, {}),
						view === "settings" && /* @__PURE__ */ (0, import_jsx_runtime.jsx)(SettingsView, {})
					]
				})]
			})
		]
	});
}
var SplitComponent = AppShell;
//#endregion
export { SplitComponent as component };
