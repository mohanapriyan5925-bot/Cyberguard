export type Place = {
  country: string;
  code: string;
  lat: number;
  lon: number;
  risk: number;
};

export const PLACES: Place[] = [
  { country: "China", code: "CN", lat: 35.9, lon: 104.2, risk: 0.72 },
  { country: "Russia", code: "RU", lat: 61.5, lon: 96.0, risk: 0.78 },
  { country: "North Korea", code: "KP", lat: 40.3, lon: 127.5, risk: 0.92 },
  { country: "Iran", code: "IR", lat: 32.4, lon: 53.7, risk: 0.74 },
  { country: "Nigeria", code: "NG", lat: 9.1, lon: 8.7, risk: 0.58 },
  { country: "Brazil", code: "BR", lat: -14.2, lon: -51.9, risk: 0.36 },
  { country: "United States", code: "US", lat: 39.8, lon: -98.6, risk: 0.16 },
  { country: "Germany", code: "DE", lat: 51.2, lon: 10.4, risk: 0.14 },
  { country: "Netherlands", code: "NL", lat: 52.1, lon: 5.3, risk: 0.3 },
  { country: "India", code: "IN", lat: 22.4, lon: 79.1, risk: 0.42 },
  { country: "Vietnam", code: "VN", lat: 14.1, lon: 108.3, risk: 0.48 },
  { country: "United Kingdom", code: "GB", lat: 54.2, lon: -2.5, risk: 0.15 },
  { country: "Ukraine", code: "UA", lat: 49.0, lon: 31.4, risk: 0.4 },
  { country: "Singapore", code: "SG", lat: 1.35, lon: 103.8, risk: 0.22 },
];

export const UNKNOWN_PLACE: Place = {
  country: "Unknown",
  code: "??",
  lat: 14,
  lon: 54,
  risk: 0.5,
};

export function geoRisk(country: string): number {
  if (country === "Unknown") return UNKNOWN_PLACE.risk;
  return PLACES.find((place) => place.country === country)?.risk ?? 0.3;
}

export function findPlace(country: string): Place {
  if (country === "Unknown") return UNKNOWN_PLACE;
  return PLACES.find((place) => place.country === country) ?? UNKNOWN_PLACE;
}
