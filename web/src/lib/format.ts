const rtf = new Intl.RelativeTimeFormat(undefined, { numeric: "auto", style: "short" });
const UNITS: [Intl.RelativeTimeFormatUnit, number][] = [
  ["year", 31536000],
  ["month", 2592000],
  ["week", 604800],
  ["day", 86400],
  ["hour", 3600],
  ["minute", 60],
];

export function ago(iso?: string | null): string {
  if (!iso) return "never";
  const secs = (new Date(iso).getTime() - Date.now()) / 1000;
  for (const [unit, s] of UNITS) {
    if (Math.abs(secs) >= s) return rtf.format(Math.round(secs / s), unit);
  }
  return Math.abs(secs) < 30 ? (secs < 0 ? "just now" : "now") : rtf.format(Math.round(secs), "second");
}

const dtf = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });
export function datetime(iso?: string | null): string {
  return iso ? dtf.format(new Date(iso)) : "never";
}

const nf = new Intl.NumberFormat();
export function num(n: number): string {
  return nf.format(n);
}

export function bytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

export function duration(ms?: number | null): string {
  if (ms == null) return "n/a";
  if (ms < 1) return "under 1 ms";
  if (ms < 1000) return `${ms} ms`;
  if (ms < 60000) return `${(ms / 1000).toFixed(1)} s`;
  return `${Math.floor(ms / 60000)} min ${Math.round((ms % 60000) / 1000)} s`;
}

export function every(secs: number): string {
  if (secs % 86400 === 0) return `${secs / 86400} d`;
  if (secs % 3600 === 0) return `${secs / 3600} h`;
  if (secs % 60 === 0) return `${secs / 60} min`;
  return `${secs} s`;
}

export function deviceUrl(hostname: string, extra = ""): string {
  return `/devices/${encodeURIComponent(hostname)}${extra}`;
}
