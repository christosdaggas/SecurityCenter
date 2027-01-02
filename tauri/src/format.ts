const regionNames = (() => {
  try {
    return new Intl.DisplayNames(["en"], { type: "region" });
  } catch {
    return null;
  }
})();

export function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

export function escapeAttr(value: string): string {
  return escapeHtml(value);
}

export function formatBytes(bytes: number, decimals = 1): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return unit === 0 ? `${Math.round(value)} ${units[unit]}` : `${value.toFixed(decimals)} ${units[unit]}`;
}

export function formatRate(kbPerSecond: number): string {
  if (!Number.isFinite(kbPerSecond) || kbPerSecond <= 0) return "0 B/s";
  if (kbPerSecond >= 1024) return `${(kbPerSecond / 1024).toFixed(2)} MB/s`;
  if (kbPerSecond >= 1) return `${Math.round(kbPerSecond)} KB/s`;
  return `${Math.round(kbPerSecond * 1024)} B/s`;
}

export function formatRatePair(downKb: number, upKb: number): string {
  return `↓ ${formatRate(downKb)}  ↑ ${formatRate(upKb)}`;
}

export function formatNumber(value: number): string {
  return new Intl.NumberFormat("en").format(value);
}

export function displayProcessName(process: string): string {
  if (!process) return "Unknown application";
  return process
    .split(/[-_\s]+/)
    .filter(Boolean)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(" ");
}

export function processInitial(process: string): string {
  const clean = displayProcessName(process).replace(/[^A-Za-z0-9]/g, "");
  return (clean.charAt(0) || "?").toUpperCase();
}

export function toneForProcess(process: string): number {
  let hash = 0;
  for (const char of process) {
    hash = (hash * 31 + char.charCodeAt(0)) >>> 0;
  }
  return (hash % 6) + 1;
}

export function protocolOf(port: number): "HTTPS" | "HTTP" | "DNS" | "SSH" | "Mail" | "Other" {
  switch (port) {
    case 443:
    case 8443:
      return "HTTPS";
    case 80:
    case 8000:
    case 8080:
      return "HTTP";
    case 53:
      return "DNS";
    case 22:
      return "SSH";
    case 25:
    case 110:
    case 143:
    case 465:
    case 587:
    case 993:
    case 995:
      return "Mail";
    default:
      return "Other";
  }
}

export function processIcon(process: string, port: number): string {
  const name = process.toLowerCase();
  if (name.includes("cloud")) return "cloud";
  if (name.includes("firefox") || name.includes("chrom") || name.includes("browser")) return "globe";
  if (name.includes("code") || name.includes("vscode") || name.includes("vscodium")) return "code";
  if (
    name.includes("signal") ||
    name.includes("discord") ||
    name.includes("telegram") ||
    name.includes("slack")
  )
    return "message-square";
  if (name.includes("thunder") || name.includes("evolution") || name.includes("mail")) return "mail";
  if (name.includes("spotify") || name.includes("steam") || name.includes("music")) return "music";
  if (name.includes("curl") || name.includes("wget") || name.includes("download")) return "download";
  if (name.includes("ssh") || name.includes("terminal") || name.includes("konsole")) return "terminal";
  if (name.includes("docker") || name.includes("containerd") || name.includes("podman")) return "box";
  if (name.includes("postgres") || name.includes("mysql") || name.includes("redis") || name.includes("mongo"))
    return "database";
  if (name.includes("nginx") || name.includes("httpd") || name.includes("apache")) return "server";
  const category = protocolOf(port);
  if (category === "HTTPS" || category === "HTTP") return "globe";
  if (category === "DNS") return "network";
  if (category === "SSH") return "terminal";
  if (category === "Mail") return "mail";
  return "server";
}

export function countryName(iso: string | null | undefined): string {
  if (!iso || iso.length !== 2) return "Unknown";
  return regionNames?.of(iso.toUpperCase()) ?? iso.toUpperCase();
}

export function flagEmoji(iso: string | null | undefined): string {
  if (!iso || !/^[A-Za-z]{2}$/.test(iso)) return "";
  const code = iso.toUpperCase();
  return String.fromCodePoint(0x1f1e6 + code.charCodeAt(0) - 65, 0x1f1e6 + code.charCodeAt(1) - 65);
}

export function countryLabel(iso: string | null | undefined, fallback?: string | null): string {
  if (!iso) return fallback || "Unknown location";
  return `${flagEmoji(iso)} ${countryName(iso)}`.trim();
}

export function countrySortKey(country: string | null): string {
  return country && country.trim() ? country.toLowerCase() : "\uffff";
}

export function validPortSpec(value: string): { start: number; end: number } | null {
  const trimmed = value.trim();
  if (!trimmed) return null;
  const range = trimmed.match(/^(\d{1,5})\s*-\s*(\d{1,5})$/);
  if (range) {
    const start = Number(range[1]);
    const end = Number(range[2]);
    if (start >= 1 && start <= 65535 && end >= start && end <= 65535) {
      return { start, end };
    }
    return null;
  }
  if (!/^\d{1,5}$/.test(trimmed)) return null;
  const port = Number(trimmed);
  if (port < 1 || port > 65535) return null;
  return { start: port, end: port };
}

export function validPortName(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed) return true;
  return trimmed.length <= 64 && /^[\p{L}\p{N} ._-]+$/u.test(trimmed);
}

export function normalizePortSpec(value: string): string {
  const parsed = validPortSpec(value);
  if (!parsed) return value.trim();
  return parsed.end > parsed.start ? `${parsed.start}-${parsed.end}` : `${parsed.start}`;
}

export function formatTimestamp(value: string | null | undefined): string {
  return value || "just now";
}

export function stateLabel(kind: string): string {
  switch (kind) {
    case "running":
      return "Running";
    case "stopped":
      return "Stopped";
    case "failed":
      return "Failed";
    default:
      return "Unknown";
  }
}

export function debounce<T extends (...args: never[]) => void>(fn: T, delay = 250): T {
  let handle: number | undefined;
  return ((...args: never[]) => {
    window.clearTimeout(handle);
    handle = window.setTimeout(() => fn(...args), delay);
  }) as T;
}
