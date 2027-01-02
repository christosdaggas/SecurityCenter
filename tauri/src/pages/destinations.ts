import { api } from "../api";
import { sparklineSvg, updateWorldMapLevels, worldMapSvg } from "../components/charts";
import { formatError, loadingState, openModal } from "../components/ui";
import {
  countryName,
  displayProcessName,
  escapeHtml,
  flagEmoji,
  formatBytes,
  formatRate,
  protocolOf,
} from "../format";
import type { Connection, Talker } from "../types";

/** Samples only live as long as the dashboard or its detail view. */
export class AppHistory {
  private samples = new Map<string, number[]>();
  private previous = new Map<number, number>();
  private timestamp = 0;

  sample(connections: Connection[]) {
    const now = performance.now();
    const elapsed = Math.max(0.5, (now - this.timestamp) / 1000);
    this.timestamp = now;
    const totals = new Map<string, number>();
    const current = new Map<number, number>();
    for (const c of connections) {
      const bytes = c.bytesIn + c.bytesOut;
      const delta = Math.max(0, bytes - (this.previous.get(c.inode) ?? bytes));
      current.set(c.inode, bytes);
      totals.set(c.process, (totals.get(c.process) ?? 0) + delta / 1024 / elapsed);
    }
    this.previous = current;
    this.samples = new Map(
      Array.from(totals, ([name, rate]) => [name, [...(this.samples.get(name) ?? []).slice(-23), rate]]),
    );
  }

  rates(name: string) {
    return this.samples.get(name) ?? [];
  }
}

function counts(items: string[]) {
  const grouped = new Map<string, number>();
  for (const item of items) grouped.set(item, (grouped.get(item) ?? 0) + 1);
  return new Map([...grouped].sort((a, b) => b[1] - a[1]));
}

export function openDestinations(dashboardHistory?: AppHistory) {
  const history = dashboardHistory ?? new AppHistory();
  const body = document.createElement("div");
  body.className = "destinations";
  body.innerHTML = `<div class="geo-map">${loadingState("Loading offline map…")}</div>
    <div class="breakdown"></div><div class="app-history"></div>`;
  const map = body.querySelector<HTMLElement>(".geo-map")!;
  const summary = body.querySelector<HTMLElement>(".breakdown")!;
  const apps = body.querySelector<HTMLElement>(".app-history")!;
  let closed = false;
  let timer: number | undefined;
  let countries = new Map<string, number>();
  openModal({
    title: "Destinations",
    description: "Live outbound sockets · Local GeoIP data",
    size: "lg",
    body,
    onClose() {
      closed = true;
      window.clearTimeout(timer);
    },
  });
  void api
    .worldMap()
    .then((world) => {
      if (!closed) map.innerHTML = worldMapSvg(world, countries);
    })
    .catch((error) => {
      map.textContent = formatError(error);
    });
  let talkers: Talker[] = [];
  const group = (title: string, rows: string[]) =>
    `<section><h3>${title}</h3>${rows.join("") || "No data"}</section>`;
  const row = (key: string, value: string) =>
    `<div class="row-between"><span class="truncate">${escapeHtml(key)}</span>${escapeHtml(value)}</div>`;
  async function update() {
    try {
      const exposure = await api.networkExposure();
      if (closed) return;
      const sockets = exposure.connections;
      talkers = exposure.talkers?.filter((t) => t.total > 0) ?? [];
      if (!dashboardHistory) history.sample(sockets);
      countries = counts(sockets.flatMap((c) => (c.countryIso ? [c.countryIso.toUpperCase()] : [])));
      const svg = map.querySelector("svg");
      if (svg) updateWorldMapLevels(svg, countries);
      const hosts = counts(sockets.map((c) => c.remoteAddr));
      const protocols = counts(sockets.map((c) => protocolOf(c.remotePort)));
      summary.innerHTML =
        group(
          "Countries",
          [...countries].map(([iso, n]) => row(`${flagEmoji(iso)} ${countryName(iso)}`, `${n}`)),
        ) +
        group(
          "Protocols",
          [...protocols].map(([name, n]) => row(name, `${Math.round((100 * n) / sockets.length)}%`)),
        ) +
        group(
          "Top remote hosts",
          talkers.length
            ? talkers.slice(0, 5).map((t) => row(t.addr, formatBytes(t.total)))
            : [...hosts].slice(0, 5).map(([ip, n]) => row(ip, `${n} sockets`)),
        );
      const programs = new Map<string, Set<string>>();
      for (const c of sockets) {
        if (!programs.has(c.process)) programs.set(c.process, new Set());
        programs.get(c.process)!.add(`${c.remoteAddr}:${c.remotePort}`);
      }
      apps.innerHTML = group(
        "Active apps",
        [...programs].map(([name, addresses]) => {
          const rates = history.rates(name);
          return `<div class="history-row"><strong>${escapeHtml(displayProcessName(name))}</strong>
          <span>${escapeHtml([...addresses].join(", "))}</span>${sparklineSvg(rates)}
          <span>${formatRate(rates.at(-1) ?? 0)}</span></div>`;
        }),
      );
    } catch (error) {
      summary.textContent = formatError(error);
    }
    if (!closed) timer = window.setTimeout(update, 5000);
  }
  void update();
}
