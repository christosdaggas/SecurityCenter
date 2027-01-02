import { dropdown } from "../components/dropdown";
import { api } from "../api";
import type { App } from "../app";
import { areaChartSvg } from "../components/charts";
import { emptyState, formatError, loadingState, setButtonBusy, toast } from "../components/ui";
import {
  brickKind,
  mountWall,
  grouped,
  sortEndpoints,
  wallCounts,
  endpointKey,
  type WallCounts,
  type WallHandle,
} from "../components/wall";
import {
  countryName,
  flagEmoji,
  processIcon,
  displayProcessName,
  escapeAttr,
  escapeHtml,
  formatRate,
} from "../format";
import { icon } from "../icons";
import type {
  Connection,
  FirewallSnapshot,
  ListeningEndpoint,
  LiveConnections,
  NetworkExposure,
  SystemService,
} from "../types";
import { blockPortWithConfirm } from "./exposure-actions";
import { AppHistory, openDestinations } from "./destinations";
import type { Page } from "./page";

interface AppRow {
  process: string;
  count: number;
  downKb: number;
  upKb: number;
  countryIso: string | null;
}

interface ChartState {
  inbound: number[];
  outbound: number[];
  previous: { rx: number; tx: number } | null;
  previousTime: number;
  selected: string;
}

const CHART_POINTS = 60;
const PORTS_PER_GROUP = 8;
const REACHABLE_ROWS = 3;
const SERVICE_ROWS = 4;
const COUNTRY_ROWS = 4;

export function createOverviewPage(app: App): Page {
  const history = new AppHistory();
  let root: HTMLElement | null = null;
  let mounted = false;
  let liveTimer: number | undefined;
  let slowTimer: number | undefined;
  let chartTimer: number | undefined;
  let wall: WallHandle | null = null;
  let interfaces: ReturnType<typeof dropdown> | null = null;

  let snapshot: FirewallSnapshot | null = app.firewallSnapshot();
  let exposure: NetworkExposure | null = null;
  let services: SystemService[] | null = null;
  let previousSockets = new Map<number, [number, number]>();
  let previousLiveTime = 0;
  let apps: AppRow[] = [];
  let countries: Array<{ iso: string; count: number }> = [];
  let sessionCount = 0;
  let errorShown = false;

  const chart: ChartState = {
    inbound: new Array(CHART_POINTS).fill(0),
    outbound: new Array(CHART_POINTS).fill(0),
    previous: null,
    previousTime: performance.now(),
    selected: "",
  };

  function el<T extends HTMLElement>(id: string): T | null {
    return root?.querySelector<T>(`#${id}`) ?? null;
  }

  function staticMarkup(): string {
    return `
      <div class="overview-page">
        <section class="panel wall-hero" aria-live="polite">
          <div class="wall-summary">
            <h2 id="wall-headline">Checking listening ports…</h2>
            <p id="wall-sub"></p>
            <button class="btn btn-primary" type="button" id="review-open">Review exposure ${icon("arrow-right", 16)}</button>
          </div>
          <div id="overview-wall"></div>
          <div class="wall-notice" hidden>
            <div class="row">${icon("ban", 36)}<div><h2></h2><p></p></div><button class="btn btn-primary" id="wall-recover"></button></div>
            <div class="row">${icon("info", 16)}<span></span></div>
          </div>
        </section>
        <div class="overview-grid">
          <section class="panel traffic">
            <header class="panel-head"><h2>Network traffic</h2><span class="live" id="traffic-time"></span><div class="dropdown" id="iface-select"></div></header>
            <div class="traffic-now">
              <span class="open" title="Download">${icon("arrow-down", 20)} <b id="rate-down">0 B/s</b></span>
              <span class="held" title="Upload">${icon("arrow-up", 20)} <b id="rate-up">0 B/s</b></span>
              <span class="panel-note">Last 60 seconds</span>
            </div>
            <div class="traffic-chart" id="network-chart">${areaChartSvg(chart.inbound, chart.outbound)}</div>
          </section>
          <section class="panel reachable">
            <header class="panel-head"><h2>Allowed ports</h2><button class="link" data-go="network-exposure">View all ${icon("chevron-right", 15)}</button></header>
            <div id="reachable-list">${loadingState("Scanning listening ports…")}</div>
          </section>
          <section class="panel activity">
            <div id="apps-panel">
              <header class="panel-head"><h2>Active apps</h2><span class="panel-note" id="apps-note"></span></header>
              <div id="apps-list">${loadingState("Reading sockets…")}</div>
              <button class="link" data-go="connections"><span id="all-apps">View all apps</span>${icon("arrow-right", 15)}</button>
            </div>
            <div class="countries">
              <header class="panel-head"><h2><button class="map-link" title="Open offline map, protocols and app history">Destinations</button></h2><span class="panel-note" id="countries-note">Sockets</span></header>
              <div id="countries-list">${loadingState("Reading sockets…")}</div>
            </div>
          </section>
          <section class="panel health">
            <header class="panel-head"><h2>System services</h2><span class="panel-note" id="services-note"></span></header>
            <div id="services-list">${loadingState("Reading systemd units…")}</div>
            <button class="link" data-go="system-services">Manage services ${icon("arrow-right", 15)}</button>
          </section>
        </div>
        <div class="compact-links">
          <button class="panel" data-go="connections">Active apps ${icon("chevron-right")}</button>
          <button class="panel map-link">Destinations ${icon("chevron-right")}</button>
          <button class="panel" data-go="system-services">System services ${icon("chevron-right")}</button>
        </div>
      </div>
    `;
  }

  function plural(count: number, one: string, many = `${one}s`): string {
    return `${count} ${count === 1 ? one : many}`;
  }

  /* ───────────── The wall and its headline ───────────── */

  function renderHeadline(counts: WallCounts | null): void {
    const headline = el("wall-headline");
    const sub = el("wall-sub");

    if (!headline || !sub) return;
    const notice = root?.querySelector<HTMLElement>(".wall-notice");
    const recovery = el<HTMLButtonElement>("wall-recover");
    if (notice && recovery) {
      notice.hidden = !snapshot || (snapshot.connected && !snapshot.panicMode);
      if (!notice.hidden) {
        const panic = snapshot?.connected && snapshot.panicMode;
        notice.querySelector("h2")!.textContent = panic
          ? "All network traffic is blocked"
          : "Firewall unavailable";
        notice.querySelector("p")!.textContent = panic
          ? "Panic mode blocks incoming and outgoing traffic, including remote access."
          : "Security Center could not connect to firewalld.";
        notice.querySelector("span")!.textContent = panic
          ? "Your saved rules are unchanged."
          : "Check the firewall service before relying on protection.";
        recovery.textContent = panic ? "Restore traffic" : "System services";
        recovery.onclick = () => {
          if (panic) document.querySelector<HTMLButtonElement>("#panic-button")?.click();
          else void app.navigate("system-services");
        };
        return;
      }
    }

    if (!counts) {
      headline.textContent = "Checking what is listening…";
      sub.textContent = "Reading the listening ports and the firewall rules.";
    } else if (counts.total === 0) {
      headline.textContent = "No listening ports";
      sub.textContent = "No program is waiting for incoming connections.";
    } else {
      const unknown = exposure?.endpoints.some((e) => e.isExposed && e.firewallStatus.kind === "unknown");
      headline.textContent = `${plural(counts.open, "port")} ${unknown ? "to review" : "allowed"}`;
      sub.textContent = `${plural(counts.total, "port group")} · ${plural(exposure?.endpoints.length ?? 0, "socket")}`;
    }
  }

  function renderReachable(open: ListeningEndpoint[]): void {
    const host = el("reachable-list");

    if (!host) return;

    if (open.length === 0) {
      host.innerHTML = emptyState({
        icon: "shield-check",
        title: "No allowed listeners found",
        text: "No network listeners were flagged by the current firewall scan.",
      });
      return;
    }

    const rows = open.slice(0, REACHABLE_ROWS).map((endpoint) => {
      const name = endpoint.serviceName ?? endpoint.displayName ?? `Port ${endpoint.port}`;
      const process = endpoint.processName ?? "unknown program";
      return `
        <div class="grid-row reachable-row">
          <span class="port-tag open">${endpoint.port}</span>
          <span class="two-line">
            <span class="line-main">${escapeHtml(name)}</span>
            <span class="line-sub">${endpoint.firewallStatus.kind === "unknown" ? "Unverified" : escapeHtml(process)}　/　${escapeHtml(endpoint.protocol.toUpperCase())}</span>
          </span>
          <button class="btn btn-sm" type="button" data-block-port="${endpoint.port}" data-block-protocol="${escapeAttr(endpoint.protocol.toLowerCase())}">Block</button>
        </div>
      `;
    });
    host.innerHTML = rows.join("");

    host.querySelectorAll<HTMLButtonElement>("[data-block-port]").forEach((button, index) => {
      const zones =
        open[index]?.access?.filter((a) => a.verdict !== "blocked").map((a) => a.zone) ??
        snapshot?.zones.filter((z) => z.isActive).map((z) => z.name) ??
        [];
      button.disabled = !snapshot?.connected || !zones.length;
      button.addEventListener("click", async () => {
        const port = Number(button.dataset.blockPort);
        const protocol = button.dataset.blockProtocol;
        if (!port || !protocol) return;
        if (await blockPortWithConfirm(button, port, protocol, zones)) await refreshSlow();
      });
    });
  }

  function renderExposure(): void {
    const items = grouped(exposure?.endpoints ?? []).flatMap((g) => g.slice(0, 1));
    const counts = exposure ? wallCounts(items) : null;
    const heading = root?.querySelector(".reachable h2");
    if (heading)
      heading.textContent = items.some((e) => e.isExposed && e.firewallStatus.kind === "unknown")
        ? "Ports to review"
        : "Allowed ports";
    renderHeadline(counts);
    if (!exposure || !counts) return;
    if (snapshot?.panicMode) {
      wall?.update([]);
      const host = el("reachable-list");
      if (host)
        host.innerHTML = emptyState({
          icon: "ban",
          title: "Panic mode",
          text: "Restore traffic to allow connections again.",
        });
      app.setNavCount("network-exposure", 0);
      return;
    }

    wall?.update(items);
    renderReachable(sortEndpoints(items).filter((endpoint) => brickKind(endpoint) === "open"));
    app.setNavCount("network-exposure", counts.open, "open");
  }

  /* ───────────── System services ───────────── */

  function renderServices(): void {
    const host = el("services-list");
    const note = el("services-note");
    if (!host || !services) return;

    const running = services.filter((service) => service.stateKind === "running").length;
    const failed = services.filter((service) => service.stateKind === "failed");
    if (note) note.textContent = `${running} of ${services.length} running`;
    app.setNavCount("system-services", failed.length, "bad");

    if (services.length === 0) {
      host.innerHTML = emptyState({
        icon: "cpu",
        title: "No services found",
        text: "systemd did not return any security-related units.",
      });
      return;
    }

    const order = { failed: 0, running: 2, stopped: 1, unknown: 3 } as const;
    const shown = [...services]
      .sort((a, b) => order[a.stateKind] - order[b.stateKind] || a.displayName.localeCompare(b.displayName))
      .slice(0, SERVICE_ROWS);

    host.innerHTML = shown
      .map((service) => {
        const dot = service.stateKind === "running" ? "ok" : service.stateKind === "failed" ? "err" : "";
        const state =
          service.stateKind === "running"
            ? "Running"
            : service.stateKind === "failed"
              ? "Failed"
              : service.stateKind === "stopped"
                ? "Stopped"
                : "Unknown";
        return `
          <div class="grid-row unit-row">
            <span class="status-dot ${dot}"></span>
            <span class="truncate" title="${escapeAttr(service.name)}">${escapeHtml(service.displayName)}</span>
            <span class="state ${dot}">${state}</span>
            ${service.stateKind === "failed" ? `<button class="btn btn-sm" type="button" data-restart="${escapeAttr(service.name)}">Restart</button>` : ""}
          </div>
        `;
      })
      .join("");

    host.querySelectorAll<HTMLButtonElement>("[data-restart]").forEach((button) => {
      button.addEventListener("click", async () => {
        const unit = button.dataset.restart;
        if (!unit) return;
        setButtonBusy(button, true, "Restarting…");
        try {
          toast(await api.systemServiceAction(unit, "restart"), "success");
          window.setTimeout(() => void refreshSlow(), 600);
        } catch (error) {
          toast(formatError(error), "error");
          setButtonBusy(button, false);
        }
      });
    });
  }

  /* ───────────── Live connections ───────────── */

  function aggregate(connections: Connection[]): void {
    const now = performance.now();
    const seconds = previousLiveTime ? Math.max(0.5, (now - previousLiveTime) / 1000) : 5;
    previousLiveTime = now;

    const byApp = new Map<
      string,
      { count: number; deltaIn: number; deltaOut: number; iso: Map<string, number> }
    >();
    const isoCounts = new Map<string, number>();
    const currentSockets = new Map<number, [number, number]>();

    for (const connection of connections) {
      const process = connection.process || "unknown";
      const previous = previousSockets.get(connection.inode) ?? [connection.bytesIn, connection.bytesOut];
      currentSockets.set(connection.inode, [connection.bytesIn, connection.bytesOut]);

      let entry = byApp.get(process);
      if (!entry) {
        entry = { count: 0, deltaIn: 0, deltaOut: 0, iso: new Map() };
        byApp.set(process, entry);
      }
      entry.count += 1;
      entry.deltaIn += Math.max(0, connection.bytesIn - previous[0]);
      entry.deltaOut += Math.max(0, connection.bytesOut - previous[1]);

      const iso = connection.countryIso?.toUpperCase();
      if (iso) {
        entry.iso.set(iso, (entry.iso.get(iso) ?? 0) + 1);
        isoCounts.set(iso, (isoCounts.get(iso) ?? 0) + 1);
      }
    }

    previousSockets = currentSockets;
    sessionCount = connections.length;
    countries = [...isoCounts.entries()]
      .map(([iso, count]) => ({ iso, count }))
      .sort((a, b) => b.count - a.count || a.iso.localeCompare(b.iso));
    apps = [...byApp.entries()]
      .map(([process, entry]) => ({
        process,
        count: entry.count,
        downKb: entry.deltaIn / 1024 / seconds,
        upKb: entry.deltaOut / 1024 / seconds,
        countryIso: [...entry.iso.entries()].sort((a, b) => b[1] - a[1])[0]?.[0] ?? null,
      }))
      .sort(
        (a, b) =>
          b.downKb + b.upKb - (a.downKb + a.upKb) || b.count - a.count || a.process.localeCompare(b.process),
      );
  }

  function renderCountries(): void {
    const host = el("countries-list");
    const note = el("countries-note");
    if (!host) return;
    if (note) note.title = `${plural(countries.length, "country", "countries")}`;
    if (countries.length === 0) {
      host.innerHTML = emptyState({
        icon: "globe",
        title: sessionCount === 0 ? "No remote connections" : "Countries not known yet",
        text:
          sessionCount === 0
            ? "When a program connects to another computer, its country shows here."
            : "The country database is still loading.",
      });
      return;
    }
    const max = Math.max(1, countries[0]?.count ?? 1);
    host.innerHTML = countries
      .slice(0, COUNTRY_ROWS)
      .map(
        (row) => `
          <div class="grid-row country-row">
            <span class="cc">${flagEmoji(row.iso) || escapeHtml(row.iso)}</span>
            <span class="truncate">${escapeHtml(countryName(row.iso))}</span>
            <span class="share-bar"><span style="width:${Math.max(3, Math.round((row.count / max) * 100))}%"></span></span>
            <span class="end numeric line-main">${row.count}</span>
          </div>
        `,
      )
      .join("");
  }

  function renderApps(): void {
    const panel = el("apps-panel");
    const host = el("apps-list");
    const note = el("apps-note");
    if (!host) return;
    const show = app.settings.showConnectionsOverview;
    panel?.classList.toggle("hidden", !show);
    root?.querySelector(".compact-links button")?.classList.toggle("hidden", !show);
    const link = el("all-apps");
    if (link) link.textContent = `View all ${plural(apps.length, "app")}`;
    if (note)
      note.textContent = apps.length
        ? `${plural(apps.length, "app")}, ${plural(sessionCount, "socket")}`
        : "";

    if (apps.length === 0) {
      host.innerHTML = emptyState({
        icon: "activity",
        title: "Nothing is talking",
        text: "When a program connects to another computer, it shows here with its live speed.",
      });
      return;
    }

    const limit = Math.max(1, app.settings.dashboardMaxApps);
    const rows = apps.slice(0, limit).map((item) => {
      const where = item.countryIso ? `, mostly ${item.countryIso}` : "";
      return `
        <div class="grid-row apps-grid">
          <span class="avatar ${processIcon(item.process, 0)}">${icon(processIcon(item.process, 0), 16)}</span>
          <span class="truncate" title="${escapeAttr(item.process + where)}">${escapeHtml(displayProcessName(item.process))}</span>
          <span class="muted">${item.count}</span>
          <span class="rate">${icon("arrow-down", 14)}${formatRate(item.downKb)}</span>
          <span class="rate secondary">${icon("arrow-up", 14)}${formatRate(item.upKb)}</span>
        </div>
      `;
    });
    host.innerHTML = rows.join("");
  }

  /* ───────────── Refreshers ───────────── */

  async function refreshLive(): Promise<void> {
    if (!mounted) return;
    try {
      const live: LiveConnections = await api.liveConnections();
      if (!mounted) return;
      history.sample(live.connections);
      aggregate(live.connections);
      app.setNavCount("connections", live.connections.length);
      renderCountries();
      renderApps();
    } catch (error) {
      if (!errorShown && mounted) {
        errorShown = true;
        toast(formatError(error), "error");
      }
    }
  }

  /** Firewall state, listening ports and services: they change rarely. */
  async function refreshSlow(): Promise<void> {
    if (!mounted) return;
    const [firewallResult, exposureResult, servicesResult] = await Promise.allSettled([
      api.firewallSnapshot(),
      api.networkExposure(),
      api.listSystemServices(),
    ]);
    if (!mounted) return;

    if (firewallResult.status === "fulfilled") {
      snapshot = firewallResult.value;
      app.setFirewallSnapshot(snapshot);
      if (snapshot.error && !errorShown) {
        errorShown = true;
        toast(snapshot.error, "warning");
      }
    } else {
      app.setFirewallState(false, false);
      snapshot = app.firewallSnapshot();
    }

    if (exposureResult.status === "fulfilled") {
      exposure = exposureResult.value;
    } else {
      exposure = null;
      wall?.update([]);
      const host = el("reachable-list");
      if (host) {
        host.innerHTML = emptyState({
          icon: "triangle-alert",
          title: "The port scan failed",
          text: formatError(exposureResult.reason),
        });
      }
    }
    renderExposure();
    if (!exposure) {
      const headline = el("wall-headline"),
        sub = el("wall-sub");
      if (headline) headline.textContent = "Port scan unavailable";
      if (sub) sub.textContent = "Refresh to try again.";
    }

    if (servicesResult.status === "fulfilled") {
      services = servicesResult.value;
      renderServices();
    } else if (!services) {
      const host = el("services-list");
      if (host) {
        host.innerHTML = emptyState({
          icon: "triangle-alert",
          title: "Could not read system services",
          text: formatError(servicesResult.reason),
        });
      }
    }
  }

  function renderChart(): void {
    const canvas = el("network-chart");
    if (canvas) canvas.innerHTML = areaChartSvg(chart.inbound, chart.outbound);
  }

  async function refreshChart(): Promise<void> {
    if (!mounted) return;
    try {
      const counters = await api.networkCounters();
      if (!mounted) return;
      const names = counters.interfaces.map((iface) => iface.name);
      if (chart.selected && !names.includes(chart.selected)) resetInterface("");
      interfaces?.(["", ...names], chart.selected, "All interfaces");
      const time = el("traffic-time");
      if (time) time.textContent = `Live　${new Date().toTimeString().slice(0, 8)}`;
      const selected = counters.interfaces.filter((iface) =>
        chart.selected ? iface.name === chart.selected : iface.name !== "lo",
      );
      const rx = selected.reduce((sum, iface) => sum + iface.rxBytes, 0);
      const tx = selected.reduce((sum, iface) => sum + iface.txBytes, 0);
      const now = performance.now();
      const elapsed = Math.max(0.2, (now - chart.previousTime) / 1000);

      if (chart.previous) {
        const downKb = Math.max(0, rx - chart.previous.rx) / 1024 / elapsed;
        const upKb = Math.max(0, tx - chart.previous.tx) / 1024 / elapsed;
        chart.inbound.push(downKb);
        chart.outbound.push(upKb);
        while (chart.inbound.length > CHART_POINTS) chart.inbound.shift();
        while (chart.outbound.length > CHART_POINTS) chart.outbound.shift();
        renderChart();
        const down = el("rate-down");
        const up = el("rate-up");
        if (down) down.textContent = formatRate(downKb);
        if (up) up.textContent = formatRate(upKb);
      }

      chart.previous = { rx, tx };
      chart.previousTime = now;
    } catch {
      // The chart keeps its last sample when a reading fails.
    }
  }

  function resetInterface(value: string) {
    chart.selected = value;
    chart.inbound = new Array(CHART_POINTS).fill(0);
    chart.outbound = new Array(CHART_POINTS).fill(0);
    chart.previous = null;
    chart.previousTime = performance.now();
    for (const id of ["rate-down", "rate-up"]) {
      const rate = el(id);
      if (rate) rate.textContent = "0 B/s";
    }
    renderChart();
  }

  function bindActions() {
    root
      ?.querySelectorAll<HTMLButtonElement>(".map-link")
      .forEach((button) => (button.onclick = () => openDestinations(history)));
    el("review-open")?.addEventListener("click", () => void app.navigate("network-exposure"));
    root
      ?.querySelectorAll<HTMLButtonElement>("[data-go]")
      .forEach((b) => (b.onclick = () => void app.navigate(b.dataset.go!)));
    const host = el("iface-select");
    if (host)
      interfaces = dropdown(host, "Network interface", (value) => {
        resetInterface(value);
        void refreshChart();
      });
  }

  return {
    async mount(container) {
      root = container;
      root.innerHTML = staticMarkup();
      mounted = true;
      bindActions();
      const wallHost = el("overview-wall");
      if (wallHost) {
        wall = mountWall(
          wallHost,
          (endpoint) => {
            app.selectedEndpoint = endpointKey(endpoint);
            void app.navigate("network-exposure");
          },
          PORTS_PER_GROUP,
        );
      }
      renderHeadline(null);
      await Promise.all([refreshSlow(), refreshLive(), refreshChart()]);
      if (!mounted) return;

      liveTimer = window.setInterval(() => void refreshLive(), 5000);
      slowTimer = window.setInterval(() => void refreshSlow(), 30000);
      chartTimer = window.setInterval(() => void refreshChart(), 1000);
    },

    async refresh() {
      await Promise.all([refreshSlow(), refreshLive(), refreshChart()]);
    },

    settingsChanged() {
      renderApps();
    },

    destroy() {
      mounted = false;
      window.clearInterval(liveTimer);
      window.clearInterval(slowTimer);
      window.clearInterval(chartTimer);
      wall?.destroy();
      wall = null;
      root = null;
    },
  };
}
