import { api } from "../api";
import type { App } from "../app";
import { emptyState, formatError, loadingState, toast } from "../components/ui";
import {
  brickKind,
  grouped,
  kindLabel,
  mountWall,
  sortEndpoints,
  wallCounts,
  endpointKey as keyOf,
  type BrickKind,
  type WallHandle,
} from "../components/wall";
import { escapeAttr, escapeHtml } from "../format";
import { icon } from "../icons";
import type { ListeningEndpoint, NetworkExposure } from "../types";
import { blockPortWithConfirm, stopServiceWithConfirm } from "./exposure-actions";
import type { Page } from "./page";

type Tab = "network" | "local";

export function createNetworkExposurePage(app: App): Page {
  let root: HTMLElement | null = null;
  let mounted = false;
  let data: NetworkExposure | null = null;
  let wall: WallHandle | null = null;
  let tab: Tab = "network";
  let groups = true;
  let selectedKey = app.selectedEndpoint;
  app.selectedEndpoint = "";

  function el<T extends HTMLElement>(id: string): T | null {
    return root?.querySelector<T>(`#${id}`) ?? null;
  }

  const nameOf = (endpoint: ListeningEndpoint) =>
    endpoint.serviceName ?? endpoint.displayName ?? `Port ${endpoint.port}`;

  function badgeFor(kind: BrickKind): string {
    const tone = kind === "open" ? "badge-open" : kind === "held" ? "badge-brick" : "";
    return `<span class="badge ${tone}">${kindLabel(kind)}</span>`;
  }

  function markup(): string {
    return `
      <div class="page exposure-page">
        <section class="panel exposure-wall-panel">
          <header class="panel-head"><h2 id="exposure-title">Checking listening ports…</h2>
          <button class="btn btn-sm" id="group-toggle" aria-pressed="true">Show sockets</button>
          <span class="live" id="exposure-status"></span>
          <button class="link" id="back-overview">Go to overview ${icon("arrow-right", 16)}</button></header>
          <div id="exposure-wall"></div>
        </section>
        <div class="exposure-layout">
            <section class="panel">
              <header class="panel-head">
                <div class="tabs" role="group" aria-label="Which ports to list" style="flex:1">
                  <button class="tab" type="button" data-tab="network" aria-pressed="true"><span>Network ports</span><span class="tab-count" id="tab-network-count"></span></button>
                  <button class="tab" type="button" data-tab="local" aria-pressed="false"><span>Local only</span><span class="tab-count" id="tab-local-count"></span></button>
                </div>

              </header>
              <div class="grid-head endpoint-row"><span>Port</span><span>Service</span><span>Program</span><span>Protocol</span><span>Access</span></div>
              <div id="endpoint-list">${loadingState("Scanning listening ports…")}</div>
            </section>

          <aside class="panel exposure-detail" id="endpoint-detail" aria-live="polite"></aside>
        </div>
      </div>
    `;
  }

  function sorted(): ListeningEndpoint[] {
    if (!data) return [];
    return groups ? grouped(data.endpoints).flatMap((g) => g.slice(0, 1)) : sortEndpoints(data.endpoints);
  }

  function listed(): ListeningEndpoint[] {
    // Reachable ports first: they are what the page is for.
    return sorted()
      .filter((endpoint) => (brickKind(endpoint) === "local") === (tab === "local"))
      .sort((a, b) => Number(brickKind(b) === "open") - Number(brickKind(a) === "open"));
  }

  function selected(): ListeningEndpoint | null {
    return sorted().find((endpoint) => keyOf(endpoint) === selectedKey) ?? null;
  }

  function renderList(): void {
    const host = el("endpoint-list");
    if (!host) return;
    const rows = listed();

    root?.querySelectorAll<HTMLButtonElement>("[data-tab]").forEach((button) => {
      button.setAttribute("aria-pressed", String(button.dataset.tab === tab));
    });

    if (rows.length === 0) {
      host.innerHTML =
        tab === "network"
          ? emptyState({
              icon: "shield-check",
              title: "Nothing listens on the network",
              text: "No listening sockets were found outside loopback.",
            })
          : emptyState({
              icon: "lock",
              title: "No local-only ports",
              text: "Ports bound to this computer alone appear here.",
            });
      return;
    }

    host.innerHTML = rows
      .map((endpoint) => {
        const kind = brickKind(endpoint);
        const active = keyOf(endpoint) === selectedKey;
        return `
          <button class="grid-row clickable endpoint-row ${active ? "selected" : ""}" type="button" data-endpoint="${escapeAttr(keyOf(endpoint))}" aria-pressed="${active}">
            <span class="mono ${kind}">${endpoint.port}</span>
            <strong class="truncate">${escapeHtml(nameOf(endpoint))}</strong>
            <span class="secondary truncate">${escapeHtml(endpoint.processName ?? "Unknown")}</span>
            <span class="secondary">${escapeHtml(endpoint.protocol.toUpperCase())}</span>
            <strong class="${kind}">${kind === "open" && endpoint.firewallStatus.kind === "unknown" ? "Review" : kindLabel(kind)}</strong>
            ${icon("chevron-right", 15)}
          </button>`;
      })
      .join("");
  }

  function renderDetail(): void {
    const host = el("endpoint-detail");
    if (!host) return;
    const endpoint = selected();
    if (!endpoint) {
      host.innerHTML = data
        ? emptyState({
            icon: "radar",
            title: "Pick a port",
            text: "Choose a listening port to see its details.",
          })
        : loadingState("Scanning listening ports…");
      return;
    }
    const kind = brickKind(endpoint);
    const process = endpoint.processName;
    const peers = groups
      ? (grouped(data?.endpoints ?? []).find((g) => g[0] === endpoint) ?? [endpoint])
      : [endpoint];
    const zones = [
      ...new Set(
        peers.flatMap(
          (e) =>
            e.access?.filter((a) => a.verdict !== "blocked").map((a) => a.zone) ??
            app
              .firewallSnapshot()
              ?.zones.filter((z) => z.isActive)
              .map((z) => z.name) ??
            [],
        ),
      ),
    ];
    const sentence =
      kind === "local"
        ? "Only programs on this computer can connect to this port."
        : kind === "held"
          ? "The local zone check found no allowed path."
          : endpoint.firewallStatus.kind === "unknown"
            ? "Access is uncertain. Review the active zones and policies."
            : "Allowed in at least one active zone. Internet access is unverified.";
    const facts: Array<[string, string, boolean]> = [
      ["Listening on", `${endpoint.localAddr}:${endpoint.port}`, true],
      ["Protocol", endpoint.protocol.toUpperCase(), false],
      ["Program", process ? `${process}${endpoint.pid ? ` / PID ${endpoint.pid}` : ""}` : "Unknown", false],
    ];
    if (endpoint.cmdline) facts.push(["Command", endpoint.cmdline, true]);
    facts.push(["Firewall", endpoint.firewallStatus.label, false]);
    if (kind !== "local")
      for (const a of endpoint.access ?? [])
        facts.push([`${a.zone} ${a.interfaces.join(", ")}`, `${a.verdict} · ${a.reason}`, false]);
    const block = `<button class="btn btn-primary" type="button" data-block>Block port ${endpoint.port}</button>`;
    const stop = process
      ? `<button class="btn" type="button" data-stop>Stop ${escapeHtml(process)}</button>`
      : "";
    host.innerHTML = `
      <div class="detail-heading">
        <div class="detail-title-row">
          <h2>${escapeHtml(nameOf(endpoint))} &nbsp; / &nbsp; ${endpoint.port}</h2>
          ${kind === "open" && endpoint.firewallStatus.kind === "unknown" ? '<span class="badge badge-warning">Unverified</span>' : badgeFor(kind)}
        </div>
        <p class="secondary">${sentence}</p>
      </div>
      ${facts
        .map(
          ([label, value, mono]) => `
            <div class="grid-row fact-row">
              <span class="muted">${escapeHtml(label)}</span>
              <span class="${mono ? "mono" : ""} fact-value" title="${escapeAttr(value)}">${escapeHtml(value)}</span>
            </div>
          `,
        )
        .join("")}
      ${peers.length > 1 ? `<details class="peers"><summary>${peers.length} listening sockets · show details</summary>${peers.map((p) => `<p>${escapeHtml(p.localAddr)} · PID ${p.pid ?? "—"} · inode ${p.inode}</p>`).join("")}</details>` : ""}
      <div class="detail-actions">
        ${endpoint.warning && kind === "open" ? `<p class="detail-warning">${icon("triangle-alert", 14)}${escapeHtml(endpoint.warning)}</p>` : ""}
        <div class="row">${kind !== "open" || !zones.length || !app.firewallSnapshot()?.connected ? stop : block + stop}</div>
        <span class="line-sub">${
          kind !== "open"
            ? process
              ? "Stopping the service requires authentication."
              : "No firewall change needed."
            : !app.firewallSnapshot()?.connected
              ? "Connect to firewalld to block this port."
              : zones.length
                ? `Permanent block · ${escapeHtml(zones.join(" or "))}`
                : "No matching active zone."
        }</span>
      </div>
    `;

    host.querySelector<HTMLButtonElement>("[data-block]")?.addEventListener("click", async (event) => {
      const button = event.currentTarget as HTMLButtonElement;
      if (await blockPortWithConfirm(button, endpoint.port, endpoint.protocol.toLowerCase(), zones))
        await refresh();
    });
    host.querySelector<HTMLButtonElement>("[data-stop]")?.addEventListener("click", async (event) => {
      const button = event.currentTarget as HTMLButtonElement;
      if (process && (await stopServiceWithConfirm(button, process))) await refresh();
    });
  }

  function select(endpoint: ListeningEndpoint): void {
    selectedKey = keyOf(endpoint);
    tab = brickKind(endpoint) === "local" ? "local" : "network";
    wall?.update(sorted(), endpoint);
    renderList();
    renderDetail();
    el("endpoint-list")?.querySelector(".selected")?.scrollIntoView({ block: "nearest" });
  }

  function render(): void {
    if (!data) return;
    const all = sorted();
    const counts = wallCounts(all);

    // Keep the selection across scans; otherwise start on the first reachable port.
    const existing = selected();
    if (existing) tab = brickKind(existing) === "local" ? "local" : "network";
    else {
      const first = all.find((endpoint) => brickKind(endpoint) === "open") ?? listed()[0] ?? all[0];
      selectedKey = first ? keyOf(first) : "";
      if (first) tab = brickKind(first) === "local" ? "local" : "network";
    }

    wall?.update(all, selected());
    const set = (id: string, value: string) => {
      const node = el(id);
      if (node) node.textContent = value;
    };
    set("tab-network-count", String(counts.open + counts.held));
    set("tab-local-count", String(counts.local));
    const unknown = all.some((e) => e.isExposed && e.firewallStatus.kind === "unknown");
    set(
      "exposure-title",
      app.firewallSnapshot()?.panicMode
        ? "Panic mode · Network traffic blocked"
        : `${counts.open} ${unknown ? "to review" : "allowed"} · ${all.length} ${groups ? "groups" : "sockets"}`,
    );
    set("exposure-status", `Live　${data.updatedAt}`);
    app.setNavCount("network-exposure", counts.open, "open");

    renderList();
    renderDetail();
    el("endpoint-list")?.querySelector(".selected")?.scrollIntoView({ block: "nearest" });
  }

  async function refresh(): Promise<void> {
    if (!mounted) return;
    try {
      const [exposure, firewall] = await Promise.all([
        api.networkExposure(),
        api.firewallSnapshot().catch(() => null),
      ]);
      if (!mounted) return;
      if (firewall) app.setFirewallSnapshot(firewall);
      else app.setCheckingState();
      data = firewall?.panicMode
        ? {
            ...exposure,
            endpoints: exposure.endpoints.map((endpoint) =>
              endpoint.isExposed
                ? {
                    ...endpoint,
                    firewallStatus: { ...endpoint.firewallStatus, kind: "blocked", label: "Panic mode" },
                  }
                : endpoint,
            ),
          }
        : exposure;
      render();
    } catch (error) {
      if (!mounted) return;
      data = null;
      wall?.update([]);
      app.setNavCount("network-exposure", 0);
      const title = el("exposure-title");
      if (title) title.textContent = "Port scan unavailable";
      for (const id of ["endpoint-detail", "exposure-status", "tab-network-count", "tab-local-count"]) {
        el(id)?.replaceChildren();
      }
      toast(formatError(error), "error");
      const host = el("endpoint-list");
      if (host) {
        host.innerHTML = emptyState({
          icon: "triangle-alert",
          title: "The port scan failed",
          text: formatError(error),
        });
      }
    }
  }

  function bind(): void {
    const toggle = el("group-toggle");
    toggle?.addEventListener("click", () => {
      if (!groups) {
        const first = grouped(data?.endpoints ?? []).find((g) =>
          g.some((p) => keyOf(p) === selectedKey),
        )?.[0];
        if (first) selectedKey = keyOf(first);
      }
      groups = !groups;
      toggle.textContent = groups ? "Show sockets" : "Group ports";
      toggle.setAttribute("aria-pressed", String(groups));
      render();
    });
    el("back-overview")?.addEventListener("click", () => void app.navigate("overview"));
    root?.querySelectorAll<HTMLButtonElement>("[data-tab]").forEach((button) => {
      button.addEventListener("click", () => {
        tab = button.dataset.tab === "local" ? "local" : "network";
        const first = listed()[0];
        if (first) select(first);
        else {
          selectedKey = "";
          wall?.update(sorted());
          renderList();
          renderDetail();
        }
      });
    });

    el("endpoint-list")?.addEventListener("click", (event) => {
      const row = (event.target as HTMLElement).closest<HTMLElement>("[data-endpoint]");
      const endpoint = row ? sorted().find((item) => keyOf(item) === row.dataset.endpoint) : undefined;
      if (endpoint) select(endpoint);
    });
  }

  return {
    async mount(container) {
      root = container;
      root.innerHTML = markup();
      mounted = true;
      bind();
      const wallHost = el("exposure-wall");
      if (wallHost) wall = mountWall(wallHost, select);
      renderDetail();
      await refresh();
    },
    refresh,
    destroy() {
      mounted = false;
      wall?.destroy();
      wall = null;
      root = null;
    },
  };
}
