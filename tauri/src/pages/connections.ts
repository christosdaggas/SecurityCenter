import { api } from "../api";
import type { App } from "../app";
import { emptyState, formatError, loadingState, toast } from "../components/ui";
import {
  countryName,
  flagEmoji,
  processIcon,
  countrySortKey,
  displayProcessName,
  escapeAttr,
  escapeHtml,
  formatBytes,
  protocolOf,
} from "../format";
import { icon } from "../icons";
import type { LiveConnections } from "../types";
import { openIpDetails } from "./ip-details";
import type { Page } from "./page";

interface ConnectionGroup {
  process: string;
  pid: number | null;
  protocol: string;
  addr: string;
  port: number;
  count: number;
  bytesIn: number;
  bytesOut: number;
  country: string | null;
  countryIso: string | null;
}

type SortMode = "traffic" | "application" | "country" | "connections";

export function createConnectionsPage(app: App): Page {
  let root: HTMLElement | null = null;
  let mounted = false;
  let timer: number | undefined;
  let groups: ConnectionGroup[] = [];
  let search = "";
  let sortMode: SortMode = "traffic";
  let updatedAt = "";

  function el<T extends HTMLElement>(id: string): T | null {
    return root?.querySelector<T>(`#${id}`) ?? null;
  }

  function markup(): string {
    const total = (id: string, label: string) =>
      `<span class="total"><b id="${id}">0</b><span>${label}</span></span>`;
    return `
      <div class="page connections-page">
        <section class="panel"><div class="totals">
          ${total("summary-connections", "sockets")}
          ${total("summary-apps", "apps")}
          ${total("summary-hosts", "remote hosts")}
          ${total("summary-traffic", "transferred")}
          <span class="totals-note"><span class="status-dot ok"></span><span id="connections-updated">Waiting for the first reading</span></span>
        </div>

          <div class="grid-head conn-grid">
            <span>Application</span><span>Destination</span><span>Country</span><span>Protocol</span>
            <span class="end">Sockets</span><span class="end">Received</span><span class="end">Sent</span><span>Traffic share</span>
          </div>
          <div id="connections-body">${loadingState("Scanning active connections…")}</div>
        <footer class="panel-foot">${icon("info", 16)}Select a destination for IP details. Country data comes from the local database.</footer></section>
      </div>
    `;
  }

  function headerMarkup(): string {
    return `
      <div class="search" >
        ${icon("search", 15)}
        <input id="connection-search" type="search" placeholder="Search app, address, port or country" autocomplete="off" aria-label="Search connections" />
        <button class="search-clear hidden" id="search-clear" type="button" aria-label="Clear search">${icon("x", 14)}</button>
      </div>
      <span class="sort-label">Sort by</span><div class="segmented" role="group" aria-label="Sort connections">
        <button type="button" data-sort="traffic" aria-pressed="true">Traffic</button>
        <button type="button" data-sort="application" aria-pressed="false">App</button>
        <button type="button" data-sort="country" aria-pressed="false">Country</button>
        <button type="button" data-sort="connections" aria-pressed="false">Sockets</button>
      </div>
    `;
  }

  function bind(): void {
    const actions = app.pageActions();
    if (!actions) return;
    actions.innerHTML = headerMarkup();

    const searchInput = actions.querySelector<HTMLInputElement>("#connection-search");
    const clear = actions.querySelector<HTMLElement>("#search-clear");
    searchInput?.addEventListener("input", () => {
      search = (searchInput?.value ?? "").trim().toLowerCase();
      clear?.classList.toggle("hidden", search.length === 0);
      render();
    });
    clear?.addEventListener("click", () => {
      search = "";
      if (searchInput) {
        searchInput.value = "";
        searchInput.focus();
      }
      clear?.classList.add("hidden");
      render();
    });
    actions.querySelectorAll<HTMLButtonElement>("[data-sort]").forEach((button) => {
      button.addEventListener("click", () => {
        sortMode = (button.dataset.sort ?? "traffic") as SortMode;
        actions.querySelectorAll<HTMLButtonElement>("[data-sort]").forEach((item) => {
          item.setAttribute("aria-pressed", String(item === button));
        });
        render();
      });
    });

    el("connections-body")?.addEventListener("click", (event) => {
      const row = (event.target as HTMLElement).closest<HTMLElement>("[data-addr]");
      if (!row) return;
      const group = groups.find(
        (item) =>
          item.addr === row.dataset.addr &&
          item.port === Number(row.dataset.port) &&
          item.process === row.dataset.process,
      );
      if (!group) return;
      openIpDetails(app, {
        ip: group.addr,
        port: group.port,
        protocol: group.protocol,
        process: group.process,
        pid: group.pid,
        bytesIn: group.bytesIn,
        bytesOut: group.bytesOut,
        country: group.country,
      });
    });
  }

  function matches(group: ConnectionGroup): boolean {
    if (!search) return true;
    return (
      group.process.toLowerCase().includes(search) ||
      group.addr.toLowerCase().includes(search) ||
      group.port.toString().includes(search) ||
      countryName(group.countryIso).toLowerCase().includes(search) ||
      (group.country?.toLowerCase().includes(search) ?? false)
    );
  }

  function filteredSorted(): ConnectionGroup[] {
    const filtered = groups.filter(matches);
    const traffic = (group: ConnectionGroup) => group.bytesIn + group.bytesOut;
    switch (sortMode) {
      case "application":
        return filtered.sort(
          (a, b) => a.process.toLowerCase().localeCompare(b.process.toLowerCase()) || traffic(b) - traffic(a),
        );
      case "country":
        return filtered.sort(
          (a, b) =>
            countrySortKey(a.country).localeCompare(countrySortKey(b.country)) || traffic(b) - traffic(a),
        );
      case "connections":
        return filtered.sort((a, b) => b.count - a.count || traffic(b) - traffic(a));
      default:
        return filtered.sort((a, b) => traffic(b) - traffic(a) || b.count - a.count);
    }
  }

  function render(): void {
    const body = el("connections-body");
    if (!body) return;

    const rows = filteredSorted();
    if (groups.length === 0) {
      body.innerHTML = emptyState({
        icon: "arrow-left-right",
        title: "Nothing is connected",
        text: "When a program opens a connection to another computer, it appears here with its sockets and bytes.",
      });
      return;
    }
    if (rows.length === 0) {
      body.innerHTML = emptyState({
        icon: "search",
        title: "No connection matches",
        text: "Try a different app, address, port or country.",
      });
      return;
    }

    const total = groups.reduce((sum, g) => sum + g.bytesIn + g.bytesOut, 0) || 1;
    body.innerHTML = rows
      .map((group) => {
        const service = protocolOf(group.port);
        const share = Math.round(((group.bytesIn + group.bytesOut) * 100) / total);
        const glyph = processIcon(group.process, group.port);
        const country = group.countryIso ? countryName(group.countryIso) : (group.country ?? "Unknown");
        return `
          <button class="grid-row clickable conn-grid" type="button" data-addr="${escapeAttr(group.addr)}" data-port="${group.port}" data-process="${escapeAttr(group.process)}" title="Show details for ${escapeAttr(group.addr)}">
            <span class="row" title="${escapeAttr(group.process)}${group.pid ? ` / PID ${group.pid}` : ""}"><span class="avatar ${glyph}">${icon(glyph, 16)}</span><strong class="truncate">${escapeHtml(displayProcessName(group.process))}</strong></span>
            <span class="mono truncate">${escapeHtml(group.addr)}:${group.port}</span>
            <span class="country-cell">${group.countryIso ? `<span class="cc">${flagEmoji(group.countryIso) || escapeHtml(group.countryIso)}</span>` : ""}<span class="truncate secondary">${escapeHtml(country)}</span></span>
            <span class="truncate secondary" title="${service}">${escapeHtml(group.protocol.toUpperCase())}</span>
            <span class="end numeric">${group.count}</span>
            <span class="end numeric">${formatBytes(group.bytesIn)}</span>
            <span class="end numeric secondary">${formatBytes(group.bytesOut)}</span>
            <span class="row"><span class="share-bar"><span style="width:${share}%"></span></span>${share}% ${icon("chevron-right", 15)}</span>
          </button>
        `;
      })
      .join("");
  }

  function updateSummaries(): void {
    const hosts = new Set(groups.map((group) => group.addr));
    const apps = new Set(groups.map((group) => group.process));
    const sockets = groups.reduce((sum, group) => sum + group.count, 0);
    const traffic = groups.reduce((sum, group) => sum + group.bytesIn + group.bytesOut, 0);
    const set = (id: string, value: string) => {
      const node = el(id);
      if (node) node.textContent = value;
    };
    set("summary-connections", String(sockets));
    set("summary-hosts", String(hosts.size));
    set("summary-apps", String(apps.size));
    set("summary-traffic", formatBytes(traffic));
    set("connections-updated", updatedAt ? `Live　${updatedAt}` : "Updated just now");
    app.setNavCount("connections", sockets);
  }

  async function refresh(): Promise<void> {
    if (!mounted) return;
    try {
      const live: LiveConnections = await api.liveConnections();
      if (!mounted) return;
      const map = new Map<string, ConnectionGroup>();
      for (const connection of live.connections) {
        const key = `${connection.process}|${connection.remoteAddr}|${connection.remotePort}`;
        const existing = map.get(key);
        if (existing) {
          existing.count += 1;
          existing.bytesIn += connection.bytesIn;
          existing.bytesOut += connection.bytesOut;
          existing.pid ??= connection.pid;
        } else {
          map.set(key, {
            process: connection.process,
            pid: connection.pid,
            protocol: connection.protocol,
            addr: connection.remoteAddr,
            port: connection.remotePort,
            count: 1,
            bytesIn: connection.bytesIn,
            bytesOut: connection.bytesOut,
            country: connection.country,
            countryIso: connection.countryIso,
          });
        }
      }
      groups = [...map.values()];
      updatedAt = live.updatedAt;
      updateSummaries();
      render();
    } catch (error) {
      toast(formatError(error), "error");
    }
  }

  return {
    async mount(container) {
      root = container;
      root.innerHTML = markup();
      mounted = true;
      bind();
      await refresh();
      if (!mounted) return;
      timer = window.setInterval(() => void refresh(), 5000);
    },
    refresh,
    destroy() {
      mounted = false;
      window.clearInterval(timer);
      root = null;
    },
  };
}
