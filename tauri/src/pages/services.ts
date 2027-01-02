import { dropdown } from "../components/dropdown";
import { durations, picker, minutesLeft, timers, type Timer } from "../components/security";
import { api } from "../api";
import type { App } from "../app";
import { confirmDialog, badge, emptyState, formatError, loadingState, toast } from "../components/ui";
import { escapeAttr, escapeHtml } from "../format";
import { icon } from "../icons";
import type { FirewallService, FirewallSnapshot } from "../types";
import type { Page } from "./page";

export function createServicesPage(app: App): Page {
  let root: HTMLElement | null = null;
  let mounted = false;
  let snapshot: FirewallSnapshot | null = null;
  let selectedZone = app.selectedZone;
  app.selectedZone = "";
  let enabledOnly = false;
  let zoneOptions: ReturnType<typeof dropdown> | null = null;
  let search = "";
  let duration = "Permanent";
  let deadlines: Timer[] = [];
  let clock: number | undefined;

  function el<T extends HTMLElement>(id: string): T | null {
    return root?.querySelector<T>(`#${id}`) ?? null;
  }

  function markup(): string {
    return `
      <div class="services-page">
        <div class="page-actions">
          <div class="dropdown" id="service-zone"></div>
          <div class="search">
            ${icon("search", 16)}
            <input id="service-search" type="search" placeholder="Find a service or port" aria-label="Search services" autocomplete="off"/>
            <button class="search-clear hidden" id="service-search-clear" type="button" aria-label="Clear service search">${icon("x", 14)}</button>
          </div>
          <div class="tabs" role="group" aria-label="Which services to list">
            <button class="tab" data-filter="all" aria-pressed="true">All services <span id="service-count"></span></button>
            <button class="tab" data-filter="enabled" aria-pressed="false">Enabled <span id="enabled-chip"></span></button>
          </div>
        </div>
        <section class="panel">
          <div class="totals">
            <span class="total"><b id="enabled-count"></b> enabled</span>
            <span class="total"><b id="service-total"></b> available</span>
            <span class="total"><b id="service-medium"></b> elevated risk</span>
            <span class="total"><b id="service-zones"></b> zones</span>
            <div class="totals-note">New access<div class="dropdown" id="service-duration"></div></div>
          </div>
          <div class="grid-head service-row"><span>Service</span><span>Purpose</span><span>Ports</span><span>Risk</span><span>Enabled</span></div>
          <div id="all-services">${loadingState("Reading services…")}</div>
        </section>
      </div>`;
  }

  function serviceIcon(name: string): string {
    switch (name) {
      case "ssh":
        return "terminal";
      case "http":
      case "https":
        return "globe";
      case "ftp":
      case "nfs":
      case "nfs3":
        return "folder-remote";
      case "dns":
        return "network";
      case "dhcp":
      case "dhcpv6":
      case "dhcpv6-client":
        return "wifi";
      case "samba":
      case "samba-client":
        return "folder-remote";
      case "vnc-server":
      case "rdp":
        return "monitor";
      case "smtp":
      case "smtps":
      case "imap":
      case "imaps":
      case "pop3":
      case "pop3s":
        return "mail";
      case "cockpit":
        return "settings";
      default:
        return "box";
    }
  }

  function riskBadge(service: FirewallService): string {
    if (service.riskLevel === "high") return badge("High", "danger");
    if (service.riskLevel === "medium") return badge("Medium", "warning");
    return badge("Low", "success");
  }

  function serviceRow(service: FirewallService, enabled: boolean): string {
    const name = escapeHtml(service.name);
    const t = deadlines.find((t) => t.zone === selectedZone && t.description === `Service ${service.name}`);
    return `<div class="grid-row service-row ${enabled ? "is-enabled" : ""}">
      <strong class="row">${icon(serviceIcon(service.name), 19)}<span title="${name}">${name}${enabled && t ? ` · ${minutesLeft(t)}` : ""}</span></strong>
      <span class="secondary" title="${escapeAttr(service.description)}">${escapeHtml(service.humanDescription)}</span>
      <span class="mono" title="${escapeAttr(service.portsSummary)}">${escapeHtml(service.portsSummary || "—")}</span>
      ${riskBadge(service)}
      <button type="button" role="switch" class="switch" aria-checked="${enabled}" aria-label="${name} service" data-toggle-service="${name}"></button>
    </div>`;
  }

  function enabledSet(): Set<string> {
    return new Set(snapshot?.zoneServices[selectedZone] ?? []);
  }

  function render(): void {
    if (!snapshot) return;
    const zones = snapshot.zones.map((zone) => zone.name);
    zoneOptions?.(zones, selectedZone, "No zone");
    root
      ?.querySelectorAll<HTMLButtonElement>("[data-filter]")
      .forEach((b) =>
        b.setAttribute("aria-pressed", String((b.dataset.filter === "enabled") === enabledOnly)),
      );
    const enabled = enabledSet();
    const query = search.toLowerCase();
    const matches = (service: FirewallService) =>
      !query ||
      service.name.toLowerCase().includes(query) ||
      service.humanDescription.toLowerCase().includes(query) ||
      service.portsSummary.toLowerCase().includes(query);

    const enabledServices = snapshot.services
      .filter((service) => enabled.has(service.name) && matches(service))
      .sort((a, b) => a.name.localeCompare(b.name));
    const otherServices = snapshot.services
      .filter((service) => !enabled.has(service.name) && matches(service))
      .sort((a, b) => a.name.localeCompare(b.name));

    const allHost = el("all-services");
    const rows = enabledOnly ? enabledServices : enabledServices.concat(otherServices);
    if (allHost)
      allHost.innerHTML = rows.length
        ? rows.map((service) => serviceRow(service, enabled.has(service.name))).join("")
        : emptyState({
            icon: "layers",
            title: query
              ? "No matching services"
              : enabledOnly
                ? "No services enabled"
                : "No services available",
            text: query
              ? "Try another name, port or description."
              : enabledOnly
                ? "Select All services to allow a service."
                : "Check the firewalld connection.",
          });

    const elevated = snapshot.services.filter(
      (service) => service.riskLevel === "medium" || service.riskLevel === "high",
    ).length;
    const set = (id: string, value: string) => {
      const node = el(id);
      if (node) node.textContent = value;
    };
    set("enabled-count", String(enabled.size));
    set("enabled-chip", String(enabled.size));
    set("service-count", String(snapshot.services.length));
    set("service-total", String(snapshot.services.length));
    set("service-medium", String(elevated));
    set("service-zones", String(zones.length));

    root?.querySelectorAll<HTMLButtonElement>("[data-toggle-service]").forEach((button) => {
      const serviceName = button.dataset.toggleService;
      if (!serviceName) return;
      button.disabled = !selectedZone || !snapshot?.connected;
      button.addEventListener("click", async () => {
        const next = button.getAttribute("aria-checked") !== "true";
        const zone = selectedZone;
        const timeout = next ? (durations[duration] ?? 0) : 0;
        if (
          !(await confirmDialog({
            title: `${next ? "Allow" : "Block"} ${serviceName} in ${zone}?`,
            message: next
              ? "This permits connections to the service on this zone."
              : "Removing access may interrupt remote connections, including SSH.",
            detail: timeout
              ? `Expires in ${duration}, or earlier on reload or restart.`
              : "This changes both runtime and permanent rules.",
            confirmLabel: next ? "Allow service" : "Remove access",
            destructive: !next,
          }))
        )
          return;
        button.disabled = true;
        button.setAttribute("aria-checked", String(next));
        try {
          const result = await api.setZoneService(zone, serviceName, next, timeout);
          toast(result.message, result.permanentFailed ? "warning" : "success");
          await refresh();
        } catch (error) {
          button.setAttribute("aria-checked", String(!next));
          button.disabled = false;
          toast(formatError(error), "error");
        }
      });
    });
  }

  async function refresh(): Promise<void> {
    if (!mounted) return;
    try {
      [snapshot, deadlines] = await Promise.all([api.firewallSnapshot(), timers().catch(() => [])]);
      if (!mounted) return;
      app.setFirewallSnapshot(snapshot);
      const zoneNames = snapshot.zones.map((zone) => zone.name);
      if (!selectedZone || !zoneNames.includes(selectedZone)) {
        selectedZone =
          snapshot.defaultZone && zoneNames.includes(snapshot.defaultZone)
            ? snapshot.defaultZone
            : (zoneNames[0] ?? "");
      }
      render();
    } catch (error) {
      toast(formatError(error), "error");
      const host = el("all-services");
      if (host) {
        host.innerHTML = emptyState({
          icon: "triangle-alert",
          title: "Could not read firewall services",
          text: formatError(error),
        });
      }
    }
  }

  function bind(): void {
    const host = el("service-zone");
    if (host)
      zoneOptions = dropdown(
        host,
        "Firewall zone",
        (zone) => {
          selectedZone = zone;
          render();
        },
        "Zone: ",
      );
    root?.querySelectorAll<HTMLButtonElement>("[data-filter]").forEach(
      (b) =>
        (b.onclick = () => {
          enabledOnly = b.dataset.filter === "enabled";
          render();
        }),
    );

    const searchInput = el<HTMLInputElement>("service-search");
    const clear = el("service-search-clear");
    searchInput?.addEventListener("input", () => {
      search = (searchInput?.value ?? "").trim();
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
  }

  return {
    async mount(container) {
      root = container;
      root.innerHTML = markup();
      picker(
        el("service-duration")!,
        "New service access",
        ["Permanent", ...Object.keys(durations)],
        duration,
        (v) => (duration = v),
      );
      clock = window.setInterval(() => {
        if (deadlines.length) void refresh();
      }, 30000);
      mounted = true;
      bind();
      await refresh();
    },
    refresh,
    destroy() {
      window.clearInterval(clock);
      mounted = false;
      root = null;
    },
  };
}
