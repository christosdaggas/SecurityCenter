import { api } from "../api";
import type { App } from "../app";
import { confirmDialog, emptyState, formatError, loadingState, setButtonBusy, toast } from "../components/ui";
import { escapeAttr, escapeHtml } from "../format";
import { icon } from "../icons";
import type { FirewallSnapshot, Zone } from "../types";
import type { Page } from "./page";

export function createZonesPage(app: App): Page {
  let root: HTMLElement | null = null;
  let mounted = false;
  let zones: Zone[] = [];

  function el<T extends HTMLElement>(id: string): T | null {
    return root?.querySelector<T>(`#${id}`) ?? null;
  }

  let selected = "";
  function markup(): string {
    return `<div class="zones-page"><section class="panel zone-list">
      <header class="panel-head"><h2>Bound zones</h2><span class="panel-note" id="zone-total"></span></header>
      <div id="active-zones">${loadingState("Reading zones…")}</div>
      <h2>Available zones</h2><div id="available-zones"></div>
    </section>
    <section class="panel zone-detail" id="zone-detail"></section></div>`;
  }

  function zoneIcon(zone: Zone): string {
    switch (zone.name) {
      case "trusted":
        return "shield-check";
      case "home":
      case "internal":
      case "work":
        return "shield-half";
      case "public":
      case "external":
      case "dmz":
        return "shield-alert";
      case "drop":
      case "block":
        return "shield-off";
      default:
        return "server";
    }
  }

  function render(): void {
    const active = zones.filter((zone) => zone.interfaces.length || zone.sources.length);
    const available = zones.filter((zone) => !active.includes(zone));
    const zone =
      zones.find((z) => z.name === selected) ?? zones.find((z) => z.isDefault) ?? active[0] ?? zones[0];
    const detail = el("zone-detail"),
      bound = el("active-zones"),
      unbound = el("available-zones"),
      total = el("zone-total");
    if (!detail || !bound || !unbound || !total) return;
    total.textContent = `${active.length} of ${zones.length} zones`;
    const row = (
      item: Zone,
    ) => `<button class="zone-item" data-zone="${escapeAttr(item.name)}" aria-pressed="${item === zone}">
      ${icon(zoneIcon(item), 20)}<span class="two-line"><strong>${escapeHtml(item.name)}</strong>
      ${active.includes(item) ? `<span class="line-sub">${escapeHtml(item.interfaces.join(", ") || item.sources.join(", "))} / ${item.interfaces.length} interface${item.interfaces.length === 1 ? "" : "s"}</span>` : ""}</span>
      ${item.isDefault ? '<span class="default">Default</span>' : ""}${icon("chevron-right", 15)}</button>`;
    bound.innerHTML = active.map(row).join("") || '<p class="muted">No interfaces or sources assigned.</p>';
    unbound.innerHTML = available.map(row).join("") || '<p class="muted">No other zones.</p>';
    if (!zone) {
      detail.innerHTML = emptyState({
        icon: "server",
        title: "No zones available",
        text: "Check that firewalld is running, then refresh.",
      });
      return;
    }
    selected = zone.name;
    root?.querySelectorAll<HTMLButtonElement>("[data-zone]").forEach(
      (b) =>
        (b.onclick = () => {
          selected = b.dataset.zone!;
          render();
        }),
    );
    const names = (list: string[]) => escapeHtml(list.join(", ") || "None");
    const fact = (label: string, value: string) =>
      `<div class="row-between"><span>${label}</span><span>${value}</span></div>`;
    detail.innerHTML = `<header class="row"><h2>${escapeHtml(zone.name)}</h2>
      ${active.includes(zone) ? '<span class="badge badge-success">Active</span>' : ""}
      ${zone.isDefault ? `<span class="row default">${icon("star", 16)}Default zone</span>` : '<button class="btn" id="set-default">Set as default</button>'}</header>
      <p title="${escapeAttr(zone.description)}">${escapeHtml(zone.purpose || zone.description)}</p>
      <section><h2>Network assignment</h2>
      ${fact("Interfaces", names(zone.interfaces))}${fact("Sources", names(zone.sources))}
      ${fact("Target", escapeHtml(zone.target))}${fact("Forwarding", zone.forward ? "On" : "Off")}${fact("Masquerading", zone.masquerade ? "On" : "Off")}</section>
      <section><header class="row-between"><h2>Firewall rules</h2><button class="link" id="manage-zone">Manage services</button></header>
      ${fact("Services", names(zone.services))}${fact("Ports", names(zone.ports))}
      <p>Rich rules</p>${zone.richRules.map((rule) => `<code>${escapeHtml(rule)}</code>`).join("") || "None"}</section>
      <small>${new Set(zones.flatMap((z) => z.services)).size} enabled services across all zones</small>`;
    el("manage-zone")?.addEventListener("click", () => {
      app.selectedZone = zone.name;
      void app.navigate("services");
    });
    el("set-default")?.addEventListener("click", async (event) => {
      const button = event.currentTarget as HTMLButtonElement;
      if (
        !(await confirmDialog({
          title: `Set ${zone.name} as the default zone?`,
          message: "Interfaces without an explicit assignment will use this zone’s firewall rules.",
          confirmLabel: "Set as default",
        }))
      )
        return;
      setButtonBusy(button, true, "Applying…");
      try {
        await api.setDefaultZone(zone.name);
        toast(`Default zone set to '${zone.name}'`, "success");
        await refresh();
      } catch (error) {
        toast(formatError(error), "error");
        setButtonBusy(button, false);
      }
    });
  }

  async function refresh(): Promise<void> {
    if (!mounted) return;
    try {
      const snapshot: FirewallSnapshot = await api.firewallSnapshot();
      if (!mounted) return;
      zones = snapshot.zones;
      app.setFirewallSnapshot(snapshot);
      render();
    } catch (error) {
      toast(formatError(error), "error");
      const active = el("active-zones");
      const available = el("available-zones");
      if (active)
        active.innerHTML = emptyState({
          icon: "triangle-alert",
          title: "Could not read firewall zones",
          text: formatError(error),
        });
      if (available) available.innerHTML = "";
    }
  }

  return {
    async mount(container) {
      root = container;
      root.innerHTML = markup();
      mounted = true;
      await refresh();
    },
    refresh,
    destroy() {
      mounted = false;
      root = null;
    },
  };
}
