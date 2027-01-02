import { api } from "../api";
import { durations, picker, minutesLeft, timers, type Timer } from "../components/security";
import type { App } from "../app";
import {
  openModal,
  confirmDialog,
  emptyState,
  formatError,
  loadingState,
  setButtonBusy,
  toast,
} from "../components/ui";
import { escapeAttr, escapeHtml, normalizePortSpec, validPortName, validPortSpec } from "../format";
import { icon } from "../icons";
import type { ConsolidatedPort, FirewallSnapshot } from "../types";
import type { Page } from "./page";

type ProtocolChoice = "tcp" | "udp" | "both";
type ActionChoice = "allow" | "block";
type Filter = "all" | "allowed" | "blocked";

const FALLBACK_ZONES = ["public", "home", "work", "internal", "external", "dmz", "block", "drop", "trusted"];

export function createPortsPage(app: App): Page {
  let deadlines: Timer[] = [];
  let clock: number | undefined;
  let root: HTMLElement | null = null;
  let mounted = false;
  let snapshot: FirewallSnapshot | null = null;
  let search = "";
  let filter: Filter = "all";
  let formReady = false;
  /** False while the form was built without the real zone list. */
  let formHasZones = false;
  /** The rule being edited, or null while the form adds a new one. */
  let editing: ConsolidatedPort | null = null;

  function el<T extends HTMLElement>(id: string): T | null {
    return root?.querySelector<T>(`#${id}`) ?? null;
  }

  function markup(): string {
    return `
      <div class="page ports-page">
        <div class="ports-layout">
          <section class="panel rules"><div class="page-actions" id="rules-toolbar"></div>
            <div class="grid-head port-grid">
              <span>Port and name</span><span>Protocol</span><span>Zones</span><span>Rule</span><span>Actions</span>
            </div>
            <div id="port-rows">${loadingState("Reading firewall rules…")}</div>
            <div class="panel-foot" id="port-totals"></div>
          </section>

          <aside class="panel port-form-panel" id="port-form"></aside>
        </div>
      </div>
    `;
  }

  function headerMarkup(): string {
    return `
      <div class="tabs" role="group" aria-label="Which rules to list">
        <button class="tab" type="button" data-filter="all" aria-pressed="true"><span>All rules</span><span class="tab-count" id="count-all"></span></button>
        <button class="tab" type="button" data-filter="allowed" aria-pressed="false"><span>Allowed</span><span class="tab-count" id="count-allowed"></span></button>
        <button class="tab" type="button" data-filter="blocked" aria-pressed="false"><span>Blocked</span><span class="tab-count" id="count-blocked"></span></button>
      </div>
      <div class="search">
        ${icon("search", 15)}
        <input id="port-search" type="search" placeholder="Find a rule" aria-label="Search port rules" autocomplete="off" />
        <button class="search-clear hidden" id="port-search-clear" type="button" aria-label="Clear port search">${icon("x", 14)}</button>
      </div>
    `;
  }

  function findPort(portSpec: string, blocked: boolean): ConsolidatedPort | undefined {
    return snapshot?.consolidatedPorts.find(
      (port) => port.portSpec === portSpec && port.isBlocked === blocked,
    );
  }

  function matches(port: ConsolidatedPort): boolean {
    if (filter === "allowed" && port.isBlocked) return false;
    if (filter === "blocked" && !port.isBlocked) return false;
    if (!search) return true;
    const needle = search.toLowerCase();
    return (
      port.portSpec.includes(needle) ||
      (port.name?.toLowerCase().includes(needle) ?? false) ||
      port.protocols.some((protocol) => protocol.includes(needle)) ||
      port.zones.some((zone) => zone.toLowerCase().includes(needle)) ||
      port.displayTitle.toLowerCase().includes(needle)
    );
  }

  function protocolText(protocols: string[]): string {
    return protocols.map((protocol) => protocol.toUpperCase()).join(" and ");
  }

  function portRow(port: ConsolidatedPort): string {
    const blocked = port.isBlocked;
    const timed = deadlines.filter(
      (t) =>
        port.zones.includes(t.zone) &&
        port.protocols.some((p) => t.description === `${blocked ? "Block" : "Allow"} ${port.portSpec}/${p}`),
    );
    const name = port.name ?? port.wellKnownService;
    const zones = port.zones.length ? port.zones.join(", ") : "All zones";
    const ref = `${escapeAttr(port.portSpec)}|${blocked ? "1" : "0"}`;
    const active = editing?.portSpec === port.portSpec && editing.isBlocked === blocked;
    return `
      <div class="grid-row port-grid ${active ? "selected" : ""}">
        <span class="two-line"><span class="mono">${escapeHtml(port.portSpec)}</span><span class="line-sub" title="${escapeAttr(name ?? "")}">${escapeHtml(name ?? "No name")}</span></span>
        <span title="${escapeAttr(protocolText(port.protocols))}">${port.protocols.length === 2 ? "Both" : escapeHtml(protocolText(port.protocols))}</span>
        <span class="secondary" title="${escapeAttr(zones)}">${escapeHtml(zones)}</span>
        <span class="two-line"><strong class="${blocked ? "held" : "open"}">${blocked ? "Blocked" : "Allowed"}</strong>
        <span class="line-sub ${!timed.length && port.isPermanent ? "" : "until-restart"}" title="${escapeAttr(timed.map((t) => `${t.zone} · ${t.description} · ${minutesLeft(t)}`).join("\n"))}">${timed[0] ? (timed.length < port.zones.length * port.protocols.length ? "Mixed expiry" : minutesLeft(timed[0])) : port.isPermanent ? "Permanent" : "Runtime"}</span></span>
        <span class="row-actions">
          <button class="icon-btn" type="button" data-edit-port="${ref}" title="Edit rule" aria-label="Edit rule for port ${escapeAttr(port.portSpec)}">${icon("square-pen", 15)}</button>
          <button class="icon-btn danger" type="button" data-delete-port="${ref}" title="Delete rule" aria-label="Delete rule for port ${escapeAttr(port.portSpec)}">${icon("trash-2", 15)}</button>
        </span>
      </div>
    `;
  }

  function render(): void {
    if (!snapshot) return;
    const all = snapshot.consolidatedPorts;
    const allowed = all.filter((port) => !port.isBlocked).length;
    const blocked = all.length - allowed;
    const rows = [...all]
      .filter(matches)
      .sort((a, b) => a.number - b.number || Number(a.isBlocked) - Number(b.isBlocked));

    const host = el("port-rows");
    if (host) {
      host.innerHTML = rows.length
        ? rows.map(portRow).join("")
        : emptyState({
            icon: "plug",
            title: all.length === 0 ? "No port rules yet" : "No rule matches",
            text:
              all.length === 0
                ? "Use the form to open a port for a program, or to block one."
                : "Try a different name, port or zone, or switch back to all rules.",
          });
    }

    const actions = el("rules-toolbar");
    const set = (id: string, value: string) => {
      const node = actions?.querySelector(`#${id}`);
      if (node) node.textContent = value;
    };
    set("count-all", String(all.length));
    set("count-allowed", String(allowed));
    set("count-blocked", String(blocked));
    actions?.querySelectorAll<HTMLButtonElement>("[data-filter]").forEach((button) => {
      button.setAttribute("aria-pressed", String(button.dataset.filter === filter));
    });

    const totals = el("port-totals");
    if (totals) {
      const t = snapshot.portTotals;
      totals.innerHTML = `<span>TCP: ${t.tcpAllowed} allowed, ${t.tcpBlocked} blocked</span><span>UDP: ${t.udpAllowed} allowed, ${t.udpBlocked} blocked</span>`;
    }

    host?.querySelectorAll<HTMLButtonElement>("[data-edit-port]").forEach((button) => {
      button.addEventListener("click", () => {
        const [portSpec, blockedFlag] = (button.dataset.editPort ?? "").split("|");
        if (!portSpec) return;
        const port = findPort(portSpec, blockedFlag === "1");
        if (port) {
          renderForm(port);
          render();
        }
      });
    });

    host?.querySelectorAll<HTMLButtonElement>("[data-delete-port]").forEach((button) => {
      button.addEventListener("click", async () => {
        const [portSpec, blockedFlag] = (button.dataset.deletePort ?? "").split("|");
        if (!portSpec) return;
        const port = findPort(portSpec, blockedFlag === "1");
        if (!port) return;
        const confirmed = await confirmDialog({
          title: `Delete rule for ${port.portSpec}?`,
          message: `This removes the ${port.isBlocked ? "block" : "open-port"} rule from ${port.zones.length} zone${port.zones.length === 1 ? "" : "s"}.`,
          detail:
            "The rule is removed for this session and permanently. This can interrupt active connections.",
          confirmLabel: "Delete rule",
          destructive: true,
        });
        if (!confirmed) return;
        try {
          const message = await api.deletePortRule({
            portSpec: port.portSpec,
            zones: port.zones,
            protocols: port.protocols,
            rawRules: port.rawRules,
            isBlocked: port.isBlocked,
          });
          toast(message, "success");
          if (editing?.portSpec === port.portSpec && editing.isBlocked === port.isBlocked) renderForm(null);
          await refresh();
        } catch (error) {
          toast(formatError(error), "error");
        }
      });
    });
  }

  function zoneList(zones: string[]): string {
    if (zones.length <= 2) return zones.join(" and ");
    return `${zones.slice(0, 2).join(", ")} and ${zones.length - 2} more`;
  }

  /** The form sits beside the table. `port` switches it from adding to editing. */
  function renderForm(port: ConsolidatedPort | null): void {
    const host = el("port-form");
    if (!host) return;
    editing = port;
    formReady = true;
    formHasZones = Boolean(snapshot);

    const zones = snapshot?.zones.map((zone) => zone.name) ?? [];
    const availableZones = zones.length ? zones : FALLBACK_ZONES;
    const defaultZone = snapshot?.defaultZone ?? availableZones[0] ?? "public";
    const activeZones = new Set(snapshot?.zones.filter((zone) => zone.isActive).map((zone) => zone.name));
    let protocol: ProtocolChoice = port
      ? port.protocols.includes("tcp") && port.protocols.includes("udp")
        ? "both"
        : port.protocols.includes("udp")
          ? "udp"
          : "tcp"
      : "tcp";
    let action: ActionChoice = port?.isBlocked ? "block" : "allow";
    const selectedZones = new Set(port ? port.zones : [defaultZone]);

    host.innerHTML = `
      <header class="panel-head form-head">
        <h3 class="panel-title">${port ? `Edit port ${escapeHtml(port.portSpec)}` : "New port rule"}</h3>
      </header>
      <div class="port-form">
        <div class="field">
          <label class="field-label" for="port-spec">Port or range</label>
          <input class="input mono" id="port-spec" placeholder="8080 or 10-20" value="${escapeAttr(port?.portSpec ?? "")}" ${port ? "disabled" : ""} autocomplete="off" />
          ${port ? `<span class="field-hint">The port stays the same while you edit a rule.</span>` : ""}
        </div>

        <div class="field">
          <label class="field-label" for="port-name">Name (optional)</label>
          <input class="input" id="port-name" maxlength="64" placeholder="Development server" value="${escapeAttr(port?.name ?? "")}" autocomplete="off" />

        </div>

        <div class="form-pair">
          <div class="field">
            <span class="field-label">Protocol</span>
            <div class="segmented" role="group" aria-label="Protocol">
              <button type="button" data-protocol-choice="tcp" aria-pressed="${protocol === "tcp"}">TCP</button>
              <button type="button" data-protocol-choice="udp" aria-pressed="${protocol === "udp"}">UDP</button>
              <button type="button" data-protocol-choice="both" aria-pressed="${protocol === "both"}">Both</button>
            </div>
          </div>
          <div class="field">
            <span class="field-label">Rule</span>
            <div class="segmented" role="group" aria-label="Firewall action">
              <button type="button" data-action-choice="allow" aria-pressed="${action === "allow"}">Allow</button>
              <button type="button" data-action-choice="block" aria-pressed="${action === "block"}">Block</button>
            </div>
          </div>
        </div>

        <div class="field">
          <span class="field-label row-between">Zones <span class="muted" id="selected-count"></span></span>
          <div class="zone-options" id="zone-grid">
            ${availableZones
              .map(
                (zone) => `
                  <button type="button" class="zone-choice" role="switch" aria-checked="${selectedZones.has(zone)}" value="${escapeAttr(zone)}" title="${escapeAttr(zone)}${zone === defaultZone ? " (default)" : activeZones.has(zone) ? " (in use)" : ""}">
                    <span class="switch" aria-hidden="true"></span><span>${escapeHtml(zone)}</span>
                  </button>
                `,
              )
              .join("")}
          </div>
        </div>

        <div class="form-switch">
          <span class="two-line" style="flex:1">
            <span class="line-main">Keep after a restart</span>

          </span>
          <button class="switch" type="button" id="permanent-switch" role="switch" aria-checked="${port ? port.isPermanent : true}" aria-label="Keep the rule after a restart"></button>
        </div>

        ${port ? "" : '<div class="form-switch" id="duration-line" hidden>Expires after<div class="dropdown" id="port-duration"></div></div>'}
        <div class="banner" id="port-preview" role="status">${icon("info", 17)}<span id="port-preview-text"></span></div>
      </div>
      <div class="form-auth">${icon("lock", 16)} Polkit asks for permission before changes.</div><footer class="form-foot">
        <button class="btn btn-primary" type="button" data-submit disabled>${port ? "Save changes" : "Add rule"}</button>
        <button class="btn" type="button" data-cancel>${port ? "Cancel" : "Clear"}</button>

      </footer>
    `;

    const nameInput = host.querySelector<HTMLInputElement>("#port-name");
    const specInput = host.querySelector<HTMLInputElement>("#port-spec");
    const preview = host.querySelector<HTMLElement>("#port-preview");
    const previewText = host.querySelector<HTMLElement>("#port-preview-text");
    const submit = host.querySelector<HTMLButtonElement>("[data-submit]");
    const permanentSwitch = host.querySelector<HTMLButtonElement>("#permanent-switch");
    const checkedZones = () =>
      [...host.querySelectorAll<HTMLButtonElement>('#zone-grid [aria-checked="true"]')].map(
        (input) => input.value,
      );

    let duration = "Until reload";
    const validate = () => {
      const spec = specInput?.value ?? "";
      const untouched = !port && spec.trim() === "";
      const portOk = Boolean(port) || validPortSpec(spec) !== null;
      const nameOk = validPortName(nameInput?.value ?? "");
      const chosen = checkedZones();
      const zoneOk = chosen.length > 0;
      const count = el("selected-count");
      if (count) count.textContent = `${chosen.length} selected`;
      specInput?.classList.toggle("invalid", !portOk && !untouched);
      nameInput?.classList.toggle("invalid", !nameOk);

      const problem = untouched
        ? ""
        : !portOk
          ? "Enter a port between 1 and 65535, or a range such as 10-20."
          : !nameOk
            ? "Use letters, numbers, spaces, hyphens, underscores or dots, 64 at most."
            : !zoneOk
              ? "Choose at least one zone."
              : "";
      const proto = protocol === "both" ? "TCP and UDP" : protocol.toUpperCase();
      const permanent = permanentSwitch?.getAttribute("aria-checked") === "true";
      const where = zoneOk ? zoneList(chosen) : "no zone";
      const shown = port?.portSpec ?? normalizePortSpec(spec);
      const sentence = untouched
        ? "Type a port to see what the rule will do."
        : `${action === "allow" ? "Allow" : "Block"} ${proto} port ${shown} in ${where}.`;
      if (previewText) {
        previewText.textContent = problem || sentence;
        if (!problem && !untouched) {
          const note = document.createElement("span");
          note.textContent = permanent
            ? "Applies immediately and after a restart."
            : durations[duration]
              ? `Expires in ${duration}, or earlier on reload or restart.`
              : "Applies until the next restart or rules reload.";
          previewText.append(note);
        }
      }
      preview?.classList.toggle("banner-danger", Boolean(problem));
      if (submit) submit.disabled = !snapshot?.connected || untouched || !(portOk && nameOk && zoneOk);
    };

    host.querySelectorAll<HTMLButtonElement>("[data-protocol-choice]").forEach((button) => {
      button.addEventListener("click", () => {
        protocol = (button.dataset.protocolChoice ?? "tcp") as ProtocolChoice;
        host.querySelectorAll<HTMLButtonElement>("[data-protocol-choice]").forEach((item) => {
          item.setAttribute("aria-pressed", String(item === button));
        });
        validate();
      });
    });
    host.querySelectorAll<HTMLButtonElement>("[data-action-choice]").forEach((button) => {
      button.addEventListener("click", () => {
        action = (button.dataset.actionChoice ?? "allow") as ActionChoice;
        host.querySelectorAll<HTMLButtonElement>("[data-action-choice]").forEach((item) => {
          item.setAttribute("aria-pressed", String(item === button));
        });
        validate();
      });
    });
    host.querySelectorAll<HTMLButtonElement>("#zone-grid button").forEach((button) => {
      button.addEventListener("click", () => {
        button.setAttribute("aria-checked", String(button.getAttribute("aria-checked") !== "true"));
        validate();
      });
    });
    nameInput?.addEventListener("input", validate);
    specInput?.addEventListener("input", validate);
    const durationHost = el("port-duration");
    if (durationHost)
      picker(durationHost, "Expires after", ["Until reload", ...Object.keys(durations)], duration, (v) => {
        duration = v;
        validate();
      });
    permanentSwitch?.addEventListener("click", () => {
      const next = permanentSwitch.getAttribute("aria-checked") !== "true";
      permanentSwitch.setAttribute("aria-checked", String(next));
      const line = el("duration-line");
      if (line) line.hidden = next;
      validate();
    });
    validate();

    host.querySelector("[data-cancel]")?.addEventListener("click", () => {
      renderForm(null);
      render();
    });
    submit?.addEventListener("click", async () => {
      setButtonBusy(submit, true, port ? "Saving…" : "Applying…");
      const zonesSelected = checkedZones();
      const protocols = protocol === "both" ? ["tcp", "udp"] : [protocol];
      const name = (nameInput?.value ?? "").trim() || null;
      const permanent = permanentSwitch?.getAttribute("aria-checked") === "true";

      try {
        const result = port
          ? await api.editPortRule({
              original: {
                portSpec: port.portSpec,
                zones: port.zones,
                protocols: port.protocols,
                rawRules: port.rawRules,
                isBlocked: port.isBlocked,
              },
              newZones: zonesSelected,
              newProtocols: protocols,
              action,
              permanent,
              name,
            })
          : await api.addPortRules({
              timeout: permanent ? 0 : (durations[duration] ?? 0),
              zones: zonesSelected,
              portSpec: normalizePortSpec(specInput?.value ?? ""),
              protocols,
              action,
              permanent,
              name,
            });
        if (result.failed.length || result.permanentFailed) {
          const title = result.failed.length
            ? `${result.applied} of ${result.total} changes applied`
            : "Could not save all changes permanently";
          openModal({
            title,
            body: `<p>${escapeHtml(result.message)}</p><p class="secondary">Review the active rules before trying again.</p>`,
            size: "sm",
            footer: `<button class="btn btn-primary" type="button" data-review>Review rules</button>`,
            onMount: (handle) => {
              handle.footer?.querySelector("[data-review]")?.addEventListener("click", handle.close);
            },
          });
        } else toast(result.message, "success");
        renderForm(null);
        await refresh();
      } catch (error) {
        setButtonBusy(submit, false);
        toast(formatError(error), "error");
      }
    });
  }

  async function refresh(): Promise<void> {
    if (!mounted) return;
    try {
      [snapshot, deadlines] = await Promise.all([api.firewallSnapshot(), timers().catch(() => [])]);
      if (!mounted) return;
      app.setFirewallSnapshot(snapshot);
      // The first snapshot brings the zone list the form needs.
      if (!formHasZones || !snapshot.connected) renderForm(editing);
      if (!snapshot.connected) formHasZones = false;
      render();
    } catch (error) {
      toast(formatError(error), "error");
      const host = el("port-rows");
      if (host) {
        host.innerHTML = emptyState({
          icon: "triangle-alert",
          title: "Could not read port rules",
          text: formatError(error),
        });
      }
      if (!formReady) renderForm(null);
    }
  }

  function bind(): void {
    const actions = el("rules-toolbar");
    if (!actions) return;
    actions.innerHTML = headerMarkup();

    actions.querySelectorAll<HTMLButtonElement>("[data-filter]").forEach((button) => {
      button.addEventListener("click", () => {
        filter = (button.dataset.filter ?? "all") as Filter;
        render();
      });
    });

    const searchInput = actions.querySelector<HTMLInputElement>("#port-search");
    const clear = actions.querySelector<HTMLElement>("#port-search-clear");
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
      mounted = true;
      bind();
      await refresh();
      clock = window.setInterval(() => {
        if (deadlines.length) void refresh();
      }, 30000);
      // "Add a port rule" elsewhere in the app lands here with the form ready to type in.
      if (window.sessionStorage.getItem("security-center-new-port")) {
        window.sessionStorage.removeItem("security-center-new-port");
        el<HTMLInputElement>("port-spec")?.focus();
      }
    },
    refresh,
    destroy() {
      window.clearInterval(clock);
      mounted = false;
      root = null;
    },
  };
}
