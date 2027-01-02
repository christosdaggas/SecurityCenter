import { api } from "../api";
import type { App } from "../app";
import { confirmDialog, emptyState, formatError, loadingState, setButtonBusy, toast } from "../components/ui";
import { escapeAttr, escapeHtml, stateLabel } from "../format";
import { icon } from "../icons";
import type { SystemService } from "../types";
import type { Page } from "./page";

type Filter = "all" | "running" | "stopped" | "failed";

export function createSystemServicesPage(app: App): Page {
  let root: HTMLElement | null = null;
  let mounted = false;
  let services: SystemService[] = [];
  let search = "";
  let filter: Filter = "all";

  function el<T extends HTMLElement>(id: string): T | null {
    return root?.querySelector<T>(`#${id}`) ?? null;
  }

  function markup(): string {
    return `
      <div class="page system-page">
        <section class="panel">
          <div class="grid-head sys-grid">
            <span>Service</span><span>Status</span><span>Description</span>
            <span class="end">Memory</span><span class="end">PID</span><span>At boot</span><span>Actions</span>
          </div>
          <div id="service-rows">${loadingState("Reading systemd units…")}</div>
        </section>
      </div>
    `;
  }

  function headerMarkup(): string {
    const tab = (id: Filter, label: string) =>
      `<button class="tab" type="button" data-filter="${id}" aria-pressed="${id === "all"}"><span>${label}</span><span class="tab-count" id="count-${id}"></span></button>`;
    return `
      <div class="tabs" role="group" aria-label="Which services to list">
        ${tab("all", "All")}${tab("running", "Running")}${tab("stopped", "Stopped")}${tab("failed", "Failed")}
      </div>
      <span class="row auth">${icon("lock", 16)}Requires authentication</span><div class="search">
        ${icon("search", 15)}
        <input id="sys-search" type="search" placeholder="Find a service" aria-label="Search system services" autocomplete="off" />
        <button class="search-clear hidden" id="sys-search-clear" type="button" aria-label="Clear service search">${icon("x", 14)}</button>
      </div>
    `;
  }

  /** Unknown units are listed with the stopped ones, as before. */
  function group(service: SystemService): Exclude<Filter, "all"> {
    return service.stateKind === "running"
      ? "running"
      : service.stateKind === "failed"
        ? "failed"
        : "stopped";
  }

  function matches(service: SystemService): boolean {
    if (filter !== "all" && group(service) !== filter) return false;
    if (!search) return true;
    const needle = search.toLowerCase();
    return (
      service.name.toLowerCase().includes(needle) ||
      service.displayName.toLowerCase().includes(needle) ||
      service.description.toLowerCase().includes(needle)
    );
  }

  function serviceRow(service: SystemService): string {
    const kind = group(service);
    const unit = escapeAttr(service.name);
    const label = escapeAttr(service.displayName);
    const action = (name: string, text: string, style = "") =>
      `<button class="btn btn-sm ${style}" type="button" data-unit-action="${name}" data-unit-name="${unit}" aria-label="${text} ${label}">${text}</button>`;
    const actions =
      kind === "running"
        ? action("restart", "Restart") + action("stop", "Stop")
        : kind === "failed"
          ? action("restart", "Restart", "btn-primary")
          : action("start", "Start");
    const description = service.description || "No description";

    return `
      <div class="grid-row sys-grid" data-unit="${unit}">
        <span class="two-line">
          <span class="line-main">${escapeHtml(service.displayName)}</span>
          <span class="line-sub mono">${escapeHtml(service.name)}</span>
        </span>
        <span class="state ${kind}">${escapeHtml(stateLabel(service.stateKind))}</span>
        <span class="truncate ${kind === "failed" ? "failed-text" : "secondary"}" title="${escapeAttr(description)}">${escapeHtml(description)}</span>
        <span class="end numeric ${service.memoryDisplay ? "secondary" : "muted"}">${escapeHtml(service.memoryDisplay ?? "—")}</span>
        <span class="end mono ${service.mainPid > 0 ? "secondary" : "muted"}">${service.mainPid > 0 ? service.mainPid : "—"}</span>
        <span><button class="switch" type="button" role="switch" aria-checked="${service.isEnabled}" data-unit-enable="${unit}" aria-label="Start ${label} at boot"></button></span>
        <span class="row-actions">${actions}</span>
      </div>
    `;
  }

  function bindRowActions(): void {
    root?.querySelectorAll<HTMLButtonElement>("[data-unit-action]").forEach((button) => {
      button.addEventListener("click", async () => {
        const unit = button.dataset.unitName;
        const action = button.dataset.unitAction;
        if (!unit || !action) return;
        if (
          action === "stop" &&
          !(await confirmDialog({
            title: `Stop ${unit}?`,
            message: "Clients using this service may lose access.",
            destructive: true,
            confirmLabel: "Stop service",
          }))
        )
          return;
        setButtonBusy(button, true, "");
        try {
          const message = await api.systemServiceAction(unit, action);
          toast(message, "success");
          window.setTimeout(() => void refresh(), 600);
        } catch (error) {
          toast(formatError(error), "error");
          setButtonBusy(button, false);
        }
      });
    });

    root?.querySelectorAll<HTMLButtonElement>("[data-unit-enable]").forEach((button) => {
      button.addEventListener("click", async () => {
        const unit = button.dataset.unitEnable;
        if (!unit) return;
        const next = button.getAttribute("aria-checked") !== "true";
        if (
          !(await confirmDialog({
            title: `${next ? "Enable" : "Disable"} ${unit}?`,
            message: next
              ? "This starts the service now and enables it at boot."
              : "This stops the service now and disables it at boot.",
            confirmLabel: next ? "Enable and start" : "Stop and disable",
            destructive: !next,
          }))
        )
          return;
        button.disabled = true;
        button.setAttribute("aria-checked", String(next));
        try {
          const message = await api.systemServiceAction(unit, next ? "enable-start" : "disable-stop");
          toast(message, "success");
          window.setTimeout(() => void refresh(), 600);
        } catch (error) {
          button.setAttribute("aria-checked", String(!next));
          button.disabled = false;
          toast(formatError(error), "error");
        }
      });
    });
  }

  function render(): void {
    const order = { failed: 0, running: 2, stopped: 1 } as const;
    const rows = services
      .filter(matches)
      .sort((a, b) => order[group(a)] - order[group(b)] || a.displayName.localeCompare(b.displayName));

    const host = el("service-rows");
    if (host) {
      host.innerHTML = rows.length
        ? rows.map(serviceRow).join("")
        : emptyState({
            icon: "cpu",
            title: services.length === 0 ? "No services found" : "No service matches",
            text:
              services.length === 0
                ? "systemd did not return any security-related units."
                : "Try a different name, or switch back to all services.",
          });
    }

    const count = (kind: Exclude<Filter, "all">) =>
      services.filter((service) => group(service) === kind).length;
    const failed = count("failed");
    const actions = app.pageActions();
    const set = (id: string, value: string) => {
      const node = actions?.querySelector(`#${id}`);
      if (node) node.textContent = value;
    };
    set("count-all", String(services.length));
    set("count-running", String(count("running")));
    set("count-stopped", String(count("stopped")));
    set("count-failed", String(failed));
    actions?.querySelector("#count-failed")?.classList.toggle("bad", failed > 0);
    actions?.querySelectorAll<HTMLButtonElement>("[data-filter]").forEach((button) => {
      button.setAttribute("aria-pressed", String(button.dataset.filter === filter));
    });
    app.setNavCount("system-services", failed, "bad");

    bindRowActions();
  }

  async function refresh(): Promise<void> {
    if (!mounted) return;
    try {
      services = await api.listSystemServices();
      if (!mounted) return;
      render();
    } catch (error) {
      toast(formatError(error), "error");
      const host = el("service-rows");
      if (host) {
        host.innerHTML = emptyState({
          icon: "triangle-alert",
          title: "Could not read system services",
          text: formatError(error),
        });
      }
    }
  }

  function bind(): void {
    const actions = app.pageActions();
    if (!actions) return;
    actions.innerHTML = headerMarkup();

    actions.querySelectorAll<HTMLButtonElement>("[data-filter]").forEach((button) => {
      button.addEventListener("click", () => {
        filter = (button.dataset.filter ?? "all") as Filter;
        render();
      });
    });

    const searchInput = actions.querySelector<HTMLInputElement>("#sys-search");
    const clear = actions.querySelector<HTMLElement>("#sys-search-clear");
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
    },
    refresh,
    destroy() {
      mounted = false;
      root = null;
    },
  };
}
