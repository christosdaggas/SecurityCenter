import { api } from "../api";
import { openBackups } from "./backups";
import type { App } from "../app";
import { confirmDialog, emptyState, formatError, loadingState, setButtonBusy, toast } from "../components/ui";
import { escapeAttr, escapeHtml } from "../format";
import { icon } from "../icons";
import type { QuickAction } from "../types";
import type { Page } from "./page";

const actionIcons: Record<string, string> = {
  firewall_reload: "refresh-cw",
  firewall_enable: "shield-check",
  firewall_disable: "shield-off",
  firewall_panic_on: "octagon-alert",
  firewall_panic_off: "shield-check",
  firewall_runtime_to_permanent: "download",
  firewall_flush_runtime: "trash-2",
  restart_networkmanager: "network",
  restart_sshd: "terminal",
  reload_systemd: "rotate-cw",
};

const summaries: Record<string, string> = {
  firewall_reload: "Load saved rules and keep active connections.",
  firewall_enable: "Start firewalld now and at boot.",
  firewall_disable: "Stop protection now and at boot.",
  firewall_panic_on: "Block all incoming and outgoing traffic.",
  firewall_panic_off: "Resume traffic under your usual rules.",
  firewall_runtime_to_permanent: "Keep current rules after a restart.",
  firewall_flush_runtime: "Discard temporary rules and restore saved rules.",
  restart_networkmanager: "Briefly disconnect all network connections.",
  restart_sshd: "Restart sshd and preserve existing sessions.",
  reload_systemd: "Read updated unit definitions.",
};

export function createQuickActionsPage(app: App): Page {
  let root: HTMLElement | null = null;
  let mounted = false;
  let actions: QuickAction[] = [];

  function el<T extends HTMLElement>(id: string): T | null {
    return root?.querySelector<T>(`#${id}`) ?? null;
  }

  function markup(): string {
    return `
      <div class="panel quick-page">
        <header class="security-toolbar"><div class="result-strip" id="action-result" role="status">${icon("lock", 16)}Polkit may ask for administrator authentication.</div>
        <button class="btn" id="backups">${icon("database", 16)} Firewall backups</button></header>
        <div id="action-groups">${loadingState("Loading available actions…")}</div>
      </div>
    `;
  }

  function actionCard(action: QuickAction): string {
    return `
      <article class="grid-row action-card ${action.destructive ? "destructive" : ""}">
        ${icon(actionIcons[action.id] ?? "zap", 19)}
        <strong>${escapeHtml(action.title)}</strong>
        <span class="secondary" title="${escapeAttr(action.description)}">${escapeHtml(summaries[action.id] ?? action.description)}</span>
        <span class="row">${action.destructive ? `${icon("triangle-alert", 15)}Disruptive` : ""}</span>
        <button class="btn btn-sm ${action.destructive ? "btn-quiet-danger" : ""}" data-run-action="${escapeAttr(action.id)}">${action.destructive ? "Review" : "Run action"}</button>
      </article>
    `;
  }

  function render(): void {
    const host = el("action-groups");
    if (!host) return;
    if (actions.length === 0) {
      host.innerHTML = emptyState({
        icon: "zap",
        title: "No quick actions available",
        text: "The backend did not expose any administrative actions.",
      });
      return;
    }

    const order: QuickAction["category"][] = ["firewall", "network", "services"];
    host.innerHTML = order
      .map((category) => {
        const items = actions.filter((action) => action.category === category);
        if (items.length === 0) return "";
        return `
          <section><h3 class="grid-head">${category.charAt(0).toUpperCase() + category.slice(1)}</h3>
            <div class="action-grid">${items.map(actionCard).join("")}</div>
          </section>
        `;
      })
      .join("");

    bindActions();
  }

  function setResult(message: string, kind: "success" | "error" | "info"): void {
    const node = el("action-result");
    if (!node) return;
    node.className = `result-strip ${kind === "info" ? "" : kind}`;
    node.innerHTML = `${icon(kind === "success" ? "circle-check" : kind === "error" ? "circle-x" : "info", 16)}<span>${escapeHtml(message)}</span>`;
  }

  function bindActions(): void {
    root?.querySelectorAll<HTMLButtonElement>("[data-run-action]").forEach((button) => {
      button.addEventListener("click", async () => {
        const id = button.dataset.runAction;
        if (!id) return;
        const action = actions.find((item) => item.id === id);
        if (!action) return;

        if (action.destructive || id === "firewall_reload" || id === "firewall_runtime_to_permanent") {
          const confirmed = await confirmDialog({
            title: "Confirm action",
            message: `Run “${action.title}”?`,
            detail:
              id === "firewall_runtime_to_permanent"
                ? "This saves all runtime changes, including rules from other tools. Check for temporary access first."
                : id === "firewall_reload"
                  ? "Reloading can discard temporary rules and other runtime changes."
                  : action.description,
            confirmLabel: "Execute action",
            destructive: true,
          });
          if (!confirmed) return;
        }

        setButtonBusy(button, true, "Running…");
        setResult("Executing action…", "info");
        try {
          const result = await api.executeQuickAction(id);
          if (action.category === "firewall")
            void api
              .firewallSnapshot()
              .then((snapshot) => app.setFirewallSnapshot(snapshot))
              .catch(() => app.setCheckingState());
          setResult(result.message, result.success ? "success" : "error");
          toast(result.message, result.success ? "success" : "error");
        } catch (error) {
          const message = formatError(error);
          setResult(message, "error");
          toast(message, "error");
        } finally {
          setButtonBusy(button, false);
        }
      });
    });
  }

  async function refresh(): Promise<void> {
    if (!mounted) return;
    try {
      actions = await api.quickActions();
      render();
    } catch (error) {
      toast(formatError(error), "error");
      const host = el("action-groups");
      if (host) {
        host.innerHTML = emptyState({
          icon: "triangle-alert",
          title: "Could not load quick actions",
          text: formatError(error),
        });
      }
    }
  }

  return {
    async mount(container) {
      root = container;
      root.innerHTML = markup();
      el("backups")?.addEventListener("click", () => openBackups(app));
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
