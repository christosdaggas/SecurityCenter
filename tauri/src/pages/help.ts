import type { App } from "../app";
import { openExternal } from "../components/ui";
import { escapeHtml } from "../format";
import { icon } from "../icons";
import type { Page } from "./page";

const topics = [
  ["overview", "layout-dashboard", "Overview", "Read the port wall, network traffic and service health."],
  ["connections", "arrow-left-right", "Connections", "Inspect app traffic, destinations and IP details."],
  ["network-exposure", "radar", "Exposure", "Inspect listening sockets and local firewall decisions."],
  ["applications", "box", "Applications", "Review destinations and sampled TCP usage by program."],
  [
    "events",
    "activity",
    "Security events",
    "Filter local records, export events and review blocked traffic.",
  ],
  ["preferences", "settings", "Monitoring", "Enable local history, retention and desktop notifications."],
  ["zones", "server", "Zones", "Group interfaces by trust and set the default zone."],
  ["services", "layers", "Services", "Allow named services in a particular firewall zone."],
  ["ports", "plug", "Ports", "Turn off permanent access to choose an expiry time."],
  ["profiles", "network", "Network profiles", "Assign a firewall zone to a saved NetworkManager connection."],
  ["system-services", "cpu", "System services", "Start and stop systemd units or change startup behavior."],
  ["checkup", "shield-check", "Security checkup", "Check local protection and review the findings."],
  ["quick-actions", "zap", "Quick actions", "Manage firewall backups and administrative tasks."],
] as const;
const tips = [
  "Choose the least permissive zone you need.",
  "Use named services where possible.",
  "Check listening ports and remove unused rules.",
  "Keep firewalld enabled at boot.",
  "Block unfamiliar ports while you investigate.",
];

export function createHelpPage(app: App): Page {
  let root: HTMLElement | null = null;

  function markup(): string {
    return `
      <div class="help-page">
        <section class="panel topics">
          <header class="panel-head"><h2>Using Security Center</h2><button class="btn" id="help-docs">firewalld docs</button></header>
          ${topics
            .map(
              ([id, glyph, label, description]) => `<button class="grid-row clickable" data-topic="${id}">
            ${icon(glyph, 20)}<span class="two-line"><strong>${label}</strong><span>${description}</span></span>${icon("chevron-right", 17)}
          </button>`,
            )
            .join("")}
        </section>
        <section class="panel shortcuts">
          <h2>Keyboard shortcuts</h2>
              ${(
                [
                  ["Find a command", "Ctrl K"],
                  ["Refresh current page", "Ctrl R"],
                  ["Preferences", "Ctrl ,  /  Ctrl P"],
                  ["Cycle theme", "Ctrl Shift T"],
                  ["About Security Center", "Ctrl Shift A"],
                  ["Jump to navigation item", "Ctrl 1–9"],
                  ["Quit Security Center", "Ctrl Q"],
                  ["Close dialog", "Esc"],
                ] as Array<[string, string]>
              )
                .map(
                  ([label, shortcut]) => `
                    <div class="row-between">
                      <span class="help-text">${escapeHtml(label)}</span>
                      <span class="kbd">${escapeHtml(shortcut)}</span>
                    </div>
                  `,
                )
                .join("")}
        </section>
        <section class="panel tips">
          <h2>Security tips</h2>
          <ul class="help-tips">${tips.map((tip) => `<li>${icon("check", 16)}${escapeHtml(tip)}</li>`).join("")}</ul>
        </section>
      </div>
    `;
  }

  return {
    mount(container) {
      root = container;
      root.innerHTML = markup();
      root
        .querySelectorAll<HTMLButtonElement>("[data-topic]")
        .forEach((button) => (button.onclick = () => void app.navigate(button.dataset.topic!)));
      root.querySelector("#help-docs")?.addEventListener("click", () => {
        void openExternal("https://firewalld.org/documentation/");
      });
    },
    refresh() {
      // Static documentation page.
    },
    destroy() {
      root = null;
    },
  };
}
