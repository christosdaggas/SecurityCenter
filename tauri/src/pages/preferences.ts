import type { App } from "../app";
import { monitoringSettings } from "./history";
import { setSwitch, toast } from "../components/ui";
import { icon } from "../icons";
import type { SettingsPatch } from "../types";

type Theme = "system" | "light" | "dark";

const THEMES: Array<{ id: Theme; label: string; preview: string }> = [
  { id: "system", label: "System", preview: "system" },
  { id: "light", label: "Light", preview: "light" },
  { id: "dark", label: "Graphite", preview: "dark" },
];

function themeChoices(selected: Theme): string {
  return THEMES.map(
    (theme) => `
      <button class="theme-choice ${theme.id === selected ? "selected" : ""}" type="button" data-theme-choice="${theme.id}" aria-pressed="${theme.id === selected}">
        <span class="theme-preview ${theme.preview}">
          <span class="theme-check">${icon("circle-check", 16)}</span>
        </span>
        <span>${theme.label}</span>
      </button>
    `,
  ).join("");
}

import type { Page } from "./page";
export function createPreferencesPage(app: App): Page {
  let host: HTMLElement | null = null;
  const sync = () => {
    host?.querySelectorAll<HTMLButtonElement>("[data-theme-choice]").forEach((button) => {
      const active = button.dataset.themeChoice === app.settings.theme;
      button.classList.toggle("selected", active);
      button.setAttribute("aria-pressed", String(active));
    });
  };
  return {
    mount(container) {
      host = container;
      renderPreferences(app, container);
    },
    refresh() {
      if (host) renderPreferences(app, host);
    },
    settingsChanged: sync,
    destroy() {
      host = null;
    },
  };
}
function renderPreferences(app: App, container: HTMLElement) {
  const settings = app.settings;
  const body = document.createElement("div");

  body.className = "panel preferences";
  container.replaceChildren(body);
  body.innerHTML = `
    <section class="pref-section">
      <div><h2>Appearance</h2><p>System follows your desktop theme.</p><span class="live">Saved automatically</span></div>
      <div class="theme-choices" id="theme-choices" role="group" aria-label="Theme">
        ${themeChoices(settings.theme)}
      </div>
    </section>

    <section class="pref-section">
      <h3>Overview</h3>
      <div class="pref-row">
        <div class="pref-row-copy">
          <div class="pref-row-title">Show active apps</div>
          <div class="pref-row-subtitle">Display live transfer rates and connection counts on Overview.</div>
        </div>
        <div class="pref-control">
          <button class="switch" type="button" id="connections-switch" role="switch" aria-checked="${settings.showConnectionsOverview}" aria-label="Show the Active apps list"></button>
        </div>
      </div>
      <div class="pref-row">
        <div class="pref-row-copy">
          <div class="pref-row-title">Apps on Overview</div>
          <div class="pref-row-subtitle">Choose how many to show, from 1 to 24.</div>
        </div>
        <div class="pref-control range-row">
          <input class="range" id="dashboard-apps-range" type="range" min="1" max="24" step="1" value="${settings.dashboardMaxApps}" aria-label="Apps in the Active apps list" />
          <span class="range-value" id="dashboard-apps-value">${settings.dashboardMaxApps}</span>
        </div>
      </div>
    </section>

    <section class="pref-section">
      <h3>Startup</h3>
      <div class="pref-row">
        <div class="pref-row-copy">
          <div class="pref-row-title">Start on login</div>
          <div class="pref-row-subtitle">Open Security Center when you sign in.</div>
        </div>
        <div class="pref-control">
          <button class="switch" type="button" id="autostart-switch" role="switch" aria-checked="${settings.autostartOnLogin}" aria-label="Start Security Center on login"></button>
        </div>
      </div>
      <div class="pref-row">
        <div class="pref-row-copy">
          <div class="pref-row-title">Show system tray icon</div>
          <div class="pref-row-subtitle" id="tray-subtitle">${settings.showTrayIcon ? "The window hides to the tray when closed." : "Keep the app running in the system tray when the window is closed."}</div>
        </div>
        <div class="pref-control">
          <button class="switch" type="button" id="tray-switch" role="switch" aria-checked="${settings.showTrayIcon}" aria-label="Show system tray icon"></button>
        </div>
      </div>
    </section>

    <section class="pref-section">
      <h3>Privacy</h3>
      <div class="pref-row">
        <div class="pref-row-copy">
          <div class="pref-row-title">Allow online IP lookups</div>
          <div class="pref-row-subtitle">Only send an IP address when you request details. Country data stays local.</div>
        </div>
        <div class="pref-control">
          <button class="switch" type="button" id="online-switch" role="switch" aria-checked="${settings.enableOnlineIpLookup}" aria-label="Allow online IP lookups"></button>
        </div>
      </div>
    </section>

    <section class="pref-section" id="monitoring"></section>
    <section class="pref-section">
      <h3>Window</h3>
      <div class="pref-row">
        <div class="pref-row-copy">
          <div class="pref-row-title">Window size</div>
          <div class="pref-row-subtitle">Size and maximized state are saved when you close the window.</div>
        </div>
        <div class="pref-control row" style="gap:10px">
          <span class="pref-window-info" id="window-info">${settings.windowWidth} × ${settings.windowHeight}${settings.isMaximized ? " · maximized" : ""}</span>
          <button class="btn btn-sm" type="button" id="reset-window">Reset size</button>
        </div>
      </div>
    </section>
  `;

  void monitoringSettings(body.querySelector("#monitoring")!);
  const applySwitch = async (
    button: HTMLButtonElement | null,
    patch: SettingsPatch,
    onApplied?: () => void,
  ) => {
    if (!button) return;
    const previous = button.getAttribute("aria-checked") === "true";
    const next = !previous;
    button.disabled = true;
    setSwitch(button, next);
    const ok = await app.patchSettings(patch);
    button.disabled = false;
    if (!ok) {
      setSwitch(button, previous);
      return;
    }
    onApplied?.();
  };

  body.querySelectorAll<HTMLButtonElement>("[data-theme-choice]").forEach((button) => {
    button.addEventListener("click", async () => {
      const theme = button.dataset.themeChoice as Theme | undefined;
      if (!theme) return;
      const previous = app.settings.theme;
      button.disabled = true;
      const ok = await app.patchSettings({ theme });
      button.disabled = false;
      if (!ok) return;
      if (previous !== theme) {
        toast(
          theme === "system" ? "Theme follows the system color scheme" : `Theme set to ${theme}`,
          "success",
          2400,
        );
      }
    });
  });

  const connectionsSwitch = body.querySelector<HTMLButtonElement>("#connections-switch");
  connectionsSwitch?.addEventListener("click", () => {
    void applySwitch(connectionsSwitch, {
      showConnectionsOverview: connectionsSwitch.getAttribute("aria-checked") !== "true",
    });
  });

  const autostartSwitch = body.querySelector<HTMLButtonElement>("#autostart-switch");
  autostartSwitch?.addEventListener("click", () => {
    void applySwitch(
      autostartSwitch,
      { autostartOnLogin: autostartSwitch.getAttribute("aria-checked") !== "true" },
      () => {
        setSwitch(autostartSwitch, app.settings.autostartOnLogin);
      },
    );
  });

  const traySwitch = body.querySelector<HTMLButtonElement>("#tray-switch");
  const traySubtitle = body.querySelector<HTMLElement>("#tray-subtitle");
  traySwitch?.addEventListener("click", () => {
    void applySwitch(traySwitch, { showTrayIcon: traySwitch.getAttribute("aria-checked") !== "true" }, () => {
      setSwitch(traySwitch, app.settings.showTrayIcon);
      if (traySubtitle) {
        traySubtitle.textContent = app.settings.showTrayIcon
          ? "The window hides to the tray when closed. Use the tray menu to quit."
          : "Keep the app running in the system tray when the window is closed.";
      }
      if (app.settings.showTrayIcon) {
        toast("Tray icon enabled — closing the window now keeps Security Center running", "info", 5500);
      }
    });
  });

  const onlineSwitch = body.querySelector<HTMLButtonElement>("#online-switch");
  onlineSwitch?.addEventListener("click", () => {
    void applySwitch(onlineSwitch, {
      enableOnlineIpLookup: onlineSwitch.getAttribute("aria-checked") !== "true",
    });
  });

  const range = body.querySelector<HTMLInputElement>("#dashboard-apps-range");
  const rangeValue = body.querySelector<HTMLElement>("#dashboard-apps-value");
  if (range && rangeValue) {
    const renderRange = () => {
      const value = Number(range.value);
      rangeValue.textContent = String(value);
      const percent = ((value - 1) / 23) * 100;
      range.style.setProperty("--range-progress", `${percent}%`);
    };
    renderRange();
    range.addEventListener("input", renderRange);
    range.addEventListener("change", async () => {
      const value = Number(range.value);
      const previous = app.settings.dashboardMaxApps;
      range.disabled = true;
      const ok = await app.patchSettings({ dashboardMaxApps: value });
      range.disabled = false;
      if (!ok) {
        range.value = String(previous);
        renderRange();
      } else {
        toast(`Dashboard shows up to ${value} application card${value === 1 ? "" : "s"}`, "success", 2400);
      }
    });
  }

  body.querySelector("#reset-window")?.addEventListener("click", async () => {
    await app.resetWindow();
    const info = body.querySelector<HTMLElement>("#window-info");
    if (info) {
      info.textContent = `${app.settings.windowWidth} × ${app.settings.windowHeight}${app.settings.isMaximized ? " · maximized" : ""}`;
    }
  });
}
