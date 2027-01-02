import { api } from "../api";
import type { App } from "../app";
import { openExternal, setButtonBusy, toast } from "../components/ui";
import { escapeHtml } from "../format";
import { brandMark, icon } from "../icons";
import type { UpdateInfo } from "../types";

function updateBox(update: UpdateInfo | null): string {
  if (update) {
    return `
      <div class="update-box available" id="update-box">

        <div class="update-box-copy">
          <div class="update-box-title">Version ${escapeHtml(update.latestVersion)} is available</div>
          <div class="update-box-text">A newer release is available on GitHub.</div>
        </div>
        <button class="btn btn-sm btn-primary" type="button" id="open-update">${icon("external-link", 13)}Open release</button>
      </div>
    `;
  }
  return `
    <div class="update-box" id="update-box">

      <div class="update-box-copy">
        <div class="update-box-title">Application updates</div>
        <div class="update-box-text">Compare with GitHub releases.</div>
      </div>
      <button class="btn btn-primary" type="button" id="check-update">Check now</button>
    </div>
  `;
}

import type { Page } from "./page";
export function createAboutPage(app: App): Page {
  let host: HTMLElement | null = null;
  return {
    mount(container) {
      host = container;
      renderAbout(app, container);
    },
    refresh() {
      if (host) renderAbout(app, host);
    },
    destroy() {
      host = null;
    },
  };
}
function renderAbout(app: App, container: HTMLElement) {
  const body = document.createElement("div");
  body.className = "panel about";
  container.replaceChildren(body);
  body.innerHTML = `
    <div class="about-hero">
      ${brandMark(36)}
      <div>
        <div class="about-name">Security Center</div>
        <div class="about-version">Version ${escapeHtml(app.info.version)} / &nbsp; ${escapeHtml(app.info.license)}</div>
      </div>
      <div id="update-slot">${updateBox(app.update)}</div>
    </div>
    <div class="about-content"><section>
    <h2>About this build</h2>
    <p>Manage your Linux firewall, inspect open ports and monitor network traffic. Polkit authorizes system changes over D-Bus.</p>
    <div class="about-meta">
      <div><div class="about-meta-label">Developer</div><div class="about-meta-value">${escapeHtml(app.info.developer)}</div></div>
      <div><div class="about-meta-label">Website</div><div class="about-meta-value">${escapeHtml(app.info.website.replace(/^https?:\/\//, ""))}</div></div>
      <div><div class="about-meta-label">Interface</div><div class="about-meta-value">Tauri · WebKitGTK</div></div>
      <div><div class="about-meta-label">Backend</div><div class="about-meta-value">firewalld · systemd · D-Bus</div></div>
      <div><div class="about-meta-label">GeoIP data</div><div class="about-meta-value">IP2Location LITE</div></div>
    </div>

    </section><section>

    <h2>Release highlights &nbsp; / &nbsp; ${escapeHtml(app.info.version)}</h2>
    <ul class="help-tips">
      <li>${icon("check", 16)} Monitor listening ports, live traffic and service health in Overview.</li>
      <li>${icon("check", 16)} Inspect network assignments and firewall rules alongside each zone.</li>
      <li>${icon("check", 16)} Preview port changes and choose zones with On/Off switches.</li>
      <li>${icon("check", 16)} Find pages and actions with Ctrl K.</li>
    </ul></section></div>
    <div class="ip-links">
      <button class="ip-link" type="button" data-link="${escapeHtml(app.info.website)}">${icon("external-link", 16)}Website</button>
      <button class="ip-link" type="button" data-link="${escapeHtml(app.info.issueUrl)}">${icon("external-link", 16)}Report an issue</button>
      <button class="ip-link" type="button" data-link="https://github.com/christosdaggas/SecurityCenter">${icon("external-link", 16)}Source code</button>
      <button class="ip-link" type="button" data-link="https://github.com/christosdaggas/SecurityCenter/blob/v2.0.0/LICENSE">${icon("external-link", 16)}License</button>
      <button class="ip-link" type="button" data-link="https://github.com/christosdaggas/SecurityCenter/releases">${icon("external-link", 16)}Release notes</button>
    </div>
  `;

  const bindUpdate = (update: UpdateInfo | null) => {
    body.querySelector("#open-update")?.addEventListener("click", () => {
      if (update) void openExternal(update.downloadUrl);
    });
    body.querySelector("#check-update")?.addEventListener("click", async (event) => {
      const button = event.currentTarget as HTMLButtonElement;
      setButtonBusy(button, true, "Checking…");
      try {
        const result = await api.checkForUpdates();
        app.update = result;
        const slot = body.querySelector("#update-slot");
        if (slot) slot.innerHTML = updateBox(result);
        bindUpdate(result);
        toast(
          result ? `Version ${result.latestVersion} is available` : "Security Center is up to date",
          result ? "warning" : "success",
        );
      } catch (error) {
        setButtonBusy(button, false);
        toast(String(error), "error");
      }
    });
  };

  bindUpdate(app.update);
  body.querySelectorAll<HTMLButtonElement>("[data-link]").forEach((button) => {
    button.addEventListener("click", () => {
      const url = button.dataset.link;
      if (url) void openExternal(url);
    });
  });
}
