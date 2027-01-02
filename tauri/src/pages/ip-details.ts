import { api } from "../api";
import type { App } from "../app";
import { formatError, openExternal, openModal, setButtonBusy, toast } from "../components/ui";
import { escapeAttr, escapeHtml, formatBytes } from "../format";
import { icon } from "../icons";
import type { IpDetails } from "../types";

export interface IpDetailsContext {
  ip: string;
  port: number;
  protocol: string;
  process: string | null;
  pid: number | null;
  bytesIn: number;
  bytesOut: number;
  country: string | null;
}

function row(label: string, value: string, field?: string, hidden = false, mono = false): string {
  return `
    <div class="ip-row ${hidden ? "hidden" : ""}" ${field ? `data-row="${escapeAttr(field)}"` : ""}>
      <span class="ip-label">${escapeHtml(label)}</span>
      <span class="ip-value ${mono ? "mono" : ""}" ${field ? `data-field="${escapeAttr(field)}"` : ""}>${escapeHtml(value)}</span>
    </div>
  `;
}

export function openIpDetails(app: App, context: IpDetailsContext): void {
  const processText = context.process
    ? `${context.process}${context.pid ? ` (PID ${context.pid})` : ""}`
    : context.pid
      ? `PID ${context.pid}`
      : "Unknown";

  const body = document.createElement("div");
  body.innerHTML = `
    <div class="ip-hero">
      <div class="row-between"><div class="ip-address">${escapeHtml(context.ip)}</div><span class="badge badge-success" id="ip-source">Local data</span></div>
      <div class="ip-location" id="ip-hero-location">${escapeHtml(context.country ?? "Location unknown offline")}</div>
    </div>


    <div class="ip-grid">
      ${row("Application", processText)}
      ${row("Remote endpoint", `${context.ip}:${context.port}`, undefined, false, true)}
      ${row("Protocol", context.protocol)}
      ${row("Data received", formatBytes(context.bytesIn))}
      ${row("Data sent", formatBytes(context.bytesOut))}
      ${row("Country", context.country ?? "Unknown", "country")}
      ${row("Region", "—", "region", true)}
      ${row("City", "—", "city", true)}
      ${row("Time zone", "—", "timezone", true)}
      ${row("Coordinates", "—", "coordinates", true, true)}
      ${row("ISP", "—", "isp", true)}
      ${row("Organization", "—", "org", true)}
      ${row("AS number", "—", "asn", true)}
      ${row("Reverse DNS", "—", "reverse", true, true)}
      ${row("Flags", "—", "flags", true)}
    </div>

    <div class="ip-lookup row-between">
      <div><strong>Online lookup</strong>
        <div class="ip-lookup-status" id="lookup-status" role="status" aria-live="polite">
          ${app.settings.enableOnlineIpLookup ? "Send this IP to look up its city, ISP and network owner." : "Online lookups are disabled in Preferences."}
        </div>
      </div>
      <div id="lookup-controls"></div>
    </div>

    <div class="ip-section-title">Open in browser</div>
    <div class="ip-links">
      <button class="ip-link" type="button" data-open-url="https://ipinfo.io/${escapeAttr(context.ip)}">${icon("globe", 13)}ipinfo.io</button>
      <button class="ip-link" type="button" data-open-url="https://www.abuseipdb.com/check/${escapeAttr(context.ip)}">${icon("shield-alert", 13)}AbuseIPDB</button>
      <button class="ip-link" type="button" data-open-url="https://www.shodan.io/host/${escapeAttr(context.ip)}">${icon("radar", 13)}Shodan</button>
      <button class="ip-link" type="button" data-open-url="https://search.arin.net/rdap/?query=${escapeAttr(context.ip)}">${icon("database", 13)}Whois (ARIN)</button>
      <button class="btn" type="button" data-close>Close</button>
    </div>
  `;
  const handle = openModal({
    title: "IP details",
    body,
    size: "md",
  });

  const controls = body.querySelector<HTMLElement>("#lookup-controls");
  const status = body.querySelector<HTMLElement>("#lookup-status");

  const fill = (field: string, value: string | null, options?: { mono?: boolean; flag?: boolean }) => {
    if (!value || !value.trim()) return;
    const rowNode = body.querySelector<HTMLElement>(`[data-row="${field}"]`);
    const valueNode = body.querySelector<HTMLElement>(`[data-field="${field}"]`);
    if (!rowNode || !valueNode) return;
    rowNode.classList.remove("hidden");
    valueNode.textContent = value;
    if (options?.mono) valueNode.classList.add("mono");
    if (options?.flag) valueNode.classList.remove("mono");
  };

  const applyDetails = (details: IpDetails) => {
    const source = body.querySelector("#ip-source");
    if (source) source.textContent = "Online data";
    if (details.country) {
      const label = details.flagEmoji ? `${details.flagEmoji} ${details.country}` : details.country;
      const hero = body.querySelector("#ip-hero-location");
      if (hero) hero.textContent = label;
      fill("country", label, { flag: true });
    }
    fill("region", details.region);
    fill("city", details.city);
    fill("timezone", details.timezone);
    if (details.latitude !== null && details.longitude !== null) {
      fill("coordinates", `${details.latitude.toFixed(4)}, ${details.longitude.toFixed(4)}`, { mono: true });
    }
    fill("isp", details.isp);
    fill("org", details.org);
    const asn = [details.asn, details.asnOrg && details.asnOrg !== details.asn ? details.asnOrg : null]
      .filter(Boolean)
      .join(" · ");
    fill("asn", asn || null);
    fill("reverse", details.reverseHostname, { mono: true });

    const flags: string[] = [];
    if (details.isProxy === true) flags.push("Proxy/VPN");
    if (details.isHosting === true) flags.push("Hosting/Datacenter");
    if (details.isMobile === true) flags.push("Mobile network");
    fill("flags", flags.length ? flags.join(" · ") : null);

    if (status) {
      status.classList.remove("error");
      status.textContent = `Source: ${details.source}`;
    }
  };

  if (app.settings.enableOnlineIpLookup && controls) {
    controls.innerHTML = `<button class="btn btn-primary" type="button" id="lookup-button">${icon("search", 14)}Look up online</button>`;
    const button = controls.querySelector<HTMLButtonElement>("#lookup-button");
    button?.addEventListener("click", async () => {
      if (!button) return;
      setButtonBusy(button, true, "Looking up…");
      if (status) {
        status.classList.remove("error");
        status.textContent = "Fetching city, ISP and ASN…";
      }
      try {
        const details = await api.lookupIp(context.ip);
        applyDetails(details);
        setButtonBusy(button, false);
        button.innerHTML = `${icon("refresh-cw", 14)}Refresh lookup`;
      } catch (error) {
        setButtonBusy(button, false);
        if (status) {
          status.classList.add("error");
          status.textContent = `Lookup failed: ${formatError(error)}`;
        }
        toast(formatError(error), "error");
      }
    });
  } else if (controls) {
    controls.innerHTML = `<button class="btn btn-secondary" type="button" id="open-privacy">${icon("settings", 14)}Open preferences</button>`;
    controls.querySelector("#open-privacy")?.addEventListener("click", () => {
      handle.close();
      void app.navigate("preferences");
    });
  }

  body.querySelectorAll<HTMLButtonElement>("[data-open-url]").forEach((button) => {
    button.addEventListener("click", () => {
      const url = button.dataset.openUrl;
      if (url) void openExternal(url);
    });
  });

  body.querySelector("[data-close]")?.addEventListener("click", () => handle.close());
}
