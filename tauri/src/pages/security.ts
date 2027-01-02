import { invoke } from "@tauri-apps/api/core";
import { api } from "../api";
import { picker, onAction, reportPage } from "../components/security";
import { badge, confirmDialog, emptyState, toast } from "../components/ui";
import { escapeHtml as h } from "../format";
import { icon } from "../icons";
import type { PageFactory } from "./page";

interface Profile {
  id: string;
  name: string;
  kind: string;
  device: string;
  zone: string | null;
}
interface Check {
  title: string;
  detail: string;
  route: string;
  state: "Passed" | "Review" | "Unknown";
}

export const profilesPage: PageFactory = (app) =>
  reportPage(
    "Reading NetworkManager profiles…",
    () => Promise.all([invoke<Profile[]>("network_profiles"), api.firewallSnapshot()]),
    (host, [profiles, fw], refresh) => {
      app.setFirewallSnapshot(fw);
      const zones = fw.zones.map((z) => z.name);
      const fallback = `Default (${fw.defaultZone ?? "unknown"})`;
      host.innerHTML = `<section class="panel report">
    <header class="panel-head"><h2>Saved connections</h2><span class="secondary">${profiles.filter((p) => p.device).length} active · ${zones.length} zones</span></header>
    <div class="grid-head profile-line"><span>Connection</span><span>Device</span><span>Firewall zone</span><span></span></div>
    ${
      profiles
        .map(
          (p, i) => `<div class="grid-row profile-line">
      <span class="row">${icon(p.kind.includes("wireless") ? "wifi" : "network", 19)}<span class="two-line"><strong class="truncate" title="${h(p.name)}">${h(p.name)}</strong><span class="line-sub">${h(p.kind)} · ${h(p.id.slice(0, 8))}</span></span></span>
      <span class="${p.device ? "live" : "secondary"}">${h(p.device || "Offline")}</span>
      <div class="dropdown" id="profile-${i}"></div><button class="btn btn-sm" data-apply="${i}" disabled>Apply</button></div>`,
        )
        .join("") ||
      emptyState({
        icon: "network",
        title: "No saved profiles",
        text: "Create a connection in NetworkManager first.",
      })
    }
    <footer class="panel-foot">${icon("info", 16)}${fw.connected ? "Connections follow their saved UUID. Changing an active connection takes effect immediately." : "Connect to firewalld to assign zones."}</footer></section>`;
      profiles.forEach((p, i) => {
        const b = host.querySelector<HTMLButtonElement>(`[data-apply="${i}"]`)!;
        let selected = p.zone ?? "";
        picker(
          host.querySelector(`#profile-${i}`)!,
          "Zone",
          fw.connected && p.zone !== null ? [fallback, ...zones] : [],
          p.zone === null ? "Unavailable" : p.zone || fallback,
          (v) => {
            selected = v === fallback ? "" : v;
            b.disabled = selected === p.zone;
          },
        );
        onAction(host, `[data-apply="${i}"]`, async () => {
          const zone = selected;
          if (
            !(await confirmDialog({
              title: `Change zone for ${p.name}?`,
              message: `${p.zone || fallback} → ${zone || fallback}`,
              detail: `This changes the saved NetworkManager profile ${p.id}. It can change network access immediately.`,
              confirmLabel: "Apply zone",
              destructive: true,
            }))
          )
            return;
          await invoke("assign_profile", { id: p.id, previous: p.zone, zone });
          await refresh();
        });
      });
    },
  );

export const checkupPage: PageFactory = (app) =>
  reportPage(
    "Checking local protection and cached update data…",
    () => invoke<Check[]>("security_checkup"),
    (host, checks, refresh) => {
      const states = ["Review", "Unknown", "Passed"] as const;
      const severity = (s: Check["state"]) =>
        s === "Passed" ? "success" : s === "Review" ? "warning" : "default";
      checks.sort((a, b) => states.indexOf(a.state) - states.indexOf(b.state));
      host.innerHTML = `<section class="panel report"><header class="panel-head">
    <div class="row">${states.map((s) => badge(`${checks.filter((c) => c.state === s).length} ${s}`, severity(s))).join("")}</div>
    <button class="btn" id="check-again">${icon("refresh-cw", 16)} Run again</button></header>
    <div class="grid-head check-line"><span>Check</span><span>Result</span><span>Finding</span><span></span></div>
    ${checks
      .map(
        (
          c,
        ) => `<div class="grid-row check-line"><strong>${h(c.title)}</strong><span>${badge(c.state, severity(c.state))}</span><span class="secondary">${h(c.detail)}</span>
    ${c.state === "Review" && ["Firewall", "Firewall at startup"].includes(c.title) ? `<button class="btn btn-sm" data-fix="${c.title === "Firewall" ? "start" : "enable"}">${c.title === "Firewall" ? "Start" : "Enable"}</button>` : c.route ? `<button class="link" data-review="${h(c.route)}">Review ${icon("arrow-right", 15)}</button>` : ""}</div>`,
      )
      .join("")}
    <footer class="panel-foot">${icon("lock", 16)}Checks are read-only. Changes require confirmation. Unknown means the setting could not be verified.</footer></section>`;
      onAction(host, "[data-fix]", async (b) => {
        const start = b.dataset.fix === "start";
        if (
          !(await confirmDialog({
            title: start ? "Start firewalld now?" : "Enable firewalld at boot?",
            message: start
              ? "Starting firewalld loads its saved rules. Remote access may be interrupted."
              : "This enables the service on future boots. Its current state will stay unchanged.",
            confirmLabel: start ? "Start" : "Enable",
            destructive: start,
          }))
        )
          return;
        toast(await api.systemServiceAction("firewalld.service", start ? "start" : "enable"), "success");
        app.setFirewallSnapshot(await api.firewallSnapshot());
        await refresh();
      });
      onAction(host, "[data-review]", (b) => app.navigate(b.dataset.review!));
      onAction(host, "#check-again", refresh);
    },
  );
