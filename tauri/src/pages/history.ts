import { invoke } from "@tauri-apps/api/core";
import { api } from "../api";
import type { App } from "../app";
import type { Connection } from "../types";
import { escapeHtml as h, formatBytes as bytes } from "../format";
import { icon } from "../icons";
import {
  badge,
  confirmDialog,
  emptyState,
  openModal,
  toast,
  switchMarkup,
  formatError,
} from "../components/ui";
import {
  choose,
  durations,
  errorToast,
  onAction,
  picker,
  reportPage,
  saveFile,
  timestamp,
  timers,
  minutesLeft,
} from "../components/security";
import type { PageFactory } from "./page";

interface Options {
  enabled: boolean;
  days: number;
  alerts: string[];
}
interface Report<T> {
  rows: T[];
  limited: boolean;
  options: Options;
  last: number;
  error: string;
  journal: string;
  signals: boolean;
}
interface Peer {
  ip: string;
  port: number;
  country: string | null;
}
interface EventRow extends Peer {
  ts: number;
  detail: string;
  level: string;
  kind: string;
  proto: string;
}
interface Traffic extends Peer {
  app: string;
  exe: string;
  day: string;
  first: number;
  last: number;
  rx: number;
  tx: number;
}
const categories = [
  "Firewall",
  "Exposure",
  "Service",
  "SSH",
  "Application",
  "Destination",
  "Blocked",
  "Network",
];
const address = (r: Peer) =>
  r.ip ? `${r.ip.includes(":") ? `[${r.ip}]` : r.ip}${r.port ? `:${r.port}` : ""}` : "";
const settings = (options?: Options) => invoke<Options>("monitor_options", { settings: options });

export async function monitoringSettings(host: HTMLElement) {
  try {
    const options = await settings();
    if (!options) return;
    const render = () => {
      host.innerHTML = `<h3>Local monitoring</h3>
        <div class="pref-row"><div class="pref-row-copy"><div class="pref-row-title">Record events and application traffic</div>
        <div class="pref-row-subtitle">Stores program paths, remote IPs and sampled TCP totals locally while Security Center runs. Use the tray to keep monitoring after closing the window.</div></div>
        ${switchMarkup("monitor-enabled", options.enabled, "Record local history")}</div>
        <div class="pref-row"><div class="pref-row-copy"><div class="pref-row-title">Keep history for</div><div class="pref-row-subtitle">Shortening this period removes older records. Limits: 50,000 events and 100,000 traffic records.</div></div>
        <div class="dropdown" id="keep-days"></div></div>
        <div class="pref-row"><div class="pref-row-copy"><div class="pref-row-title">Desktop notifications</div>
        <div class="pref-row-subtitle">One alert per category per minute. SSH alerts start at three failures in five minutes. Notifications may include IP addresses.</div></div>
        <button class="btn" id="alerts">Choose alerts (${options.alerts.length})</button></div>
        <div class="pref-row"><span>Event and application history</span><button class="btn btn-quiet-danger" id="forget-history">Clear history</button></div>`;
      const save = async (patch: Partial<Options>) => {
        try {
          Object.assign(options, await settings({ ...options, ...patch }));
        } catch (e) {
          errorToast(e);
        }
        render();
      };
      onAction(host, "#monitor-enabled", () => save({ enabled: !options.enabled }));
      picker(
        host.querySelector("#keep-days")!,
        "Retention",
        ["7 days", "30 days", "90 days"],
        `${options.days} days`,
        async (v) => {
          const days = parseInt(v);
          if (
            days < options.days &&
            !(await confirmDialog({
              title: "Shorten retention?",
              message: `Delete records older than ${days} days now.`,
              destructive: true,
            }))
          ) {
            render();
            return;
          }
          await save({ days });
        },
      );
      onAction(host, "#forget-history", async () => {
        if (
          await confirmDialog({
            title: "Clear local history?",
            message:
              "Permanently remove event and traffic records. Firewall backups and system logs are unaffected.",
            confirmLabel: "Clear history",
            destructive: true,
          })
        ) {
          await invoke("clear_history");
          toast("Local history cleared", "success");
        }
      });
      onAction(host, "#alerts", async () => {
        const selected = new Set(options.alerts);
        const names = [
          "Firewall changes",
          "Listener exposure changes",
          "Service failures",
          "Repeated SSH failures",
          "First app connection",
          "New destination per app",
          "Logged traffic drops",
          "Interface zone changes",
        ];
        const modal = openModal({
          title: "Desktop notifications",
          description: "Requires local monitoring and a desktop notification service.",
          body: categories
            .map(
              (k, i) =>
                `<div class="pref-row">${names[i]}${switchMarkup(`alert-${k}`, selected.has(k), names[i]!)}</div>`,
            )
            .join(""),
          footer: '<button class="btn btn-primary" data-save>Save alerts</button>',
        });
        categories.forEach((k) => {
          const button = modal.body.querySelector<HTMLButtonElement>(`#alert-${k}`)!;
          button.onclick = () => {
            if (selected.has(k)) selected.delete(k);
            else selected.add(k);
            button.setAttribute("aria-checked", String(selected.has(k)));
          };
        });
        onAction(modal.footer!, "[data-save]", async () => {
          await save({ alerts: [...selected] });
          modal.close();
        });
      });
    };
    render();
  } catch (e) {
    host.textContent = formatError(e);
  }
}

function status(host: HTMLElement, app: App, r: Report<unknown>) {
  const bar = host.querySelector<HTMLElement>(".history-status")!;
  const label = !r.options.enabled
    ? "History is off"
    : r.last
      ? `Last sample ${timestamp(r.last)}`
      : "Waiting for first sample";
  bar.innerHTML = `<span>${h(label)}${r.limited ? " · Latest 10,000 records shown" : ""}${r.error ? ` · ${h(r.error)}` : ""}</span><button class="link">Monitoring settings ${icon("arrow-right", 15)}</button>`;
  bar.querySelector("button")!.onclick = async () => {
    await app.navigate("preferences");
    document.querySelector("#monitoring")?.scrollIntoView({ block: "start" });
  };
}

function chart(values: number[], labels: string[], format: (n: number) => string) {
  const peak = Math.max(1, ...values);
  return `<div class="history-bars">${values.map((n, i) => `<span title="${h(labels[i]!)} · ${h(format(n))}" style="height:${Math.max(2, Math.round((100 * n) / peak))}%"></span>`).join("")}</div>
    <div class="chart-caption"><span>${h(labels[0] ?? "")}</span><span>Peak ${h(format(Math.max(0, ...values)))}</span><span>${h(labels.at(-1) ?? "")}</span></div>`;
}

async function sourceBlocks() {
  const [fw, deadlines] = await Promise.all([api.firewallSnapshot(), timers()]);
  if (!fw.connected) throw new Error(fw.error ?? "Firewall unavailable");
  const rules = fw.zones.flatMap((zone) =>
    zone.richRules.flatMap((rule) => {
      const ip = /^rule family="ipv[46]" source address="([0-9a-fA-F.:]+)" drop$/.exec(rule)?.[1];
      if (!ip) return [];
      const timer = deadlines.find((t) => t.zone === zone.name && t.description === `Block ${ip}`);
      return [{ zone: zone.name, ip, timer }];
    }),
  );
  const dialog = openModal({
    title: "Source blocks",
    description: "Individual source IP drop rules in the running firewall, across all zones.",
    body:
      rules
        .map(
          (r, i) =>
            `<div class="pref-row"><span class="two-line"><strong>${h(r.ip)}</strong><span class="line-sub">${h(r.zone)}${r.timer ? ` · ${minutesLeft(r.timer)}` : ""}</span></span><button class="btn btn-sm" data-remove="${i}">Remove</button></div>`,
        )
        .join("") || "No individual source blocks.",
  });
  onAction(dialog.body, "[data-remove]", async (b) => {
    const { zone, ip } = rules[Number(b.dataset.remove)]!;
    if (
      !(await confirmDialog({
        title: `Remove block for ${ip}?`,
        message: `Remove this drop rule from ${zone}, including its saved copy if present. Other restrictions may still apply.`,
        confirmLabel: "Remove",
        destructive: true,
      }))
    )
      return;
    toast(await invoke<string>("block_source", { zone, ip, timeout: 0, remove: true }), "success");
    dialog.close();
  });
}
function eventDetail(row: EventRow) {
  const modal = openModal({
    title: `${row.kind} · ${row.level}`,
    description: timestamp(row.ts),
    body: `<div class="event-copy">${h(row.detail)}<p>${h([address(row), row.proto, row.country].filter(Boolean).join(" · "))}</p></div>`,
    footer:
      row.ip && ["Blocked", "SSH"].includes(row.kind)
        ? '<button class="btn btn-quiet-danger" data-block>Block source IP</button>'
        : undefined,
  });
  if (modal.footer)
    onAction(modal.footer, "[data-block]", async () => {
      const zones = (await api.firewallSnapshot()).zones.filter((z) => z.isActive).map((z) => z.name);
      const zone = await choose("Choose a zone", `Block new traffic from ${row.ip} in one zone.`, zones);
      if (!zone) return;
      const length = await choose("Block duration", "Timed rules can end earlier on reload or restart.", [
        ...Object.keys(durations),
        "Permanent",
      ]);
      if (!length) return;
      if (
        await confirmDialog({
          title: `Block ${row.ip}?`,
          message: `${zone} · ${length}. This covers all ports and may interrupt access.`,
          destructive: true,
          confirmLabel: "Block source",
        })
      ) {
        toast(
          await invoke<string>("block_source", { ip: row.ip, zone, timeout: durations[length] ?? 0 }),
          "success",
        );
        modal.close();
      }
    });
}
function csv(rows: EventRow[]) {
  const cell = (value: unknown) => {
    const s = String(value ?? "").replaceAll('"', '""');
    return `"${/^\s*[=+@-]/.test(s) ? "'" : ""}${s}"`;
  };
  return [
    "Time,Category,Severity,Details,IP,Port,Protocol,Country",
    ...rows.map((r) =>
      [new Date(r.ts * 1000).toISOString(), r.kind, r.level, r.detail, r.ip, r.port, r.proto, r.country]
        .map(cell)
        .join(","),
    ),
  ].join("\r\n");
}

export const eventsPage: PageFactory = (app) => {
  let blocked = false,
    level = "All levels",
    period = "All dates",
    query = "",
    category = "All categories",
    protocol = "All protocols";
  return reportPage(
    "Reading security events…",
    () =>
      Promise.all([
        invoke<Report<EventRow>>("history", { applications: false }),
        invoke<string>("log_mode").catch(() => "unavailable"),
      ]),
    (host, [r, mode], refresh) => {
      host.innerHTML = `<div class="security-toolbar"><div class="tabs"><button data-tab="all">Events</button><button data-tab="blocked">Blocked traffic</button></div>
      <div class="search">${icon("search", 16)}<input type="search" aria-label="Search events" placeholder="Search events, programs or IPs"></div>
      <div class="dropdown" id="event-period"></div><button class="btn" id="export-events">${icon("download", 16)} Export</button></div>
      <section class="panel report"><div class="history-status panel-head"></div>
      <div class="security-toolbar"><div class="dropdown" id="event-category"></div><div class="dropdown" id="event-level"></div><div class="dropdown" id="event-protocol"></div>
      <button class="btn btn-sm" id="source-blocks">Source blocks</button><button class="btn btn-sm" id="log-mode">LogDenied: ${h(mode)}</button></div>
      <div id="event-rows"></div><footer class="panel-foot">${h(r.journal)} ${r.signals ? "" : "Firewall signal stream unavailable."}</footer></section>`;
      status(host, app, r);
      let rows: EventRow[] = [];
      let limit = 60;
      const body = host.querySelector<HTMLElement>("#event-rows")!;
      const draw = () => {
        host
          .querySelectorAll<HTMLButtonElement>("[data-tab]")
          .forEach((b) => b.setAttribute("aria-pressed", String((b.dataset.tab === "blocked") === blocked)));
        host.querySelector<HTMLElement>("#event-category")!.hidden = blocked;
        host.querySelector<HTMLElement>("#event-level")!.hidden = blocked;
        host.querySelector<HTMLElement>("#event-protocol")!.hidden = !blocked;
        host.querySelector<HTMLElement>("#source-blocks")!.hidden = !blocked;
        const cutoff = period === "All dates" ? 0 : Date.now() / 1000 - parseInt(period) * 86400;
        rows = r.rows.filter(
          (e) =>
            e.ts >= cutoff &&
            (blocked
              ? e.kind === "Blocked" && (protocol === "All protocols" || e.proto === protocol)
              : (level === "All levels" || e.level === level) &&
                (category === "All categories" || e.kind === category)) &&
            [e.detail, e.ip, e.port, e.proto, e.country, e.kind]
              .join(" ")
              .toLowerCase()
              .includes(query.toLowerCase()),
        );
        const counts = new Map<string, number>();
        const shown = blocked
          ? rows.filter((e) => {
              const key = JSON.stringify([e.ip, e.port, e.proto]);
              counts.set(key, (counts.get(key) ?? 0) + 1);
              return counts.get(key) === 1;
            })
          : rows;
        const hour = Math.floor(Date.now() / 3600000);
        const bars = Array<number>(24).fill(0);
        if (blocked)
          for (const e of rows) {
            const i = 23 - hour + Math.floor(e.ts / 3600);
            if (i >= 0 && i < 24) bars[i] = (bars[i] ?? 0) + 1;
          }
        const graph = blocked
          ? `<p class="panel-note">${mode === "off" ? "LogDenied is off. " : ""}Logged drops and rejects by hour · ${bars.reduce((sum, n) => sum + n, 0)} records in the last 24 hourly intervals · ${rows.length} in filter</p>${chart(
              bars,
              bars.map((_, i) =>
                new Date((hour - 23 + i) * 3600000).toLocaleTimeString([], {
                  hour: "2-digit",
                  minute: "2-digit",
                }),
              ),
              String,
            )}`
          : "";
        body.innerHTML =
          graph +
          (shown.length
            ? `<div class="grid-head event-line">${(blocked ? ["Last seen", "Source", "Country", "Port", "Records"] : ["Time", "Category", "Details", "Severity", ""]).map((s) => `<span>${s}</span>`).join("")}</div>
        ${shown
          .slice(0, limit)
          .map(
            (e, i) =>
              `<button class="grid-row clickable event-line" data-row="${i}"><span class="secondary">${h(timestamp(e.ts))}</span>${
                blocked
                  ? `<span class="mono">${h(e.ip)}</span><span>${h(e.country ?? "—")}</span><span>${e.port || "—"}/${h(e.proto)}</span><strong>${counts.get(JSON.stringify([e.ip, e.port, e.proto]))}</strong>`
                  : `<strong>${h(e.kind)}</strong><span class="truncate">${h([e.detail, address(e)].filter(Boolean).join(" · "))}</span><span>${badge(e.level, e.level === "Critical" ? "danger" : e.level === "Attention" ? "warning" : "default")}</span>${icon("chevron-right", 16)}`
              }</button>`,
          )
          .join("")}
        ${shown.length > limit ? '<button class="link panel-foot" data-more>Show more</button>' : ""}`
            : emptyState({
                icon: "activity",
                title: "No matching records",
                text: r.options.enabled
                  ? "Try a wider date range or check journal access."
                  : "Enable local monitoring in Preferences to record events.",
              }));
        body.classList.toggle("blocked-events", blocked);
        body
          .querySelectorAll<HTMLButtonElement>("[data-row]")
          .forEach((b, i) => (b.onclick = () => eventDetail(shown[i]!)));
        body.querySelector("[data-more]")?.addEventListener("click", () => {
          limit += 60;
          draw();
        });
      };
      const input = host.querySelector("input")!;
      input.value = query;
      input.oninput = () => {
        query = input.value;
        draw();
      };
      host.querySelectorAll<HTMLButtonElement>("[data-tab]").forEach(
        (b) =>
          (b.onclick = () => {
            blocked = b.dataset.tab === "blocked";
            limit = 60;
            draw();
          }),
      );
      picker(
        host.querySelector("#event-period")!,
        "Period",
        ["All dates", "1 day", "7 days", "30 days", "90 days"],
        period,
        (v) => {
          period = v;
          draw();
        },
      );
      picker(
        host.querySelector("#event-category")!,
        "Category",
        ["All categories", ...categories],
        category,
        (v) => {
          category = v;
          draw();
        },
      );
      picker(
        host.querySelector("#event-level")!,
        "Severity",
        ["All levels", "Info", "Attention", "Critical"],
        level,
        (v) => {
          level = v;
          draw();
        },
      );
      picker(
        host.querySelector("#event-protocol")!,
        "Protocol",
        ["All protocols", ...new Set(r.rows.map((e) => e.proto).filter(Boolean))],
        protocol,
        (v) => {
          protocol = v;
          draw();
        },
      );
      onAction(host, "#export-events", async () => {
        const format = await choose(
          "Export events",
          `${rows.length} matching records, including IP addresses, will be saved in Downloads.`,
          ["CSV", "JSON"],
        );
        if (format)
          await saveFile(
            `events.${format.toLowerCase()}`,
            format === "CSV" ? csv(rows) : JSON.stringify(rows, null, 2),
          );
      });
      onAction(host, "#log-mode", async () => {
        const next = await choose(
          "Firewall logging",
          "LogDenied controls system-wide rejection logs. Choose the traffic to log.",
          ["off", "unicast", "broadcast", "multicast", "all"],
        );
        if (!next || next === mode) return;
        if (
          await confirmDialog({
            title: `Set LogDenied to ${next}?`,
            message:
              "This permanent change reloads firewalld and discards runtime-only rules, including timers.",
            detail: "Logging may increase journal size and record IP addresses.",
            destructive: true,
            confirmLabel: "Change and reload",
          })
        ) {
          await invoke("log_mode", { mode: next });
          await refresh();
        }
      });
      onAction(host, "#source-blocks", sourceBlocks);
      draw();
    },
    15000,
  );
};

interface Program {
  name: string;
  exe: string;
  live: Connection[];
  samples: Traffic[];
  rx: number;
  tx: number;
}
function programDetail(p: Program, days: number) {
  const peers = new Map<string, string>();
  const first = p.samples.reduce<Traffic | undefined>(
    (earliest, s) => (!earliest || s.first < earliest.first ? s : earliest),
    undefined,
  );
  const last = p.samples[0];
  for (const s of p.samples) peers.set(address(s), s.country ?? "—");
  for (const c of p.live)
    peers.set(address({ ip: c.remoteAddr, port: c.remotePort, country: c.country }), c.country ?? "—");
  const dates = Array.from({ length: days }, (_, i) => {
    const d = new Date();
    d.setDate(d.getDate() + 1 - days + i);
    return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
  });
  const totals = new Map<string, number>();
  for (const s of p.samples) totals.set(s.day, (totals.get(s.day) ?? 0) + s.rx + s.tx);
  const modal = openModal({
    title: p.name,
    description: `${p.live.length} active TCP connections · ${peers.size} destinations`,
    size: "lg",
    body: `<div class="report">
  <p class="event-copy" id="owner">${h(p.exe || "Executable unavailable")}</p>
  <p class="event-copy">Active PIDs: ${[...new Set(p.live.map((c) => c.pid).filter(Boolean))].join(", ") || "—"}</p>
  <div class="panel-foot">${first && last ? `Observed ${h(timestamp(first.first))} – ${h(timestamp(last.last))}` : "Live data only"}</div>
  <strong>Sampled traffic · ${days === 1 ? "Today" : `${days} days`}</strong>
  ${chart(
    dates.map((d) => totals.get(d) ?? 0),
    dates,
    bytes,
  )}
  <div class="grid-head peer-line"><span>Remote address and port</span><span>Country</span></div>
  ${[...peers].map(([ip, c]) => `<div class="grid-row peer-line"><span class="mono">${h(ip)}</span>${h(c)}</div>`).join("")}</div>`,
  });
  const pid = p.live[0]?.pid;
  if (pid)
    void invoke<string>("package_owner", { pid })
      .then((s) => (modal.body.querySelector("#owner")!.textContent = s))
      .catch(() => {});
}
export const applicationsPage: PageFactory = (app) => {
  let period = "7 days",
    query = "";
  return reportPage(
    "Reading application traffic…",
    () => Promise.all([invoke<Report<Traffic>>("history", { applications: true }), api.liveConnections()]),
    (host, [r, live]) => {
      host.innerHTML = `<div class="security-toolbar"><div class="search">${icon("search", 16)}<input type="search" placeholder="Search apps or destinations" aria-label="Search applications"></div>
    <div class="tabs">${["Today", "7 days", "30 days"].map((d) => `<button data-period="${d}">${d}</button>`).join("")}</div></div>
    <section class="panel report"><div class="history-status panel-head"></div><div id="programs"></div>
    <footer class="panel-foot">${icon("info", 16)}Sampled TCP changes every 10 seconds while monitoring runs. Short connections and inaccessible processes may be missed.</footer></section>`;
      status(host, app, r);
      const draw = () => {
        const days = period === "Today" ? 1 : parseInt(period);
        const cutoff = new Date();
        cutoff.setHours(0, 0, 0, 0);
        cutoff.setDate(cutoff.getDate() + 1 - days);
        const apps = new Map<string, Program>();
        const program = (name: string, exe: string) => {
          const key = JSON.stringify([name, exe]);
          if (!apps.has(key)) apps.set(key, { name, exe, live: [], samples: [], rx: 0, tx: 0 });
          return apps.get(key)!;
        };
        for (const row of r.rows) {
          if (row.last * 1000 < cutoff.getTime()) continue;
          const p = program(row.app, row.exe);
          p.samples.push(row);
          p.rx += row.rx;
          p.tx += row.tx;
        }
        for (const c of live.connections) program(c.process, c.exe ?? "").live.push(c);
        const shown = [...apps.values()]
          .filter((p) =>
            [p.name, p.exe, ...p.samples.map((s) => s.ip), ...p.live.map((c) => c.remoteAddr)]
              .join(" ")
              .toLowerCase()
              .includes(query.toLowerCase()),
          )
          .sort((a, b) => b.rx + b.tx - a.rx - a.tx || b.live.length - a.live.length);
        host.querySelectorAll<HTMLButtonElement>("[data-period]").forEach((b) => {
          b.setAttribute("aria-pressed", String(b.dataset.period === period));
          b.onclick = () => {
            period = b.dataset.period!;
            draw();
          };
        });
        const body = host.querySelector<HTMLElement>("#programs")!;
        body.innerHTML = shown.length
          ? `<div class="grid-head program-line"><span>Application</span><span>Active</span><span>Received</span><span>Sent</span><span>Last observed</span><span></span></div>
      ${shown
        .map(
          (
            p,
            i,
          ) => `<button class="grid-row clickable program-line" data-app="${i}"><span class="two-line"><strong class="truncate">${h(p.name)}</strong><span class="line-sub truncate">${h(p.exe || "Path unavailable")}</span></span>
      <span>${p.live.length}</span><strong class="open">${p.samples.length ? bytes(p.rx) : "—"}</strong><span class="held">${p.samples.length ? bytes(p.tx) : "—"}</span><span>${p.live.length ? "Now" : h(timestamp(p.samples[0]!.last))}</span>${icon("chevron-right", 16)}</button>`,
        )
        .join("")}`
          : emptyState({
              icon: "box",
              title: "No applications found",
              text: "Try another search or enable local monitoring to keep history.",
            });
        body
          .querySelectorAll<HTMLButtonElement>("[data-app]")
          .forEach((b, i) => (b.onclick = () => programDetail(shown[i]!, days)));
      };
      const input = host.querySelector("input")!;
      input.value = query;
      input.oninput = () => {
        query = input.value;
        draw();
      };
      draw();
    },
    15000,
  );
};
