import { invoke } from "@tauri-apps/api/core";
import { dropdown } from "./dropdown";
import { formatError, openModal, toast, loadingState, emptyState } from "./ui";
import type { Page } from "../pages/page";
import { escapeHtml } from "../format";

export const durations: Record<string, number> = {
  "5 minutes": 300,
  "15 minutes": 900,
  "30 minutes": 1800,
  "1 hour": 3600,
  "4 hours": 14400,
};
export const timestamp = (ts: number) => new Date(ts * 1000).toLocaleString();
export const errorToast = (e: unknown) => toast(formatError(e), "error", 8000);
export function picker(
  host: HTMLElement,
  label: string,
  items: string[],
  value: string,
  change: (value: string) => void,
) {
  const render = dropdown(host, label, (v) => {
    render(items, v);
    change(v);
  });
  render(items, value);
}
export function choose(title: string, description: string, items: string[]): Promise<string | null> {
  if (!items.length) {
    toast("No active zones available", "warning");
    return Promise.resolve(null);
  }
  return new Promise((resolve) => {
    const handle = openModal({
      title,
      description,
      size: "sm",
      body: `<div class="choice-stack">${items.map((v, i) => `<button class="btn" data-option="${i}">${escapeHtml(v)}</button>`).join("")}</div>`,
      onClose: () => resolve(null),
    });
    handle.body.querySelectorAll("button").forEach(
      (b, i) =>
        (b.onclick = () => {
          resolve(items[i] ?? null);
          handle.close();
        }),
    );
  });
}
export function onAction(
  host: HTMLElement,
  selector: string,
  action: (button: HTMLButtonElement) => Promise<void>,
) {
  host.querySelectorAll<HTMLButtonElement>(selector).forEach(
    (b) =>
      (b.onclick = async () => {
        b.disabled = true;
        try {
          await action(b);
        } catch (e) {
          errorToast(e);
        } finally {
          b.disabled = false;
        }
      }),
  );
}
export async function saveFile(kind: string, content: string) {
  const path = await invoke<string>("export_data", { kind, content });
  toast(`Saved to ${path}`, "success", 7500);
}
export function reportPage<T>(
  message: string,
  load: () => Promise<T>,
  render: (host: HTMLElement, data: T, refresh: () => Promise<void>) => void,
  intervalMs?: number,
): Page {
  let host: HTMLElement | null = null,
    version = 0;
  let timer: number | undefined;
  const idle = () =>
    host &&
    !document.hidden &&
    !host.contains(document.activeElement) &&
    !document.querySelector(".modal-overlay,.palette-overlay") &&
    !document.querySelector("#main-content")?.scrollTop;
  const refresh = () => update(false);
  async function update(quiet: boolean) {
    if (quiet && !idle()) return;
    const id = ++version;
    if (!host) return;
    if (!quiet) host.innerHTML = loadingState(message);
    try {
      const data = await load();
      if (host && version === id && (!quiet || idle())) render(host, data, refresh);
    } catch (e) {
      if (host && version === id && (!quiet || idle()))
        host.innerHTML = emptyState({
          icon: "triangle-alert",
          title: "Report unavailable",
          text: formatError(e),
        });
    } finally {
      if (host && version === id && intervalMs && !timer)
        timer = window.setInterval(() => void update(true), intervalMs);
    }
  }
  return {
    mount(container) {
      host = container;
      return refresh();
    },
    refresh,
    destroy() {
      window.clearInterval(timer);
      host = null;
      version++;
    },
  };
}
export interface Timer {
  zone: string;
  description: string;
  expires: number;
}
export const timers = () => invoke<Timer[]>("timers");
export function minutesLeft(t: Timer) {
  const minutes = Math.ceil((t.expires - Date.now() / 1000) / 60);
  return minutes > 0 ? `${minutes} min left` : "Expired";
}
