import { openUrl } from "@tauri-apps/plugin-opener";

import { escapeAttr, escapeHtml } from "../format";
import { icon } from "../icons";

export type ToastKind = "info" | "success" | "warning" | "error";

function toastRegion(): HTMLElement {
  let region = document.querySelector<HTMLElement>("#toast-region");
  if (!region) {
    region = document.createElement("div");
    region.id = "toast-region";
    region.className = "toast-region";
    region.setAttribute("aria-live", "polite");
    region.setAttribute("aria-atomic", "false");
    document.body.append(region);
  }
  return region;
}

export function toast(message: string, kind: ToastKind = "info", timeout = 4800): void {
  const region = toastRegion();
  const node = document.createElement("div");
  node.className = `toast ${kind}`;
  node.setAttribute("role", kind === "error" ? "alert" : "status");

  const iconName =
    kind === "success"
      ? "circle-check"
      : kind === "error"
        ? "circle-x"
        : kind === "warning"
          ? "triangle-alert"
          : "info";

  node.innerHTML = `
    <span class="toast-icon">${icon(iconName, 18)}</span>
    <span class="toast-message">${escapeHtml(message)}</span>
    <button class="toast-close" type="button" aria-label="Dismiss notification">${icon("x", 14)}</button>
  `;

  const remove = () => {
    if (node.classList.contains("leaving")) return;
    node.classList.add("leaving");
    window.setTimeout(() => node.remove(), 200);
  };

  node.querySelector(".toast-close")?.addEventListener("click", remove);
  region.append(node);

  if (timeout > 0) {
    window.setTimeout(remove, timeout);
  }
}

export interface ModalOptions {
  title: string;
  description?: string;
  body: string | HTMLElement;
  footer?: string | HTMLElement;
  size?: "sm" | "md" | "lg" | "xl";
  closeOnBackdrop?: boolean;
  onMount?: (handle: ModalHandle) => void;
  onClose?: () => void;
}

export interface ModalHandle {
  overlay: HTMLElement;
  panel: HTMLElement;
  body: HTMLElement;
  footer: HTMLElement | null;
  close: () => void;
}

const modalStack: ModalHandle[] = [];

export function openModal(options: ModalOptions): ModalHandle {
  const root = document.querySelector<HTMLElement>("#modal-root") ?? document.body;
  const previousFocus = document.activeElement as HTMLElement | null;

  const overlay = document.createElement("div");
  overlay.className = "modal-overlay";

  const panel = document.createElement("div");
  panel.className = `modal ${options.size === "sm" ? "modal-sm" : options.size === "lg" ? "modal-lg" : options.size === "xl" ? "modal-xl" : ""}`;
  panel.setAttribute("role", "dialog");
  panel.setAttribute("aria-modal", "true");
  panel.setAttribute("aria-label", options.title);

  const header = document.createElement("header");
  header.className = "modal-header";
  header.innerHTML = `
    <div>
      <h2 class="modal-title">${escapeHtml(options.title)}</h2>
      ${options.description ? `<p class="modal-description">${escapeHtml(options.description)}</p>` : ""}
    </div>
    <button class="icon-btn modal-close" type="button" aria-label="Close dialog">${icon("x", 18)}</button>
  `;

  const body = document.createElement("div");
  body.className = "modal-body";
  if (typeof options.body === "string") {
    body.innerHTML = options.body;
  } else {
    body.append(options.body);
  }

  let footer: HTMLElement | null = null;
  if (options.footer) {
    footer = document.createElement("footer");
    footer.className = "modal-footer";
    if (typeof options.footer === "string") {
      footer.innerHTML = options.footer;
    } else {
      footer.append(options.footer);
    }
  }

  panel.append(header, body);
  if (footer) panel.append(footer);
  overlay.append(panel);
  root.append(overlay);

  let closed = false;
  const close = () => {
    if (closed) return;
    closed = true;
    overlay.classList.add("closing");
    const index = modalStack.indexOf(handle);
    if (index >= 0) modalStack.splice(index, 1);
    window.setTimeout(() => {
      overlay.remove();
      previousFocus?.focus?.();
      options.onClose?.();
    }, 150);
  };

  const handle: ModalHandle = { overlay, panel, body, footer, close };
  modalStack.push(handle);

  header.querySelector(".modal-close")?.addEventListener("click", close);

  overlay.addEventListener("mousedown", (event) => {
    if (event.target === overlay && options.closeOnBackdrop !== false) {
      close();
    }
  });

  const onKeydown = (event: KeyboardEvent) => {
    if (modalStack[modalStack.length - 1] !== handle) return;
    if (event.key === "Escape") {
      event.preventDefault();
      close();
      return;
    }
    if (event.key !== "Tab") return;
    const focusable = panel.querySelectorAll<HTMLElement>(
      'a[href], button:not(:disabled), input:not(:disabled), select:not(:disabled), textarea:not(:disabled), [tabindex]:not([tabindex="-1"])',
    );
    if (focusable.length === 0) return;
    const first = focusable[0];
    const last = focusable[focusable.length - 1];
    if (!first || !last) return;
    if (event.shiftKey && document.activeElement === first) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && document.activeElement === last) {
      event.preventDefault();
      first.focus();
    }
  };

  document.addEventListener("keydown", onKeydown);
  const observer = new MutationObserver(() => {
    if (!overlay.isConnected) {
      document.removeEventListener("keydown", onKeydown);
      observer.disconnect();
    }
  });
  observer.observe(root, { childList: true });

  options.onMount?.(handle);

  window.requestAnimationFrame(() => {
    const autoFocus = panel.querySelector<HTMLElement>("[data-autofocus]");
    const first = panel.querySelector<HTMLElement>(
      "button:not(.modal-close):not(:disabled), input:not(:disabled), select:not(:disabled), textarea:not(:disabled)",
    );
    (autoFocus ?? first ?? panel).focus?.();
  });

  return handle;
}

export interface ConfirmOptions {
  title: string;
  message: string;
  confirmLabel?: string;
  cancelLabel?: string;
  destructive?: boolean;
  detail?: string;
}

export function confirmDialog(options: ConfirmOptions): Promise<boolean> {
  return new Promise((resolve) => {
    let settled = false;
    const settle = (value: boolean) => {
      if (settled) return;
      settled = true;
      resolve(value);
    };

    const footer = document.createElement("div");
    footer.className = "modal-footer";
    footer.innerHTML = `
      <button class="btn btn-secondary" type="button" data-cancel>${escapeHtml(options.cancelLabel ?? "Cancel")}</button>
      <button class="btn ${options.destructive ? "btn-danger" : "btn-primary"}" type="button" data-confirm>
        ${escapeHtml(options.confirmLabel ?? "Confirm")}
      </button>
    `;

    const handle = openModal({
      title: options.title,
      size: "sm",
      closeOnBackdrop: false,
      body: `
        <div class="confirmation">
          <p>${escapeHtml(options.message)}</p>
          ${options.detail ? `<p class="secondary">${escapeHtml(options.detail)}</p>` : ""}
        </div>
      `,
      footer,
      onClose: () => settle(false),
    });

    handle.panel
      .querySelector(".modal-title")
      ?.insertAdjacentHTML("afterbegin", icon(options.destructive ? "triangle-alert" : "info", 27));
    handle.panel.classList.toggle("destructive", !!options.destructive);
    footer.querySelector("[data-cancel]")?.addEventListener("click", () => {
      settle(false);
      handle.close();
    });
    footer.querySelector("[data-confirm]")?.addEventListener("click", () => {
      settle(true);
      handle.close();
    });
  });
}

export function emptyState(options: { icon: string; title: string; text: string; action?: string }): string {
  return `
    <div class="empty-state">
      <span class="empty-icon">${icon(options.icon, 22)}</span>
      <div class="empty-title">${escapeHtml(options.title)}</div>
      <p class="empty-text">${escapeHtml(options.text)}</p>
      ${options.action ?? ""}
    </div>
  `;
}

export function loadingState(text = "Loading…"): string {
  return `<div class="loading-row"><span class="spinner"></span><span>${escapeHtml(text)}</span></div>`;
}

export function skeletonLines(count = 3): string {
  return `<div class="stack-sm">${Array.from({ length: count }, (_, index) => `<div class="skeleton skeleton-line" style="width:${Math.max(40, 100 - index * 13)}%"></div>`).join("")}</div>`;
}

export function switchMarkup(id: string, checked: boolean, label: string, small = false): string {
  return `<button type="button" class="switch ${small ? "switch-sm" : ""}" id="${escapeAttr(id)}" role="switch" aria-checked="${checked}" aria-label="${escapeAttr(label)}"></button>`;
}

export function setSwitch(element: HTMLElement | null, checked: boolean): void {
  element?.setAttribute("aria-checked", String(checked));
}

export function bindSwitch(
  element: HTMLElement | null,
  handler: (next: boolean) => void | Promise<void>,
): void {
  element?.addEventListener("click", () => {
    if ((element as HTMLButtonElement).disabled) return;
    const next = element.getAttribute("aria-checked") !== "true";
    void handler(next);
  });
}

export function setButtonBusy(button: HTMLButtonElement, busy: boolean, busyLabel = "Working…"): void {
  if (busy) {
    if (!button.dataset.originalHtml) {
      button.dataset.originalHtml = button.innerHTML;
    }
    button.disabled = true;
    button.innerHTML = `<span class="spinner"></span><span>${escapeHtml(busyLabel)}</span>`;
  } else {
    button.disabled = false;
    if (button.dataset.originalHtml) {
      button.innerHTML = button.dataset.originalHtml;
      delete button.dataset.originalHtml;
    }
  }
}

export async function openExternal(url: string): Promise<void> {
  try {
    await openUrl(url);
  } catch (error) {
    toast(`Could not open the link: ${String(error)}`, "error");
  }
}

export function badge(
  text: string,
  kind: "default" | "accent" | "success" | "warning" | "danger" | "purple" | "outline" = "default",
  iconName?: string,
): string {
  const iconMarkup = iconName ? icon(iconName, 12) : "";
  return `<span class="badge ${kind === "default" ? "" : `badge-${kind}`}">${iconMarkup}${escapeHtml(text)}</span>`;
}

export function bindActionButtons(
  root: HTMLElement,
  selector: string,
  handler: (element: HTMLButtonElement) => void | Promise<void>,
): void {
  root.querySelectorAll<HTMLButtonElement>(selector).forEach((button) => {
    button.addEventListener("click", () => void handler(button));
  });
}

export function formatError(error: unknown): string {
  if (typeof error === "string") return error;
  if (error instanceof Error) return error.message;
  return String(error);
}
