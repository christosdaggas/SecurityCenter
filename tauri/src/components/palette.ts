import { escapeHtml } from "../format";
import { icon } from "../icons";

export interface PaletteItem {
  label: string;
  hint?: string;
  icon: string;
  /** Extra words the search should match besides the label. */
  keywords?: string;
  run: () => void;
}

let open = false;

/** A small "go to or run" list, opened from the top bar or with Ctrl+K. */
export function openPalette(items: PaletteItem[]): void {
  if (open) return;
  open = true;

  const root = document.querySelector<HTMLElement>("#modal-root") ?? document.body;
  const previousFocus = document.activeElement as HTMLElement | null;
  const overlay = document.createElement("div");
  overlay.className = "modal-overlay palette-overlay";
  overlay.innerHTML = `
    <div class="palette" role="dialog" aria-modal="true" aria-label="Go to a page or run a command">
      <div class="palette-input">
        ${icon("search", 16)}
        <input type="text" placeholder="Find a page or run a command" aria-label="Search pages and commands" autocomplete="off" spellcheck="false" />
        <span class="kbd">Esc</span>
      </div>
      <div class="palette-list" role="listbox"></div>
    </div>
  `;
  root.append(overlay);

  const input = overlay.querySelector<HTMLInputElement>("input");
  const list = overlay.querySelector<HTMLElement>(".palette-list");
  let visible = items;
  let active = 0;

  const close = () => {
    if (!open) return;
    open = false;
    document.removeEventListener("keydown", onKeydown, true);
    overlay.remove();
    previousFocus?.focus?.();
  };

  const choose = (item: PaletteItem | undefined) => {
    if (!item) return;
    close();
    item.run();
  };

  const render = () => {
    if (!list) return;
    if (visible.length === 0) {
      list.innerHTML = `<div class="palette-empty">Nothing matches. Try a page name such as Ports.</div>`;
      return;
    }
    list.innerHTML = visible
      .map(
        (item, index) => `
          <button class="palette-item ${index === active ? "active" : ""} ${item.icon === "ban" ? "danger" : ""}" type="button" role="option" aria-selected="${index === active}" data-index="${index}">
            ${icon(item.icon, 16)}
            <span class="palette-label">${escapeHtml(item.label)}</span>
            ${item.hint ? `<span class="palette-hint">${escapeHtml(item.hint)}</span>` : ""}
          </button>
        `,
      )
      .join("");
    list.querySelector(".palette-item.active")?.scrollIntoView({ block: "nearest" });
  };

  const filter = () => {
    const needle = (input?.value ?? "").trim().toLowerCase();
    visible = needle
      ? items.filter((item) => `${item.label} ${item.keywords ?? ""}`.toLowerCase().includes(needle))
      : items;
    active = 0;
    render();
  };

  function onKeydown(event: KeyboardEvent): void {
    if (event.key === "Escape") {
      event.preventDefault();
      event.stopPropagation();
      close();
    } else if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      if (visible.length === 0) return;
      const step = event.key === "ArrowDown" ? 1 : -1;
      active = (active + step + visible.length) % visible.length;
      render();
    } else if (event.key === "Enter") {
      event.preventDefault();
      choose(visible[active]);
    } else if (event.key === "Tab") {
      // Focus stays in the field; the arrow keys move through the list.
      event.preventDefault();
    }
  }

  document.addEventListener("keydown", onKeydown, true);
  input?.addEventListener("input", filter);
  list?.addEventListener("click", (event) => {
    const button = (event.target as HTMLElement).closest<HTMLElement>("[data-index]");
    if (button) choose(visible[Number(button.dataset.index)]);
  });
  overlay.addEventListener("mousedown", (event) => {
    if (event.target === overlay) close();
  });

  render();
  input?.focus();
}
