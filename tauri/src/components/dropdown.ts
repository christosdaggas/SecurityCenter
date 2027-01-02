import { icon } from "../icons";

/** Custom listbox keeps WebKitGTK's native GTK menu theme out of the webview. */
export function dropdown(host: HTMLElement, label: string, change: (value: string) => void, prefix = "") {
  const trigger = document.createElement("button");
  trigger.className = "select";
  trigger.type = "button";
  trigger.setAttribute("aria-haspopup", "listbox");
  trigger.setAttribute("aria-expanded", "false");
  const list = document.createElement("div");
  list.id = `${host.id}-options`;
  list.className = "options";
  list.setAttribute("role", "listbox");
  list.setAttribute("aria-label", label);
  trigger.setAttribute("aria-controls", list.id);
  host.replaceChildren(trigger, list);
  let selected = "";
  let signature = "";

  function close() {
    list.hidden = true;
    trigger.setAttribute("aria-expanded", "false");
  }
  function open() {
    list.hidden = false;
    const box = trigger.getBoundingClientRect();
    list.classList.toggle(
      "above",
      box.bottom + list.offsetHeight + 12 > window.innerHeight && box.top > window.innerHeight - box.bottom,
    );
    trigger.setAttribute("aria-expanded", "true");
    (
      list.querySelector<HTMLElement>('[aria-selected="true"]') ??
      (list.firstElementChild as HTMLElement | null)
    )?.focus();
  }
  close();
  host.addEventListener("mousedown", (event) => event.preventDefault());
  trigger.onclick = () => (list.hidden ? open() : close());
  host.addEventListener("focusout", (event) => {
    if (!host.contains(event.relatedTarget as Node | null)) close();
  });
  host.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && !list.hidden) {
      event.preventDefault();
      close();
      trigger.focus();
      return;
    }
    if (!["ArrowDown", "ArrowUp", "Home", "End"].includes(event.key)) return;
    event.preventDefault();
    if (list.hidden) open();
    const buttons = [...list.querySelectorAll("button")];
    const index = buttons.findIndex((button) => button === document.activeElement);
    const next =
      event.key === "Home"
        ? 0
        : event.key === "End"
          ? buttons.length - 1
          : index + (event.key === "ArrowDown" ? 1 : -1);
    buttons.at(next % buttons.length)?.focus();
  });
  return (items: string[], value: string, emptyLabel = "") => {
    const key = JSON.stringify([items, value, emptyLabel]);
    if (signature === key) return;
    signature = key;
    selected = value;
    close();
    trigger.disabled = !items.length;
    const title = prefix + (value || emptyLabel);
    trigger.setAttribute("aria-label", `${label}: ${title}`);
    trigger.innerHTML = `<span class="truncate"></span>${icon("chevron-down", 16)}`;
    trigger.firstElementChild!.textContent = title;
    list.replaceChildren(
      ...items.map((item) => {
        const option = document.createElement("button");
        option.type = "button";
        option.tabIndex = -1;
        option.setAttribute("role", "option");
        option.setAttribute("aria-selected", String(item === selected));
        option.textContent = item || emptyLabel;
        if (item === selected) option.insertAdjacentHTML("beforeend", icon("check", 16));
        option.onclick = () => {
          close();
          trigger.focus();
          if (item !== selected) change(item);
        };
        return option;
      }),
    );
  };
}
