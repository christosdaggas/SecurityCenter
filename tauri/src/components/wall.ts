import { icon } from "../icons";
import { escapeAttr } from "../format";
import type { ListeningEndpoint } from "../types";

/**
 * The wall: one brick per listening port.
 *   open   network listener, allowed or unknown firewall verdict
 *   held   network listener with a blocked verdict
 *   local  only answers programs on this computer
 */
export type BrickKind = "open" | "held" | "local";

export interface WallCounts {
  open: number;
  held: number;
  local: number;
  total: number;
}

export function brickKind(endpoint: ListeningEndpoint): BrickKind {
  if (!endpoint.isExposed) return "local";
  return endpoint.firewallStatus.kind === "blocked" ? "held" : "open";
}

export function kindLabel(kind: BrickKind): string {
  return kind === "open" ? "Allowed" : kind === "held" ? "Blocked" : "Local only";
}

export function sortEndpoints(endpoints: ListeningEndpoint[]): ListeningEndpoint[] {
  return [...endpoints].sort(
    (a, b) =>
      a.port - b.port || a.protocol.localeCompare(b.protocol) || a.localAddr.localeCompare(b.localAddr),
  );
}

export function wallCounts(endpoints: ListeningEndpoint[]): WallCounts {
  const counts: WallCounts = { open: 0, held: 0, local: 0, total: endpoints.length };
  for (const endpoint of endpoints) counts[brickKind(endpoint)] += 1;
  return counts;
}

export function endpointKey(endpoint: ListeningEndpoint): string {
  return `${endpoint.port}/${endpoint.protocol}/${endpoint.localAddr}/${endpoint.inode}`;
}

export function grouped(endpoints: ListeningEndpoint[]) {
  const groups = new Map<string, ListeningEndpoint[]>();
  for (const endpoint of sortEndpoints(endpoints)) {
    const key = JSON.stringify([
      endpoint.port,
      endpoint.protocol,
      endpoint.processName,
      brickKind(endpoint),
      endpoint.firewallStatus.kind,
    ]);
    const group = groups.get(key);
    if (group) group.push(endpoint);
    else groups.set(key, [endpoint]);
  }
  return [...groups.values()];
}

export interface WallHandle {
  update(endpoints: ListeningEndpoint[], selected?: ListeningEndpoint | null): void;
  destroy(): void;
}

export function mountWall(
  host: HTMLElement,
  onSelect: (endpoint: ListeningEndpoint) => void,
  limitPerGroup = Infinity,
): WallHandle {
  let bricks: ListeningEndpoint[] = [];
  let previous = "";
  const kinds: BrickKind[] = ["open", "held", "local"];
  const icons = { open: "globe", held: "shield-check", local: "lock" };
  function render(selected?: ListeningEndpoint | null) {
    const groups = kinds.map((kind) => {
      let total = 0;
      let firstHidden = -1;
      const tiles: string[] = [];
      bricks.forEach((endpoint, index) => {
        if (brickKind(endpoint) !== kind) return;
        total++;
        if (total > limitPerGroup) {
          if (firstHidden === -1) firstHidden = index;
          return;
        }
        const name = endpoint.serviceName ?? endpoint.processName ?? "unknown program";
        const uncertain = endpoint.isExposed && endpoint.firewallStatus.kind === "unknown";
        const title = `${endpoint.localAddr}:${endpoint.port} ${endpoint.protocol}, ${name}: ${uncertain ? "Unverified" : kindLabel(kind)}`;
        const active = selected && endpointKey(endpoint) === endpointKey(selected);
        tiles.push(
          `<button type="button" class="brick ${uncertain ? "uncertain" : ""}" aria-pressed="${!!active}" data-brick="${index}" title="${escapeAttr(title)}">${endpoint.port}</button>`,
        );
      });
      if (firstHidden !== -1) {
        // Open Exposure at the first omitted socket, including for the Local only tab.
        const remaining = total - tiles.length;
        const label = `${kindLabel(kind)}: ${remaining} more. View all in Exposure`;
        tiles.push(
          `<button type="button" class="brick wall-more" data-brick="${firstHidden}" aria-label="${label}" title="${label}">+${remaining}</button>`,
        );
      }
      const label =
        kind === "open" && bricks.some((e) => e.isExposed && e.firewallStatus.kind === "unknown")
          ? "Review"
          : kindLabel(kind);
      return `<div class="wall-group ${kind}"><div class="wall-label">${icon(icons[kind], 17)}${label} <span>${total}</span></div>
        <div class="wall-tiles">${tiles.join("") || "—"}</div></div>`;
    });
    const markup = groups.join("");
    if (previous !== markup) {
      host.innerHTML = markup;
      previous = markup;
    }
  }
  const onClick = (event: MouseEvent) => {
    const brick = (event.target as HTMLElement).closest<HTMLElement>("[data-brick]");
    const endpoint = brick ? bricks[Number(brick.dataset.brick)] : undefined;
    if (endpoint) onSelect(endpoint);
  };

  host.classList.add("wall");
  host.addEventListener("click", onClick);

  return {
    update(endpoints, selected) {
      bricks = sortEndpoints(endpoints);
      render(selected);
    },
    destroy() {
      host.removeEventListener("click", onClick);
    },
  };
}
