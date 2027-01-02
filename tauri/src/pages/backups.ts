import { invoke } from "@tauri-apps/api/core";
import type { App } from "../app";
import { openModal, confirmDialog, loadingState, formatError, toast } from "../components/ui";
import { onAction, saveFile, timestamp } from "../components/security";
import { escapeHtml as h } from "../format";
import { icon } from "../icons";

interface Rule {
  kind: string;
  value: string;
}
interface Saved {
  default: string;
  zones: Record<string, Rule[]>;
}
interface Snapshot {
  id: number;
  ts: number;
  name: string;
  data: Saved;
}
interface Backups {
  items: Snapshot[];
  current: Saved | null;
  error: string | null;
}
interface Change {
  zone: string;
  add: boolean;
  rule: Rule;
}

function compare(current: Saved, target: Saved) {
  const changes: Change[] = [];
  const missing: string[] = [];
  for (const [zone, after] of Object.entries(target.zones)) {
    const before = current.zones[zone];
    if (!Array.isArray(before)) {
      missing.push(zone);
      continue;
    }
    for (const [list, other, add] of [
      [before, after, false],
      [after, before, true],
    ] as const) {
      for (const rule of list)
        if (!other.some((r) => r.kind === rule.kind && r.value === rule.value))
          changes.push({ zone, rule, add });
    }
  }
  return { changes, missing };
}

export function openBackups(app: App) {
  const dialog = openModal({
    title: "Firewall backups",
    size: "lg",
    description:
      "Saved zone ports, services, rich rules and default zone. Runtime rules, profile bindings and policies are excluded.",
    body: loadingState(),
  });
  const body = dialog.body;
  async function load() {
    try {
      const { items, current, error } = await invoke<Backups>("snapshots");
      body.innerHTML = `<div class="report"><div class="security-toolbar">
        <input class="input" placeholder="Snapshot name" maxlength="70" aria-label="Snapshot name">
        <button class="btn btn-primary" data-save ${!current ? "disabled" : ""}>Create snapshot</button>
        <button class="btn" data-import>Import JSON</button><input type="file" accept=".json" hidden></div>
        <p class="panel-foot">${h(error ?? "Compare saved rules before restoring. The latest 20 automatic recovery copies are retained.")}</p>
        ${
          items
            .map(
              (
                s,
                i,
              ) => `<div class="grid-row backup-line"><span class="two-line"><strong>${h(s.name)}</strong><span class="line-sub">${h(timestamp(s.ts))}</span></span>
          <button class="btn btn-sm" data-compare="${i}" ${current ? "" : "disabled"}>Compare</button><button class="icon-btn" data-export="${i}" aria-label="Export snapshot">${icon("download", 17)}</button>
          <button class="icon-btn danger" data-delete="${i}" aria-label="Delete snapshot">${icon("trash-2", 17)}</button></div>`,
            )
            .join("") || '<p class="secondary">No snapshots yet.</p>'
        }
        </div>`;
      const name = body.querySelector<HTMLInputElement>(".input")!;
      const file = body.querySelector<HTMLInputElement>('[type="file"]')!;
      onAction(body, "[data-save]", async () => {
        await invoke("save_snapshot", { name: name.value.trim() || timestamp(Date.now() / 1000) });
        await load();
      });
      file.onchange = async () => {
        const f = file.files?.[0];
        if (!f) return;
        try {
          if (f.size > 2000000) throw new Error("Imports are limited to 2 MB.");
          await invoke("save_snapshot", { name: name.value.trim() || f.name, import: await f.text() });
          await load();
        } catch (e) {
          toast(formatError(e), "error");
        }
      };
      onAction(body, "[data-import]", async () => file.click());
      onAction(body, "[data-export]", (b) =>
        saveFile("firewall.json", JSON.stringify(items[Number(b.dataset.export)]!.data, null, 2)),
      );
      onAction(body, "[data-delete]", async (b) => {
        const item = items[Number(b.dataset.delete)]!;
        if (
          await confirmDialog({
            title: "Delete snapshot?",
            message: item.name,
            destructive: true,
            confirmLabel: "Delete",
          })
        ) {
          await invoke("delete_snapshot", { id: item.id });
          await load();
        }
      });
      onAction(body, "[data-compare]", async (b) => {
        if (!current) return;
        const item = items[Number(b.dataset.compare)]!;
        const { changes, missing } = compare(current, item.data);
        const changeDefault =
          current.default !== item.data.default && Object.hasOwn(current.zones, item.data.default);
        const preview = openModal({
          title: item.name,
          size: "lg",
          description:
            "Select only the changes you want. Reload separately to activate saved rules. The default zone changes immediately.",
          body: `<div class="report">${missing.length ? `<p>Unavailable zones skipped: ${h(missing.join(", "))}</p>` : ""}
          ${changeDefault ? `<label class="diff-row"><input type="checkbox" id="restore-default">Default zone: ${h(current.default)} → ${h(item.data.default)}</label>` : ""}
          ${changes.map((c, i) => `<label class="diff-row"><input type="checkbox" value="${i}" data-change><strong>${c.add ? "Add" : "Remove"} · ${h(c.zone)}</strong><span>${h(c.rule.kind)}: ${h(c.rule.value)}</span></label>`).join("") || (!changeDefault ? "No differences in shared zones." : "")}</div>`,
          footer: `<button class="btn btn-primary" data-restore disabled>Restore selected</button>`,
        });
        const restore = preview.footer!.querySelector<HTMLButtonElement>("button")!;
        preview.body.onchange = () => (restore.disabled = !preview.body.querySelector(":checked"));
        onAction(preview.footer!, "[data-restore]", async () => {
          const selected = [...preview.body.querySelectorAll<HTMLInputElement>("[data-change]:checked")].map(
            (e) => changes[Number(e.value)],
          );
          const defaultZone = preview.body.querySelector("#restore-default:checked")
            ? item.data.default
            : null;
          if (
            !(await confirmDialog({
              title: "Restore firewall settings?",
              message: `Change ${selected.length} saved rules${defaultZone ? ` and set ${defaultZone} as default` : ""}.`,
              detail:
                "Review external access first. A recovery copy will be saved. If authorization fails, earlier changes may already be saved.",
              confirmLabel: "Restore",
              destructive: true,
            }))
          )
            return;
          try {
            toast(
              await invoke<string>("restore_snapshot", {
                id: item.id,
                expected: current,
                selected,
                defaultZone,
              }),
              "success",
              8500,
            );
          } finally {
            preview.close();
            await load();
            await app.refreshCurrent();
          }
        });
      });
    } catch (e) {
      body.textContent = formatError(e);
    }
  }
  void load();
}
