import { api } from "../api";
import { confirmDialog, formatError, setButtonBusy, toast } from "../components/ui";
import { displayProcessName } from "../format";
import { choose } from "../components/security";

/** Asks, then adds a reject rule for the port. Resolves true when the rule was added. */
export async function blockPortWithConfirm(
  button: HTMLButtonElement,
  port: number,
  protocol: string,
  zones: string[],
): Promise<boolean> {
  const zone =
    zones.length === 1
      ? zones[0]
      : await choose(
          "Choose a zone",
          "Block this port in one active zone. Other zones will keep their current rules.",
          zones,
        );
  if (!zone) return false;
  const confirmed = await confirmDialog({
    title: `Block port ${port}/${protocol}?`,
    message: `Add a reject rule to ${zone}. Other zones are unchanged.`,
    detail: "This applies immediately and permanently. Make sure it does not interrupt a service you need.",
    confirmLabel: "Block port",
    destructive: true,
  });
  if (!confirmed) return false;
  setButtonBusy(button, true, "Blocking…");
  try {
    const result = await api.blockPort(port, protocol, zone);
    toast(result.message, "success");
    return true;
  } catch (error) {
    toast(formatError(error), "error");
    setButtonBusy(button, false);
    return false;
  }
}

/** Asks, then stops the systemd unit named after the process. */
export async function stopServiceWithConfirm(button: HTMLButtonElement, process: string): Promise<boolean> {
  const unit = `${process}.service`;
  const confirmed = await confirmDialog({
    title: `Stop ${displayProcessName(process)}?`,
    message: `This stops the systemd unit '${unit}'.`,
    detail: "The service will no longer listen on this port until it is started again.",
    confirmLabel: "Stop service",
    destructive: true,
  });
  if (!confirmed) return false;
  setButtonBusy(button, true, "Stopping…");
  try {
    const result = await api.stopSystemUnit(unit);
    toast(result.message, "success");
    return true;
  } catch (error) {
    toast(formatError(error), "error");
    setButtonBusy(button, false);
    return false;
  }
}
