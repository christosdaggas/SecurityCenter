import { invoke } from "@tauri-apps/api/core";

import type {
  ActionResult,
  AddPortRequest,
  AppInfo,
  DeletePortRequest,
  EditPortRequest,
  FirewallSnapshot,
  IpDetails,
  LiveConnections,
  MessageResult,
  NetworkCounters,
  NetworkExposure,
  PortBatchResult,
  QuickAction,
  ServiceToggleResult,
  Settings,
  SettingsPatch,
  SystemService,
  UpdateInfo,
  WorldMap,
} from "./types";

export const api = {
  getSettings: () => invoke<Settings>("get_settings"),
  updateSettings: (patch: SettingsPatch) => invoke<Settings>("update_settings", { patch }),
  saveWindowState: (width: number, height: number, maximized: boolean) =>
    invoke<void>("save_window_state", { width, height, maximized }),
  resetWindowState: () => invoke<Settings>("reset_window_state"),

  appInfo: () => invoke<AppInfo>("app_info"),
  checkForUpdates: () => invoke<UpdateInfo | null>("check_for_updates"),
  lookupIp: (ip: string) => invoke<IpDetails>("lookup_ip", { ip }),
  worldMap: () => invoke<WorldMap>("world_map"),

  firewallSnapshot: () => invoke<FirewallSnapshot>("firewall_snapshot"),
  reloadFirewall: () => invoke<string>("reload_firewall"),
  setPanicMode: (enabled: boolean) => invoke<string>("set_panic_mode", { enabled }),
  setDefaultZone: (zone: string) => invoke<string>("set_default_zone", { zone }),
  addPortRules: (request: AddPortRequest) => invoke<PortBatchResult>("add_port_rules", { request }),
  editPortRule: (request: EditPortRequest) => invoke<PortBatchResult>("edit_port_rule", { request }),
  deletePortRule: (request: DeletePortRequest) => invoke<string>("delete_port_rule", { request }),
  setZoneService: (zone: string, service: string, enabled: boolean, timeout = 0) =>
    invoke<ServiceToggleResult>("set_zone_service", { zone, service, enabled, timeout }),

  liveConnections: () => invoke<LiveConnections>("live_connections"),
  networkExposure: () => invoke<NetworkExposure>("network_exposure"),
  networkCounters: () => invoke<NetworkCounters>("network_counters"),
  blockPort: (port: number, protocol: string, zone: string) =>
    invoke<MessageResult>("block_port", { port, protocol, zone }),
  stopSystemUnit: (unit: string) => invoke<MessageResult>("stop_system_unit", { unit }),

  listSystemServices: () => invoke<SystemService[]>("list_system_services"),
  systemServiceAction: (unit: string, action: string) =>
    invoke<string>("system_service_action", { unit, action }),
  quickActions: () => invoke<QuickAction[]>("quick_actions"),
  executeQuickAction: (actionId: string) => invoke<ActionResult>("execute_quick_action", { actionId }),
};
