export interface Settings {
  theme: "system" | "light" | "dark";
  autostartOnLogin: boolean;
  showTrayIcon: boolean;
  showConnectionsOverview: boolean;
  dashboardMaxApps: number;
  enableOnlineIpLookup: boolean;
  windowWidth: number;
  windowHeight: number;
  isMaximized: boolean;
}

export interface SettingsPatch {
  theme?: Settings["theme"];
  autostartOnLogin?: boolean;
  showTrayIcon?: boolean;
  showConnectionsOverview?: boolean;
  dashboardMaxApps?: number;
  enableOnlineIpLookup?: boolean;
}

export interface AppInfo {
  version: string;
  name: string;
  developer: string;
  website: string;
  issueUrl: string;
  license: string;
}

export interface UpdateInfo {
  latestVersion: string;
  downloadUrl: string;
  releaseName: string;
}

export interface Zone {
  name: string;
  description: string;
  purpose: string;
  target: string;
  isActive: boolean;
  isDefault: boolean;
  services: string[];
  ports: string[];
  interfaces: string[];
  sources: string[];
  richRules: string[];
  masquerade: boolean;
  forward: boolean;
}

export interface ServicePort {
  port: string;
  protocol: string;
}

export interface FirewallService {
  name: string;
  description: string;
  humanDescription: string;
  ports: ServicePort[];
  portsSummary: string;
  riskLevel: "low" | "medium" | "high";
}

export interface ConsolidatedPort {
  number: number;
  endNumber: number | null;
  name: string | null;
  protocols: string[];
  zones: string[];
  action: string;
  isPermanent: boolean;
  rawRules: string[];
  portSpec: string;
  isRange: boolean;
  isBlocked: boolean;
  protocolDisplay: string;
  displayTitle: string;
  wellKnownService: string | null;
}

export interface PortTotals {
  tcpAllowed: number;
  tcpBlocked: number;
  udpAllowed: number;
  udpBlocked: number;
}

export interface FirewallSnapshot {
  connected: boolean;
  panicMode: boolean;
  error: string | null;
  defaultZone: string | null;
  zones: Zone[];
  services: FirewallService[];
  zoneServices: Record<string, string[]>;
  consolidatedPorts: ConsolidatedPort[];
  blockedPortCount: number;
  portTotals: PortTotals;
}

export interface TargetFailure {
  zone: string;
  protocol: string;
  error: string;
}

export interface PortBatchResult {
  applied: number;
  total: number;
  permanentFailed: number;
  failed: TargetFailure[];
  message: string;
  success: boolean;
}

export interface ServiceToggleResult {
  message: string;
  permanentFailed: boolean;
  success: boolean;
}

export interface Connection {
  exe?: string;
  process: string;
  pid: number | null;
  protocol: string;
  remoteAddr: string;
  remotePort: number;
  inode: number;
  bytesIn: number;
  bytesOut: number;
  country: string | null;
  countryIso: string | null;
}

export interface LiveConnections {
  connections: Connection[];
  listeningCount: number;
  listeningScanOk: boolean;
  updatedAt: string;
}

export interface FirewallStatus {
  kind: "allowed" | "blocked" | "unknown";
  label: string;
  zone: string | null;
}

export interface ListeningEndpoint {
  access?: { zone: string; interfaces: string[]; verdict: string; reason: string }[];
  localAddr: string;
  port: number;
  protocol: string;
  inode: number;
  pid: number | null;
  processName: string | null;
  cmdline: string | null;
  firewallStatus: FirewallStatus;
  isExposed: boolean;
  warning: string | null;
  displayName: string;
  serviceName: string | null;
}

export interface Talker {
  addr: string;
  bytesIn: number;
  bytesOut: number;
  total: number;
}

export interface NetworkExposure {
  endpoints: ListeningEndpoint[];
  connections: Connection[];
  talkers: Talker[] | null;
  total: number;
  exposed: number;
  blocked: number;
  updatedAt: string;
}

export interface SystemService {
  name: string;
  displayName: string;
  description: string;
  state: string;
  stateKind: "running" | "stopped" | "failed" | "unknown";
  isEnabled: boolean;
  unitPath: string;
  mainPid: number;
  memoryCurrent: number | null;
  memoryDisplay: string | null;
}

export interface QuickAction {
  id: string;
  title: string;
  description: string;
  icon: string;
  destructive: boolean;
  category: "firewall" | "network" | "services";
}

export interface ActionResult {
  success: boolean;
  message: string;
}

export interface MessageResult {
  message: string;
}

export interface InterfaceCounters {
  name: string;
  rxBytes: number;
  txBytes: number;
}

export interface NetworkCounters {
  interfaces: InterfaceCounters[];
}

export interface MapRing {
  points: [number, number][];
}

export interface MapCountry {
  iso: string;
  name: string;
  rings: MapRing[];
}

export interface WorldMap {
  width: number;
  height: number;
  countries: MapCountry[];
}

export interface IpDetails {
  source: string;
  country: string | null;
  region: string | null;
  city: string | null;
  latitude: number | null;
  longitude: number | null;
  timezone: string | null;
  isp: string | null;
  org: string | null;
  asn: string | null;
  asnOrg: string | null;
  reverseHostname: string | null;
  isProxy: boolean | null;
  isHosting: boolean | null;
  isMobile: boolean | null;
  flagEmoji: string | null;
}

export interface PortRuleTarget {
  zone: string;
  protocol: string;
}

export interface AddPortRequest {
  timeout?: number;
  zones: string[];
  portSpec: string;
  protocols: string[];
  action: "allow" | "block";
  permanent: boolean;
  name: string | null;
}

export interface PortRuleRef {
  portSpec: string;
  zones: string[];
  protocols: string[];
  rawRules: string[];
  isBlocked: boolean;
}

export interface EditPortRequest {
  original: PortRuleRef;
  newZones: string[];
  newProtocols: string[];
  action: "allow" | "block";
  permanent: boolean;
  name: string | null;
}

export interface DeletePortRequest {
  portSpec: string;
  zones: string[];
  protocols: string[];
  rawRules: string[];
  isBlocked: boolean;
}
