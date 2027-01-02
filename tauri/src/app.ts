import { LogicalSize } from "@tauri-apps/api/dpi";
import { getCurrentWindow } from "@tauri-apps/api/window";

type ResizeDirection =
  "East" | "North" | "NorthEast" | "NorthWest" | "South" | "SouthEast" | "SouthWest" | "West";

import { api } from "./api";
import { confirmDialog, emptyState, formatError, openExternal, toast } from "./components/ui";
import { escapeAttr, escapeHtml } from "./format";
import { brandMark, icon } from "./icons";
import { openPalette } from "./components/palette";
import { createAboutPage } from "./pages/about";
import { createConnectionsPage } from "./pages/connections";
import { openDestinations } from "./pages/destinations";
import { createHelpPage } from "./pages/help";
import { createNetworkExposurePage } from "./pages/network-exposure";
import { createOverviewPage } from "./pages/overview";
import { createPortsPage } from "./pages/ports";
import type { Page, PageFactory } from "./pages/page";
import { createPreferencesPage } from "./pages/preferences";
import { createQuickActionsPage } from "./pages/quick-actions";
import { createServicesPage } from "./pages/services";
import { createSystemServicesPage } from "./pages/system-services";
import { createZonesPage } from "./pages/zones";
import { applicationsPage, eventsPage } from "./pages/history";
import { profilesPage, checkupPage } from "./pages/security";
import { openBackups } from "./pages/backups";
import { applyTheme, cachedTheme, nextTheme, themeIcon, watchSystemTheme } from "./theme";
import type { AppInfo, FirewallSnapshot, Settings, SettingsPatch, UpdateInfo } from "./types";

export const DEFAULT_SETTINGS: Settings = {
  theme: "system",
  autostartOnLogin: false,
  showTrayIcon: false,
  showConnectionsOverview: true,
  dashboardMaxApps: 6,
  enableOnlineIpLookup: true,
  windowWidth: 1386,
  windowHeight: 880,
  isMaximized: false,
};

interface Route {
  id: string;
  label: string;
  group: string;
  icon: string;
  title: string;
  subtitle: string;
  factory: PageFactory;
}

const routes: Route[] = [
  {
    id: "overview",
    label: "Overview",
    group: "Monitor",
    icon: "layout-dashboard",
    title: "Overview",
    subtitle: "This computer, live",
    factory: createOverviewPage,
  },
  {
    id: "connections",
    label: "Connections",
    group: "Monitor",
    icon: "arrow-left-right",
    title: "Connections",
    subtitle: "Every program that is talking to another computer right now",
    factory: createConnectionsPage,
  },
  {
    id: "network-exposure",
    label: "Exposure",
    group: "Monitor",
    icon: "radar",
    title: "Exposure",
    subtitle: "What other computers can reach on this one",
    factory: createNetworkExposurePage,
  },
  {
    id: "zones",
    label: "Zones",
    group: "Firewall",
    icon: "server",
    title: "Zones",
    subtitle: "How much each network you join is trusted",
    factory: createZonesPage,
  },
  {
    id: "services",
    label: "Services",
    group: "Firewall",
    icon: "layers",
    title: "Services",
    subtitle: "Named services the firewall lets through, zone by zone",
    factory: createServicesPage,
  },
  {
    id: "ports",
    label: "Ports",
    group: "Firewall",
    icon: "plug",
    title: "Ports",
    subtitle: "Your own rules for single ports and ranges",
    factory: createPortsPage,
  },
  {
    id: "system-services",
    label: "System services",
    group: "System",
    icon: "cpu",
    title: "System services",
    subtitle: "The background programs that keep this computer guarded",
    factory: createSystemServicesPage,
  },
  {
    id: "quick-actions",
    label: "Quick actions",
    group: "System",
    icon: "zap",
    title: "Quick actions",
    subtitle: "Administrative tasks in one click. Each asks for your password",
    factory: createQuickActionsPage,
  },
  {
    id: "help",
    label: "Help",
    group: "Support",
    icon: "life-buoy",
    title: "Help",
    subtitle: "How Security Center protects this computer",
    factory: createHelpPage,
  },
  {
    id: "preferences",
    label: "Preferences",
    title: "Preferences",
    group: "Support",
    icon: "settings",
    subtitle: "Appearance, startup and privacy",
    factory: createPreferencesPage,
  },
  {
    id: "about",
    label: "About",
    title: "About",
    group: "Support",
    icon: "info",
    subtitle: "Security Center version and updates",
    factory: createAboutPage,
  },
  {
    id: "applications",
    label: "Applications",
    group: "Monitor",
    icon: "box",
    title: "Applications",
    subtitle: "Traffic history and destinations by program",
    factory: applicationsPage,
  },
  {
    id: "events",
    label: "Security events",
    group: "Monitor",
    icon: "activity",
    title: "Security events",
    subtitle: "History, blocked traffic, SSH and notifications",
    factory: eventsPage,
  },
  {
    id: "profiles",
    label: "Network profiles",
    group: "Firewall",
    icon: "network",
    title: "Network profiles",
    subtitle: "NetworkManager connections and firewall zones",
    factory: profilesPage,
  },
  {
    id: "checkup",
    label: "Security checkup",
    group: "System",
    icon: "shield-check",
    title: "Security checkup",
    subtitle: "Review protection, encryption and updates",
    factory: checkupPage,
  },
];

export type NavTone = "plain" | "open" | "bad";

export interface FirewallState {
  connected: boolean;
  panicMode: boolean;
  defaultZone: string | null;
}

const EMPTY_SNAPSHOT: FirewallSnapshot = {
  connected: false,
  panicMode: false,
  error: null,
  defaultZone: null,
  zones: [],
  services: [],
  zoneServices: {},
  consolidatedPorts: [],
  blockedPortCount: 0,
  portTotals: { tcpAllowed: 0, tcpBlocked: 0, udpAllowed: 0, udpBlocked: 0 },
};

export class App {
  selectedEndpoint = "";
  selectedZone = "";
  settings: Settings = { ...DEFAULT_SETTINGS };
  info: AppInfo = {
    version: "2.0.0",
    name: "Security Center",
    developer: "Christos A. Daggas",
    website: "https://chrisdaggas.com",
    issueUrl: "https://github.com/christosdaggas/SecurityCenter/issues",
    license: "MIT + Commons Clause 1.0",
  };
  update: UpdateInfo | null = null;

  private firewall: FirewallSnapshot | null = null;
  private currentPage: Page | null = null;
  private currentRoute: Route | null = null;
  private generation = 0;
  private initialNavigation = true;

  async start(): Promise<void> {
    applyTheme(cachedTheme(), false);

    try {
      const [settings, info] = await Promise.all([api.getSettings(), api.appInfo()]);
      this.settings = settings;
      this.info = info;
    } catch (error) {
      this.renderBootError(formatError(error));
      return;
    }

    applyTheme(this.settings.theme);
    this.renderShell();
    this.updateThemeButton();
    this.bindShell();
    this.bindShortcuts();
    watchSystemTheme(() => {
      if (this.settings.theme === "system") {
        applyTheme("system");
        this.updateThemeButton();
      }
    });

    const routeId = window.location.hash.replace(/^#\/?/, "") || "overview";
    await this.navigate(routeId, false);
    this.initialNavigation = false;

    window.setTimeout(() => {
      void this.primeFirewallStatus();
    }, 350);
    window.setTimeout(() => {
      void this.checkForUpdates();
    }, 1600);
  }

  private renderBootError(message: string): void {
    const app = document.querySelector<HTMLElement>("#app");
    if (!app) return;
    app.className = "app-boot";
    app.innerHTML = emptyState({
      icon: "triangle-alert",
      title: "Security Center could not start",
      text: message,
      action: `<button class="btn btn-primary" type="button" id="reload-app">Reload application</button>`,
    });
    app.querySelector("#reload-app")?.addEventListener("click", () => window.location.reload());
  }

  private navItem(route: Route): string {
    return `
      <button class="nav-item" type="button" data-route="${route.id}" title="${escapeAttr(route.label)}" aria-current="false">
        ${icon(route.icon, 20)}
        <span class="nav-item-label">${escapeHtml(route.label)}</span>
        ${route.id === "about" ? `<span class="nav-version">${escapeHtml(this.info.version)}</span>` : `<span class="nav-count" data-nav-count="${route.id}"></span>`}
      </button>
    `;
  }

  private navMarkup(): string {
    const groups = [...new Set(routes.map((route) => route.group))].filter((group) => group !== "Support");
    return groups
      .map((group) => {
        const items = routes
          .filter((route) => route.group === group)
          .map((route) => this.navItem(route))
          .join("");
        return `<div class="nav-group" role="group" aria-label="${escapeAttr(group)}"><div class="nav-label">${escapeHtml(group)}</div>${items}</div>`;
      })
      .join("");
  }

  private renderShell(): void {
    const app = document.querySelector<HTMLElement>("#app");
    if (!app) return;

    app.className = "";
    app.innerHTML = `
      <div class="app-shell" id="app-shell">
        <aside class="sidebar" aria-label="Primary navigation">
          <div class="sidebar-brand" data-tauri-drag-region>
            ${brandMark(36)}
            <span class="brand-title" data-tauri-drag-region>Security Center</span>
          </div>
          <nav class="sidebar-nav">${this.navMarkup()}</nav>
          <div class="sidebar-footer">
            <a class="sidebar-update hidden" id="sidebar-update" href="#" aria-label="Open available update">
              ${icon("download", 15)}
              <span>Update available</span>
            </a>
            ${routes
              .filter((route) => route.group === "Support")
              .map((route) => this.navItem(route))
              .join("")}
          </div>
        </aside>

        <div class="app-main">
          <header class="topbar" id="app-topbar" data-tauri-drag-region="deep">
            <button class="icon-btn" type="button" id="sidebar-toggle" aria-label="Toggle sidebar" title="Toggle sidebar">
              ${icon("panel-left", 20)}
            </button>
            <span class="topbar-divider"></span>
            <div class="fw-control checking" id="fw-control" aria-live="polite">
              <span class="fw-part fw-state"><span id="fw-icon">${icon("shield-half")}</span><span id="fw-state-text">Checking firewall</span></span>
              <button class="fw-part fw-zone" type="button" id="fw-zone" title="Default zone. Open Zones to change it" aria-label="Default zone">
                <span id="fw-zone-text">No zone</span>${icon("chevron-down", 15)}
              </button>
              <button class="fw-part fw-reload" type="button" id="fw-reload" title="Reload firewall rules" aria-label="Reload firewall rules">
                ${icon("refresh-cw", 15)}<span>Reload rules</span>
              </button>
            </div>
            <div class="topbar-drag" data-tauri-drag-region></div>
            <button class="palette-trigger" type="button" id="palette-trigger" title="Go to a page or run a command (Ctrl+K)">
              ${icon("search", 16)}<span>Find a command</span><span class="kbd">Ctrl K</span>
            </button>
            <button class="btn btn-quiet-danger panic-button" type="button" id="panic-button" disabled>
              ${icon("ban", 15)}<span>Block all traffic</span>
            </button>
            <button class="icon-btn" type="button" id="refresh-button" aria-label="Refresh this page" title="Refresh this page (Ctrl+R)">
              ${icon("rotate-cw", 16)}
            </button>
            <button class="icon-btn" type="button" id="theme-button" aria-label="Change theme" title="Theme: System">
              ${themeIcon(this.settings.theme)}
            </button>
            <span class="topbar-divider"></span>
            <div class="window-controls" aria-label="Window controls">
              <button class="window-control" type="button" id="window-minimize" aria-label="Minimize window" title="Minimize">
                ${icon("minus", 16)}
              </button>
              <button class="window-control" type="button" id="window-maximize" aria-label="Maximize window" title="Maximize">
                ${icon("square", 13)}
              </button>
              <button class="window-control window-close" type="button" id="window-close" aria-label="Close window" title="Close">
                ${icon("x", 16)}
              </button>
            </div>
          </header>
          <main class="page-scroll" id="main-content" tabindex="-1">
            <h1 class="sr-only" id="page-title"></h1>
            <div class="page-actions" id="page-actions"></div>
            <div id="page-host"></div>
          </main>
        </div>
        <div class="resize-handle resize-north" data-resize="North"></div>
        <div class="resize-handle resize-south" data-resize="South"></div>
        <div class="resize-handle resize-east" data-resize="East"></div>
        <div class="resize-handle resize-west" data-resize="West"></div>
        <div class="resize-handle resize-north-east" data-resize="NorthEast"></div>
        <div class="resize-handle resize-north-west" data-resize="NorthWest"></div>
        <div class="resize-handle resize-south-east" data-resize="SouthEast"></div>
        <div class="resize-handle resize-south-west" data-resize="SouthWest"></div>
      </div>
      <div class="toast-region" id="toast-region" aria-live="polite" aria-atomic="false"></div>
      <div id="modal-root"></div>
    `;
  }

  private bindShell(): void {
    const shell = document.querySelector<HTMLElement>("#app-shell");
    const main = document.querySelector<HTMLElement>("#main-content");
    if (!shell || !main) return;

    const compact = window.matchMedia("(max-width: 1199px)");
    function syncSidebar() {
      const collapsed = window.localStorage.getItem("security-center-sidebar-collapsed");
      shell?.classList.toggle("sidebar-collapsed", compact.matches || collapsed === "1");
    }
    syncSidebar();
    compact.addEventListener("change", syncSidebar);
    shell.querySelectorAll<HTMLButtonElement>("[data-route]").forEach((button) => {
      button.addEventListener("click", () => {
        const id = button.dataset.route;
        if (id) void this.navigate(id);
      });
    });

    document.querySelector("#sidebar-toggle")?.addEventListener("click", () => {
      shell.classList.toggle("sidebar-collapsed");
      window.localStorage.setItem(
        "security-center-sidebar-collapsed",
        shell.classList.contains("sidebar-collapsed") ? "1" : "0",
      );
    });

    document.querySelector("#fw-reload")?.addEventListener("click", (event) => {
      void this.reloadFirewall(event.currentTarget as HTMLButtonElement);
    });

    document.querySelector("#refresh-button")?.addEventListener("click", (event) => {
      void this.refreshCurrent(event.currentTarget as HTMLButtonElement);
    });

    document.querySelector("#fw-zone")?.addEventListener("click", () => {
      void this.navigate("zones");
    });

    document.querySelector("#panic-button")?.addEventListener("click", () => {
      void this.togglePanic();
    });

    document.querySelector("#palette-trigger")?.addEventListener("click", () => {
      this.openCommandPalette();
    });

    document.querySelector("#theme-button")?.addEventListener("click", () => {
      void this.patchSettings({ theme: nextTheme(this.settings.theme) });
    });

    const windowHandle = getCurrentWindow();
    const maximizeButton = document.querySelector<HTMLButtonElement>("#window-maximize");
    const updateMaximizeButton = async () => {
      if (!maximizeButton) return;
      try {
        const maximized = await windowHandle.isMaximized();
        maximizeButton.innerHTML = icon(maximized ? "copy" : "square", 13);
        maximizeButton.title = maximized ? "Restore" : "Maximize";
        maximizeButton.setAttribute("aria-label", maximized ? "Restore window" : "Maximize window");
        maximizeButton.dataset.maximized = maximized ? "true" : "false";
      } catch {
        // Window state is decorative if the API is unavailable.
      }
    };

    document.querySelector("#window-minimize")?.addEventListener("click", () => {
      void windowHandle.minimize();
    });
    maximizeButton?.addEventListener("click", async () => {
      await windowHandle.toggleMaximize();
      await updateMaximizeButton();
    });
    document.querySelector("#window-close")?.addEventListener("click", () => {
      void windowHandle.close();
    });

    document.querySelectorAll<HTMLElement>(".resize-handle").forEach((handle) => {
      handle.addEventListener("pointerdown", (event) => {
        event.preventDefault();
        const direction = handle.dataset.resize as ResizeDirection | undefined;
        if (direction) void windowHandle.startResizeDragging(direction);
      });
    });

    window.addEventListener("resize", () => void updateMaximizeButton());
    void updateMaximizeButton();

    document.querySelector<HTMLElement>("#sidebar-update")?.addEventListener("click", (event) => {
      event.preventDefault();
      if (this.update) void openExternal(this.update.downloadUrl);
    });

    window.addEventListener("hashchange", () => {
      const id = window.location.hash.replace(/^#\/?/, "") || "overview";
      if (id !== this.currentRoute?.id) void this.navigate(id, false);
    });
  }

  private bindShortcuts(): void {
    window.addEventListener("keydown", (event) => {
      if (document.querySelector(".modal-overlay")) return;
      const mod = event.ctrlKey || event.metaKey;
      if (mod && (event.key === "r" || event.key === "R" || event.key === "F5")) {
        event.preventDefault();
        void this.refreshCurrent();
      } else if (mod && event.shiftKey && (event.key === "t" || event.key === "T")) {
        event.preventDefault();
        void this.patchSettings({
          theme:
            this.settings.theme === "system" ? "light" : this.settings.theme === "light" ? "dark" : "system",
        });
      } else if (mod && event.shiftKey && (event.key === "a" || event.key === "A")) {
        event.preventDefault();
        void this.navigate("about");
      } else if (mod && (event.key === "k" || event.key === "K")) {
        event.preventDefault();
        this.openCommandPalette();
      } else if (mod && (event.key === "," || event.key === "p" || event.key === "P")) {
        event.preventDefault();
        void this.navigate("preferences");
      } else if (mod && (event.key === "q" || event.key === "Q")) {
        event.preventDefault();
        void getCurrentWindow().close();
      } else if (mod && /^[1-9]$/.test(event.key)) {
        const route = routes[Number(event.key) - 1];
        if (route) {
          event.preventDefault();
          void this.navigate(route.id);
        }
      }
    });
  }

  private async primeFirewallStatus(): Promise<void> {
    try {
      const snapshot = await api.firewallSnapshot();
      this.setFirewallSnapshot(snapshot);
    } catch {
      // Individual pages surface their own connection errors.
    }
    void this.primeNavCounts();
  }

  /** Fills the sidebar counts once at start; pages keep them current afterwards. */
  private async primeNavCounts(): Promise<void> {
    const empty = (id: string) => document.querySelector(`[data-nav-count="${id}"]`)?.textContent === "";
    try {
      if (empty("connections")) {
        const live = await api.liveConnections();
        if (empty("connections")) this.setNavCount("connections", live.connections.length);
      }
    } catch {
      // A missing count is not worth a message.
    }
    try {
      if (empty("system-services")) {
        const services = await api.listSystemServices();
        if (empty("system-services")) {
          this.setNavCount(
            "system-services",
            services.filter((service) => service.stateKind === "failed").length,
            "bad",
          );
        }
      }
    } catch {
      // As above.
    }
    try {
      if (empty("network-exposure")) {
        const exposure = await api.networkExposure();
        if (empty("network-exposure")) {
          this.setNavCount(
            "network-exposure",
            exposure.endpoints.filter(
              (endpoint) => endpoint.isExposed && endpoint.firewallStatus.kind !== "blocked",
            ).length,
            "open",
          );
        }
      }
    } catch {
      // As above.
    }
  }

  /** Shows a number beside a sidebar entry. Zero clears it. */
  setNavCount(routeId: string, value: number, tone: NavTone = "plain"): void {
    const node = document.querySelector<HTMLElement>(`[data-nav-count="${routeId}"]`);
    if (!node) return;
    node.textContent = value > 0 ? String(value) : "";
    node.classList.toggle("open", tone === "open" && value > 0);
    node.classList.toggle("bad", tone === "bad" && value > 0);
  }

  /** Toolbar for the current page. */
  pageActions(): HTMLElement | null {
    return document.querySelector<HTMLElement>("#page-actions");
  }

  private async reloadFirewall(button: HTMLButtonElement): Promise<void> {
    if (
      !(await confirmDialog({
        title: "Reload saved rules?",
        message: "Reloading firewalld can discard temporary rules and other runtime changes.",
        confirmLabel: "Reload rules",
        destructive: true,
      }))
    )
      return;
    const iconElement = button.querySelector("svg");
    button.disabled = true;
    iconElement?.classList.add("spin");
    try {
      await api.reloadFirewall();
      toast("Firewall rules reloaded", "success");
      this.setFirewallSnapshot(await api.firewallSnapshot());
      await this.currentPage?.refresh();
    } catch (error) {
      toast(formatError(error), "error");
    } finally {
      button.disabled = false;
      iconElement?.classList.remove("spin");
    }
  }

  /** Panic mode: block every packet, or let traffic through again. */
  private async togglePanic(): Promise<void> {
    const button = document.querySelector<HTMLButtonElement>("#panic-button");
    if (!button || button.disabled) return;
    if (!this.firewall?.connected) {
      toast("The firewall is not running", "warning");
      return;
    }
    const block = !this.firewall.panicMode;
    if (block) {
      const confirmed = await confirmDialog({
        title: "Block all network traffic?",
        message: "Panic mode drops every incoming and outgoing packet.",
        detail:
          "This can interrupt active connections, including a remote SSH session to this machine. You can restore traffic at any time.",
        confirmLabel: "Block all traffic",
        destructive: true,
      });
      if (!confirmed) return;
    }
    button.disabled = true;
    try {
      await api.setPanicMode(block);
      toast(block ? "All traffic blocked" : "Traffic restored", block ? "warning" : "success");
      this.setFirewallSnapshot(await api.firewallSnapshot());
      await this.currentPage?.refresh();
    } catch (error) {
      toast(formatError(error), "error");
    } finally {
      this.renderFirewallControl();
    }
  }

  private openCommandPalette(): void {
    const pages = routes.map((route, index) => ({
      label: route.label,
      hint:
        index < 9
          ? `Ctrl ${index + 1}`
          : route.id === "preferences"
            ? "Ctrl ,"
            : route.id === "about"
              ? "Ctrl Shift A"
              : "",
      icon: route.icon,
      keywords: `${route.title} ${route.id} ${route.subtitle} ${route.id === "preferences" ? "settings options" : ""}`,
      run: () => void this.navigate(route.id),
    }));
    const reload = document.querySelector<HTMLButtonElement>("#fw-reload");
    openPalette([
      ...pages.slice(0, 9),
      {
        label: "Firewall backups",
        hint: "Compare and restore",
        keywords: "snapshot import export undo",
        icon: "database",
        run: () => openBackups(this),
      },
      {
        label: "Add a port rule",
        hint: "Open or block a port",
        icon: "plus",
        keywords: "new open allow block port",
        run: () => {
          window.sessionStorage.setItem("security-center-new-port", "1");
          if (this.currentRoute?.id === "ports") void this.navigate("ports", false);
          else void this.navigate("ports");
        },
      },
      {
        label: "Reload firewall rules",
        hint: "Read the saved rules again",
        icon: "refresh-cw",
        keywords: "refresh firewalld",
        run: () => reload && void this.reloadFirewall(reload),
      },
      {
        label: this.firewall?.panicMode ? "Restore traffic" : "Block all traffic",
        hint: "Panic mode",
        icon: "ban",
        keywords: "panic lockdown emergency",
        run: () => void this.togglePanic(),
      },
      {
        label: "Refresh this page",
        hint: "Ctrl R",
        icon: "rotate-cw",
        keywords: "reload update",
        run: () => void this.refreshCurrent(),
      },
      {
        label: "Change theme",
        hint: "Ctrl Shift T",
        icon: "sun",
        keywords: "dark light appearance",
        run: () => void this.patchSettings({ theme: nextTheme(this.settings.theme) }),
      },
      ...pages.slice(9),
      {
        label: "Destinations",
        hint: "Offline world map and traffic history",
        icon: "globe",
        keywords: "protocols countries network top remote hosts apps",
        run: () => openDestinations(),
      },
    ]);
  }

  async navigate(routeId: string, updateHash = true): Promise<void> {
    const route = routes.find((item) => item.id === routeId) ?? routes[0];
    if (!route) return;

    this.generation += 1;
    const generation = this.generation;

    this.currentPage?.destroy();
    this.currentPage = null;
    this.currentRoute = route;

    if (updateHash && window.location.hash !== `#/${route.id}`) {
      window.location.hash = `#/${route.id}`;
    } else if (!updateHash && window.location.hash !== `#/${route.id}`) {
      history.replaceState(null, "", `#/${route.id}`);
    }

    document.title = `${route.title} | Security Center`;
    const title = document.querySelector<HTMLElement>("#page-title");
    if (title) title.textContent = route.title;

    document.querySelectorAll<HTMLButtonElement>("[data-route]").forEach((button) => {
      const active = button.dataset.route === route.id;
      button.classList.toggle("active", active);
      button.setAttribute("aria-current", active ? "page" : "false");
    });

    const scroller = document.querySelector<HTMLElement>("#main-content");
    const main = document.querySelector<HTMLElement>("#page-host");
    const actions = this.pageActions();
    if (!main) return;
    main.innerHTML = "";
    if (actions) actions.innerHTML = "";
    if (scroller) scroller.scrollTop = 0;

    const page = route.factory(this);
    this.currentPage = page;

    try {
      await page.mount(main);
      if (generation !== this.generation) return;
    } catch (error) {
      if (generation !== this.generation) return;
      main.innerHTML = emptyState({
        icon: "triangle-alert",
        title: `Could not load ${route.label}`,
        text: formatError(error),
        action: `<button class="btn btn-secondary" type="button" id="page-retry">Try again</button>`,
      });
      main.querySelector("#page-retry")?.addEventListener("click", () => {
        void this.navigate(route.id, false);
      });
    }
  }

  async refreshCurrent(button?: HTMLButtonElement): Promise<void> {
    if (!this.currentPage) return;
    const iconElement = button?.querySelector<SVGElement>("svg");
    button?.classList.add("active");
    iconElement?.classList.add("spin");
    button && (button.disabled = true);
    try {
      await this.currentPage.refresh();
    } catch (error) {
      toast(formatError(error), "error");
    } finally {
      button && (button.disabled = false);
      button?.classList.remove("active");
      iconElement?.classList.remove("spin");
    }
  }

  async patchSettings(patch: SettingsPatch): Promise<boolean> {
    try {
      const updated = await api.updateSettings(patch);
      this.settings = updated;
      if (patch.theme) applyTheme(updated.theme);
      this.updateThemeButton();
      this.currentPage?.settingsChanged?.();
      return true;
    } catch (error) {
      toast(formatError(error), "error");
      return false;
    }
  }

  setSettingsLocal(settings: Settings): void {
    this.settings = settings;
    applyTheme(settings.theme);
    this.updateThemeButton();
    this.currentPage?.settingsChanged?.();
  }

  updateThemeButton(): void {
    const button = document.querySelector<HTMLButtonElement>("#theme-button");
    if (!button) return;
    button.innerHTML = themeIcon(this.settings.theme);
    const label =
      this.settings.theme === "system" ? "System" : this.settings.theme === "dark" ? "Dark" : "Light";
    button.title = `Theme: ${label} (click to change)`;
    button.setAttribute("aria-label", `Theme: ${label}. Change theme`);
  }

  setFirewallState(connected: boolean, panicMode: boolean): void {
    this.firewall = {
      ...(this.firewall ?? EMPTY_SNAPSHOT),
      connected,
      panicMode,
    };
    this.renderFirewallControl();
  }

  setFirewallSnapshot(snapshot: FirewallSnapshot): void {
    this.firewall = snapshot;
    this.renderFirewallControl();
  }

  firewallSnapshot(): FirewallSnapshot | null {
    return this.firewall;
  }

  setCheckingState(): void {
    this.firewall = null;
    this.renderFirewallControl();
  }

  private renderFirewallControl(): void {
    const control = document.querySelector<HTMLElement>("#fw-control");
    const text = document.querySelector<HTMLElement>("#fw-state-text");
    const zone = document.querySelector<HTMLElement>("#fw-zone-text");
    const panic = document.querySelector<HTMLButtonElement>("#panic-button");
    if (!control || !text) return;
    const state = this.firewall;

    control.classList.remove("ok", "danger", "checking");
    if (!state) {
      control.classList.add("checking");
      text.textContent = "Checking firewall";
    } else if (!state.connected) {
      control.classList.add("danger");
      text.textContent = "Firewall off";
    } else if (state.panicMode) {
      control.classList.add("danger");
      text.textContent = "Traffic blocked";
    } else {
      control.classList.add("ok");
      text.textContent = "Firewall active";
    }
    const shield = document.querySelector("#fw-icon");
    if (shield)
      shield.innerHTML = icon(
        !state ? "shield-half" : state.connected && !state.panicMode ? "shield-check" : "shield-alert",
        19,
      );
    if (zone) zone.textContent = state?.defaultZone ?? "No zone";

    if (panic) {
      const restoring = Boolean(state?.connected && state.panicMode);
      panic.disabled = !state?.connected;
      panic.classList.toggle("btn-primary", restoring);
      panic.classList.toggle("btn-quiet-danger", !restoring);
      panic.innerHTML = `${icon(restoring ? "check" : "ban", 15)}<span>${restoring ? "Restore traffic" : "Block all traffic"}</span>`;
      panic.title = restoring
        ? "Panic mode is on. Let traffic through again"
        : "Panic mode: drop every incoming and outgoing packet";
    }
  }

  private async checkForUpdates(): Promise<void> {
    try {
      const update = await api.checkForUpdates();
      if (!update) return;
      this.update = update;
      const banner = document.querySelector<HTMLElement>("#sidebar-update");
      if (banner) {
        banner.classList.remove("hidden");
        banner.innerHTML = `${icon("download", 15)}<span>Version ${escapeHtml(update.latestVersion)} is out</span>`;
        banner.setAttribute("title", `Open the v${update.latestVersion} release page`);
      }
    } catch {
      // Update checks are intentionally quiet.
    }
  }

  async resetWindow(): Promise<void> {
    try {
      const settings = await api.resetWindowState();
      this.settings = settings;
      const windowHandle = getCurrentWindow();
      await windowHandle.unmaximize();
      await windowHandle.setSize(new LogicalSize(1386, 880));
      await windowHandle.center();
      this.currentPage?.settingsChanged?.();
      toast("Window size reset to 1386 × 880", "success");
    } catch (error) {
      toast(formatError(error), "error");
    }
  }

  isInitialNavigation(): boolean {
    return this.initialNavigation;
  }
}
