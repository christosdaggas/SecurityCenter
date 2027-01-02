import { getCurrentWebviewWindow } from "@tauri-apps/api/webviewWindow";
import { getCurrentWindow } from "@tauri-apps/api/window";

import { icon } from "./icons";

export type ThemeMode = "system" | "light" | "dark";

const darkQuery = window.matchMedia("(prefers-color-scheme: dark)");
let mode: ThemeMode = "system";

export function resolveTheme(value: ThemeMode): "light" | "dark" {
  if (value === "system") return darkQuery.matches ? "dark" : "light";
  return value;
}

export function currentThemeMode(): ThemeMode {
  return mode;
}

export function applyTheme(value: ThemeMode, persist = true): void {
  mode = value;
  const effective = resolveTheme(value);
  document.documentElement.dataset.theme = effective;
  document.documentElement.dataset.themeMode = value;
  if (persist) {
    try {
      localStorage.setItem("security-center-theme", value);
    } catch {
      // localStorage can be unavailable in hardened webviews; the backend
      // still remembers the preference.
    }
  }
  void getCurrentWindow()
    .setTheme(value === "system" ? null : value)
    .catch(() => {
      // Native title-bar theming is best-effort; CSS is authoritative.
    });
  // Keep the native window/webview backdrop in step with the page so no light
  // edge shows through behind the rounded app surface in dark mode.
  void getCurrentWebviewWindow()
    .setBackgroundColor(effective === "dark" ? "#0d0e10" : "#eef2fa")
    .catch(() => {
      // Older runtimes may not expose this; the CSS background still paints.
    });
}

export function themeIcon(value: ThemeMode): string {
  return icon(resolveTheme(value) === "dark" ? "sun" : "moon", 18);
}

export function nextTheme(value: ThemeMode): ThemeMode {
  return resolveTheme(value) === "dark" ? "light" : "dark";
}

export function cachedTheme(): ThemeMode {
  try {
    const value = localStorage.getItem("security-center-theme");
    if (value === "light" || value === "dark" || value === "system") return value;
  } catch {
    // Ignore unavailable localStorage.
  }
  return "system";
}

export function watchSystemTheme(callback: (theme: "light" | "dark") => void): () => void {
  const listener = () => {
    if (mode === "system") {
      callback(resolveTheme("system"));
    }
  };
  darkQuery.addEventListener("change", listener);
  return () => darkQuery.removeEventListener("change", listener);
}
