import type { App } from "../app";

export interface Page {
  mount(container: HTMLElement): void | Promise<void>;
  refresh(): void | Promise<void>;
  destroy(): void;
  settingsChanged?: () => void;
}

export type PageFactory = (app: App) => Page;
