import "./styles/tokens.css";
import "./styles/base.css";
import "./styles/layout.css";
import "./styles/components.css";
import "./styles/pages.css";
import "./styles/security.css";

import { App } from "./app";
import { applyTheme, cachedTheme } from "./theme";

applyTheme(cachedTheme(), false);

const app = new App();
void app.start().catch((error) => {
  const host = document.querySelector<HTMLElement>("#app");
  if (host) {
    host.className = "app-boot";
    host.innerHTML = `<p>Security Center failed to start: ${String(error)}</p>`;
  }
});
