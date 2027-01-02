import { escapeHtml, formatRate } from "../format";
import type { MapRing, WorldMap } from "../types";

let gradientCounter = 0;

function pathFromValues(values: number[], width: number, height: number): string {
  if (values.length === 0) return "";
  const max = Math.max(1, ...values);
  const step = values.length > 1 ? width / (values.length - 1) : width;
  return values
    .map((value, index) => {
      const x = index * step;
      const y = height - (Math.max(0, value) / max) * (height - 3) - 1.5;
      return `${index === 0 ? "M" : "L"}${x.toFixed(2)} ${y.toFixed(2)}`;
    })
    .join(" ");
}

export function sparklineSvg(values: number[], width = 200, height = 28): string {
  const id = `spark-${++gradientCounter}`;
  const data = values.length > 1 ? values : [0, 0];
  const line = pathFromValues(data, width, height);
  const area = `${line} L${width} ${height} L0 ${height} Z`;

  return `
    <svg viewBox="0 0 ${width} ${height}" preserveAspectRatio="none" aria-hidden="true">
      <defs>
        <linearGradient id="${id}" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="var(--chart-inbound)" stop-opacity="0.24"/>
          <stop offset="100%" stop-color="var(--chart-inbound)" stop-opacity="0"/>
        </linearGradient>
      </defs>
      <path d="${area}" fill="url(#${id})"/>
      <path d="${line}" fill="none" stroke="var(--chart-inbound)" stroke-width="1.5" vector-effect="non-scaling-stroke" stroke-linecap="round" stroke-linejoin="round"/>
    </svg>
  `;
}

/** Samples in KiB/s. Both directions share a zero baseline and a single scale. */
export function areaChartSvg(inbound: number[], outbound: number[]): string {
  const peak = Math.max(3, ...inbound, ...outbound);
  const unit = peak >= 3072 ? 1024 : 1;
  const max = Math.ceil(peak / (3 * unit)) * 3 * unit;
  const series = (values: number[], name: string) => {
    const points = values.map((value) => 108 - (value / max) * 108);
    const step = 580 / (points.length - 1);
    const path = points
      .map((y, i) => {
        if (!i) return `M0 ${y}`;
        const mid = (i - 0.5) * step;
        return `C${mid} ${points[i - 1]} ${mid} ${y} ${i * step} ${y}`;
      })
      .join(" ");
    return `<g style="color:var(--chart-${name})">
      <linearGradient id="${name}" x2="0" y2="1">
        <stop stop-color="currentColor" stop-opacity=".33"/>
        <stop offset="1" stop-color="currentColor" stop-opacity=".02"/>
      </linearGradient>
      <path d="${path} V108 H0 Z" fill="url(#${name})"/>
      <path d="${path}" fill="none" stroke="currentColor" stroke-width="2.4" vector-effect="non-scaling-stroke"/>
      <circle cx="580" cy="${points.at(-1)}" r="4" fill="currentColor"/>
    </g>`;
  };
  return `<div class="y-axis">${[3, 2, 1, 0].map((n) => `<span>${n ? formatRate((n * max) / 3).replace(".00 ", " ") : 0}</span>`).join("")}</div>
    <svg viewBox="0 0 580 108" preserveAspectRatio="none" aria-hidden="true">
      ${[0, 36, 72, 108].map((y) => `<path d="M0 ${y}H580" stroke="var(--chart-grid)" vector-effect="non-scaling-stroke"/>`).join("")}
      ${series(inbound, "inbound")}${series(outbound, "outbound")}
    </svg>
    <div class="x-axis"><span>60s</span><span>45s</span><span>30s</span><span>15s</span><span>Now</span></div>`;
}

function ringPath(ring: MapRing): string {
  return (
    ring.points
      .map(([x, y], index) => `${index === 0 ? "M" : "L"}${x.toFixed(1)} ${y.toFixed(1)}`)
      .join(" ") + " Z"
  );
}

export function worldMapSvg(map: WorldMap, counts: Map<string, number>): string {
  const max = Math.max(1, ...counts.values());

  const countries = map.countries
    .map((country) => {
      const count = counts.get(country.iso.toUpperCase()) ?? 0;
      const level = count <= 0 ? 0 : Math.min(4, Math.max(1, Math.ceil(Math.sqrt(count / max) * 4)));
      const d = country.rings.map(ringPath).join(" ");
      return `<path class="map-country level-${level}" data-iso="${escapeHtml(country.iso)}" d="${d}" fill-rule="evenodd"><title>${escapeHtml(country.name)}${count > 0 ? ` — ${count} session${count === 1 ? "" : "s"}` : ""}</title></path>`;
    })
    .join("");

  return `<svg viewBox="0 0 ${map.width} ${map.height}" role="img" aria-label="World map of active sessions by country">${countries}</svg>`;
}

export function updateWorldMapLevels(svg: SVGSVGElement, counts: Map<string, number>): void {
  const max = Math.max(1, ...counts.values());
  svg.querySelectorAll<SVGPathElement>(".map-country").forEach((path) => {
    const iso = path.dataset.iso?.toUpperCase() ?? "";
    const count = counts.get(iso) ?? 0;
    const level = count <= 0 ? 0 : Math.min(4, Math.max(1, Math.ceil(Math.sqrt(count / max) * 4)));
    path.classList.remove("level-1", "level-2", "level-3", "level-4");
    if (level > 0) path.classList.add(`level-${level}`);
    const title = path.querySelector("title");
    if (title) {
      const name = title.textContent?.split(" — ")[0] ?? iso;
      title.textContent = `${name}${count > 0 ? ` — ${count} session${count === 1 ? "" : "s"}` : ""}`;
    }
  });
}
