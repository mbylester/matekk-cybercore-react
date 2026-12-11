export const HOST_GRAPH_RANGES = ["1h", "6h", "24h", "7d", "30d"];

export function normalizeHostGraphRange(value) {
  return HOST_GRAPH_RANGES.includes(value) ? value : "24h";
}

export function hostGraphUrl(hostname, range = "24h") {
  return `/host-graphs/${encodeURIComponent(hostname)}?range=${encodeURIComponent(normalizeHostGraphRange(range))}`;
}

function normalizedHostname(value) {
  return String(value || "").trim().replace(/\.+$/, "").toLowerCase();
}

function isIpAddress(value) {
  const octets = value.split(".");
  if (
    octets.length === 4
    && octets.every(octet => /^\d{1,3}$/.test(octet) && Number(octet) <= 255)
  ) return true;
  return value.includes(":") && /^[\da-f:.]+$/i.test(value) && value.split(":").length >= 3;
}

export function deduplicateHostRows(rows = []) {
  const fqdnByShortName = new Map();
  for (const row of rows) {
    const hostname = normalizedHostname(row.hostname);
    if (!hostname.includes(".") || isIpAddress(hostname)) continue;
    const shortName = hostname.split(".", 1)[0];
    if (!fqdnByShortName.has(shortName)) fqdnByShortName.set(shortName, new Set());
    fqdnByShortName.get(shortName).add(hostname);
  }

  const groups = new Map();
  for (const row of rows) {
    const hostname = normalizedHostname(row.hostname);
    if (!hostname) continue;
    const fqdnMatches = hostname.includes(".") || isIpAddress(hostname)
      ? null
      : fqdnByShortName.get(hostname);
    const identity = fqdnMatches?.size === 1 ? [...fqdnMatches][0] : hostname;
    const current = groups.get(identity);
    if (!current) {
      groups.set(identity, {
        ...row,
        aliases: [...new Set([...(row.aliases || []), row.hostname].filter(Boolean))],
        ipAddresses: [...new Set(row.ipAddresses || [])],
        agentIds: [...new Set(row.agentIds || [])]
      });
      continue;
    }

    if (
      isIpAddress(normalizedHostname(row.hostname)) === false
      && String(row.hostname || "").includes(".")
      && !String(current.hostname || "").includes(".")
    ) {
      current.hostname = row.hostname;
    }
    current.aliases = [...new Set([...current.aliases, ...(row.aliases || []), row.hostname].filter(Boolean))];
    current.ipAddresses = [...new Set([...current.ipAddresses, ...(row.ipAddresses || [])])];
    current.agentIds = [...new Set([...current.agentIds, ...(row.agentIds || [])])];
    const currentSeen = Date.parse(current.lastSeen || "") || 0;
    const nextSeen = Date.parse(row.lastSeen || "") || 0;
    if (nextSeen > currentSeen) current.lastSeen = row.lastSeen;
    if (row.agentStatus === "active" || (row.agentStatus === "disconnected" && current.agentStatus === "not-installed")) {
      current.agentStatus = row.agentStatus;
    }
    current.eventCount24h = Math.max(Number(current.eventCount24h || 0), Number(row.eventCount24h || 0));
    current.sparkline = (current.sparkline || []).map((value, index) =>
      Math.max(Number(value || 0), Number(row.sparkline?.[index] || 0))
    );
    const severityScore = { critical: 4, high: 3, medium: 2, low: 1 };
    if ((severityScore[row.highestAlertSeverity] || 0) > (severityScore[current.highestAlertSeverity] || 0)) {
      current.highestAlertSeverity = row.highestAlertSeverity;
    }
    current.hasAlerts = Boolean(current.hasAlerts || row.hasAlerts);
  }
  return [...groups.values()];
}

export function toVolumeChartRows(series = []) {
  return series.map(point => ({
    time: point.time,
    events: point.count || 0,
    critical: point.eventSeverities?.critical || 0,
    high: point.eventSeverities?.high || 0,
    medium: point.eventSeverities?.medium || 0,
    low: point.eventSeverities?.low || 0
  }));
}

export function toAlertScatterPoints(alerts = []) {
  const severityRank = { low: 1, medium: 2, high: 3, critical: 4 };
  return alerts
    .map(alert => ({
      ...alert,
      timeValue: Date.parse(alert.time),
      severityValue: severityRank[alert.severity] || 1
    }))
    .filter(alert => Number.isFinite(alert.timeValue));
}

export function csvCell(value) {
  let text = value === null || value === undefined ? "" : String(value);
  text = text.replace(/[\r\n]+/g, " ");
  if (/^[\s]*[=+\-@\t]/.test(text)) text = `'${text}`;
  return `"${text.replace(/"/g, '""')}"`;
}

export function buildChartCsv(rows, columns, { demo = false } = {}) {
  const lines = [];
  if (demo) lines.push(csvCell("DEMO DATA - synthetic sample; not collected telemetry"));
  lines.push(columns.map(column => csvCell(column.label)).join(","));
  for (const row of rows) {
    lines.push(columns.map(column => csvCell(row[column.key])).join(","));
  }
  return `${lines.join("\r\n")}\r\n`;
}

export function safeFilename(value) {
  const cleaned = String(value || "host-graph")
    .normalize("NFKD")
    .replace(/[^a-zA-Z0-9._-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 80);
  return cleaned || "host-graph";
}

export async function exportChartPng(container, filename, { demo = false, title = "" } = {}) {
  const source = container?.querySelector("svg");
  if (!source) throw new Error("The chart is not ready to export.");

  const rect = source.getBoundingClientRect();
  const width = Math.max(1, Math.round(rect.width || Number(source.getAttribute("width")) || 800));
  const height = Math.max(1, Math.round(rect.height || Number(source.getAttribute("height")) || 360));
  const outputHeight = height + 28;
  const svg = source.cloneNode(true);
  svg.setAttribute("xmlns", "http://www.w3.org/2000/svg");
  svg.setAttribute("width", String(width));
  svg.setAttribute("height", String(outputHeight));
  svg.setAttribute("viewBox", `0 0 ${width} ${outputHeight}`);

  const sourceNodes = [source, ...source.querySelectorAll("*")];
  const cloneNodes = [svg, ...svg.querySelectorAll("*")];
  const styleProperties = [
    "fill", "stroke", "stroke-width", "font-family", "font-size",
    "font-weight", "text-anchor", "opacity", "dominant-baseline"
  ];
  sourceNodes.forEach((node, index) => {
    const clone = cloneNodes[index];
    if (!clone) return;
    const style = window.getComputedStyle(node);
    for (const property of styleProperties) {
      const value = style.getPropertyValue(property);
      if (value) clone.style.setProperty(property, value);
    }
  });

  if (demo) {
    const watermark = document.createElementNS("http://www.w3.org/2000/svg", "text");
    watermark.textContent = "DEMO DATA";
    watermark.setAttribute("x", String(width - 12));
    watermark.setAttribute("y", "20");
    watermark.setAttribute("text-anchor", "end");
    watermark.setAttribute("fill", "#f0b429");
    watermark.setAttribute("font-size", "12");
    watermark.setAttribute("font-weight", "700");
    svg.appendChild(watermark);
  }
  if (title) {
    const heading = document.createElementNS("http://www.w3.org/2000/svg", "text");
    heading.textContent = title;
    heading.setAttribute("x", "12");
    heading.setAttribute("y", String(height + 19));
    heading.setAttribute("fill", "#dbe6f5");
    heading.setAttribute("font-size", "13");
    heading.setAttribute("font-weight", "700");
    svg.appendChild(heading);
  }

  const svgBlob = new Blob([new XMLSerializer().serializeToString(svg)], { type: "image/svg+xml;charset=utf-8" });
  const objectUrl = URL.createObjectURL(svgBlob);
  try {
    const image = new Image();
    const rendered = new Promise((resolve, reject) => {
      image.onload = resolve;
      image.onerror = () => reject(new Error("Could not render the chart for PNG export."));
    });
    image.src = objectUrl;
    await rendered;
    const canvas = document.createElement("canvas");
    canvas.width = width * 2;
    canvas.height = outputHeight * 2;
    const context = canvas.getContext("2d");
    if (!context) throw new Error("PNG export is not supported by this browser.");
    context.scale(2, 2);
    context.drawImage(image, 0, 0, width, outputHeight);
    const png = await new Promise(resolve => canvas.toBlob(resolve, "image/png"));
    if (!png) throw new Error("The browser could not create the PNG.");
    const downloadUrl = URL.createObjectURL(png);
    const anchor = document.createElement("a");
    anchor.href = downloadUrl;
    anchor.download = filename;
    anchor.click();
    URL.revokeObjectURL(downloadUrl);
  } finally {
    URL.revokeObjectURL(objectUrl);
  }
}
