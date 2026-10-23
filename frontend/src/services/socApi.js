import { api } from "../api/client.js";
import {
  alerts as demoAlerts,
  analysts as demoAnalysts,
  cases as demoCases,
  feedLines as demoFeed,
  stats as demoStats,
  weeklyVolume as demoVolume,
  mitre as demoMitre,
  assets as demoAssets,
  iocs as demoIocs,
  playbooks as demoPlaybooks,
  integrations as demoIntegrations,
  csfFunctions as demoCsf,
  geo as demoGeo,
  geoTarget as demoGeoTarget,
  networkNodes as demoNetworkNodes,
  networkLinks as demoNetworkLinks
} from "../../../backend/data/mock.js";

let liveFeed = [];

const demoOverview = {
  posture: { level: "ELEVATED", score: demoStats.threatLevel, unackedCritical: 1, isolated: 0, playbookRunsToday: 9 },
  trends: {
    casesOpen: { delta: -8, good: "down", spark: [9, 11, 10, 13, 14, 12, 12] },
    alertsAssigned: { delta: 14, good: "down", spark: [4, 6, 5, 9, 11, 7, 8] },
    mttd: { delta: -12, good: "down", spark: [19, 18, 17, 17, 16, 15, 14] },
    mttr: { delta: -6, good: "down", spark: [64, 61, 60, 58, 57, 55, 52] }
  },
  mini: { blockedToday: 1284, assetsAtRisk: 3, iocMatches: 5, autoResolvedPct: 68, slaBreaches: 2, uniqueAttackers: 168 },
  topAttackers: [],
  topTargets: [],
  bySource: [],
  killChain: [
    { stage: "Reconnaissance", count: 12 }, { stage: "Initial Access", count: 8 },
    { stage: "Execution", count: 6 }, { stage: "Credential Access", count: 15 },
    { stage: "Lateral Movement", count: 7 }, { stage: "Command & Control", count: 10 }
  ],
  heatmap: Array.from({ length: 7 }, () => Array.from({ length: 24 }, (_, hour) => hour >= 8 && hour <= 18 ? 4 : 1))
};

async function read(getter, fallback, transform = value => value) {
  try {
    const result = await getter();
    return { data: transform(result), source: "demo", error: null };
  } catch (error) {
    return {
      data: typeof fallback === "function" ? fallback() : fallback,
      source: "demo",
      error: error instanceof Error ? error.message : String(error)
    };
  }
}

export const socApi = {
  getAlerts: async () => {
    try {
      const data = await api.alerts();
      return { data, source: "demo", error: null };
    } catch (error) {
      return { data: demoAlerts, source: "demo", error: error instanceof Error ? error.message : String(error) };
    }
  },
  getCollectorStatus: () => read(
    api.collectorStatus,
    () => ({ state: "unavailable", lastUpdate: null }),
    data => ({
      ...data,
      state: data.state || data.status || "offline",
      lastUpdate: data.lastUpdate || data.lastChecked || data.updatedAt || null
    })
  ),
  getCases: () => read(api.cases, () => demoCases),
  getAudit: () => read(api.audit, () => []),
  getFeed: () => Promise.resolve({
    data: liveFeed.length ? liveFeed : demoFeed.map((line, index) => ({ ...line, id: `demo-${index}`, source: "demo" })),
    source: liveFeed.length ? "live" : "demo",
    error: null
  }),
  getStats: () => read(api.stats, () => demoStats),
  getVolume: () => read(api.volume, () => demoVolume),
  getAnalysts: () => read(api.analysts, () => demoAnalysts),
  getMitre: () => read(api.mitre, () => demoMitre),
  getAssets: () => read(api.assets, () => demoAssets),
  getIocs: () => read(api.iocs, () => demoIocs),
  getPlaybooks: () => read(api.playbooks, () => demoPlaybooks),
  getPlaybookRuns: () => read(api.playbookRuns, () => []),
  getIntegrations: () => read(api.integrations, () => demoIntegrations),
  getCsf: () => read(api.csf, () => demoCsf),
  getGeo: () => read(api.geo, () => ({ target: demoGeoTarget, origins: demoGeo })),
  getNetwork: () => read(api.network, () => ({ nodes: demoNetworkNodes, links: demoNetworkLinks })),
  getOverview: () => read(api.overview, () => demoOverview),
  getSearch: async query => {
    try {
      return { data: await api.search(query), source: "demo", error: null };
    } catch (error) {
      return {
        data: { query, tookMs: 0, results: [] },
        source: "demo",
        error: error instanceof Error ? error.message : String(error)
      };
    }
  },
  getEntity: value => read(() => api.entity(value), () => {
    const normalized = String(value).toLowerCase();
    const ioc = demoIocs.find(item => item.value.toLowerCase() === normalized) || null;
    const asset = demoAssets.find(item => item.hostname.toLowerCase() === normalized || item.ip === normalized) || null;
    const related = demoAlerts.filter(alert => [alert.attacker, alert.target].some(item => String(item).toLowerCase() === normalized));
    return {
      value, ioc, asset, alerts: related,
      risk: Math.min(100, Math.max(ioc?.score || 0, asset?.risk || 0, related.length * 18)),
      blocked: false
    };
  }),
  testIntegration: id => api.testIntegration(id),
  toggleIntegration: id => api.toggleIntegration(id),
  isolateAsset: id => api.isolateAsset(id),
  runPlaybook: (id, runId, steps) => api.runPlaybook(id, runId, steps),
  toggleBlock: value => api.toggleBlock(value),
  createCase: body => api.createCase(body),
  updateCase: (id, changes) => api.updateCase(id, changes),
  getAnalystNames: async () => {
    const result = await read(api.analysts, () => demoAnalysts);
    return { ...result, data: result.data.map(analyst => analyst.name) };
  },
  setLiveFeed(lines) {
    liveFeed = lines;
  },
  updateAlert: (id, changes) => api.updateAlert(id, changes),
  updateAlertStatus: (id, status) => api.setAlertStatus(id, status),
  assignAlert: (id, assignee) => api.updateAlert(id, { assignee }),
  closeAlert: (id, reason) => api.updateAlert(id, { status: "closed", closeReason: reason }),
  saveAlertNotes: (id, notes) => api.updateAlert(id, { notes }),
  saveResponseChecklist: (id, checklist) => api.updateAlert(id, { checklist })
};
