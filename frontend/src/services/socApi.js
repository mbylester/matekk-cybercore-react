import { api } from "../api/client.js";
import demoData from "../../../backend/app/data/mock_data.json";

const {
  alerts: demoAlerts,
  analysts: demoAnalysts,
  cases: demoCases,
  feedLines: demoFeed,
  stats: demoStats,
  weeklyVolume: demoVolume,
  mitre: demoMitre,
  assets: demoAssets,
  iocs: demoIocs,
  playbooks: demoPlaybooks,
  integrations: demoIntegrations,
  csfFunctions: demoCsf,
  geo: demoGeo,
  geoTarget: demoGeoTarget,
  networkNodes: demoNetworkNodes,
  networkLinks: demoNetworkLinks
} = demoData;

let liveFeed = [];

async function read(getter, fallback, transform = value => value) {
  try {
    const result = await getter();
    return { data: transform(result), source: "recorded", error: null };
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
      return { data, source: "recorded", error: null };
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
  getOverview: () => read(api.overview, () => ({
    record_limit: 100,
    topAttackers: [],
    topTargets: [],
    bySource: []
  })),
  getSearch: async query => {
    try {
      return { data: await api.search(query), source: "postgresql", error: null };
    } catch (error) {
      return {
        data: { query, tookMs: 0, results: [] },
        source: "unavailable",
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
  runPlaybook: (id, runId, steps) => api.runPlaybook(id, runId, steps),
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
