import { useCallback, useEffect, useState } from "react";
import { api, detectionAgentApi } from "../api/client.js";
import { useAlertUpdates, useLiveEvents } from "../context/LiveContext.jsx";
import { useSharedPolling } from "./useSharedPolling.js";
import { applyAlertUpdate, mergeAlertPage } from "./alertsPagination.js";

const FETCH_SIZE = 200;

function normalizeId(value) {
  const num = Number(value);
  return Number.isFinite(num) && num > 0 ? num : null;
}

export function useAlertsPageData(includeSynthetic, toAlert, agentId = "") {
  const [alerts, setAlerts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [hasMoreBatches, setHasMoreBatches] = useState(false);
  const [error, setError] = useState("");
  const [updatedAt, setUpdatedAt] = useState(null);
  const [telemetryHealth, setTelemetryHealth] = useState(null);
  const [telemetryHealthError, setTelemetryHealthError] = useState("");
  const [correlationCoverage, setCorrelationCoverage] = useState(null);
  const [correlationCoverageError, setCorrelationCoverageError] = useState("");
  const { alertCreated } = useLiveEvents();

  const load = useCallback(async (showLoading = true) => {
    if (showLoading) setLoading(true);
    setError("");
    try {
      const response = await detectionAgentApi.alerts({ include_synthetic: includeSynthetic, limit: FETCH_SIZE, agent_id: agentId || undefined });
      const detections = Array.isArray(response) ? response : (response?.items || []);
      const mapped = detections.map(toAlert);
      if (showLoading) {
        setAlerts(mapped);
        setHasMoreBatches(detections.length >= FETCH_SIZE);
      } else {
        setAlerts(previous => mergeAlertPage(previous, mapped));
        setHasMoreBatches(previous => detections.length >= FETCH_SIZE || previous);
      }
      setUpdatedAt(Date.now());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load detection alerts.");
    } finally {
      if (showLoading) setLoading(false);
    }
  }, [agentId, includeSynthetic, toAlert]);

  const loadMoreBatch = useCallback(async () => {
    if (loadingMore) return;
    const last = alerts[alerts.length - 1];
    const beforeId = normalizeId(last?.id);
    if (beforeId == null) return;
    setLoadingMore(true);
    setError("");
    try {
      const response = await detectionAgentApi.alerts({
        include_synthetic: includeSynthetic,
        agent_id: agentId || undefined,
        limit: FETCH_SIZE,
        before_id: beforeId,
        before_ts: last?.lastSeen || last?.time,
      });
      const detections = Array.isArray(response) ? response : (response?.items || []);
      const mapped = detections.map(toAlert);
      setAlerts((prev) => {
        const seen = new Set(prev.map((a) => a.id));
        const next = mapped.filter((a) => !seen.has(a.id));
        return next.length ? [...prev, ...next] : prev;
      });
      setHasMoreBatches(detections.length >= FETCH_SIZE);
      setUpdatedAt(Date.now());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load more alerts.");
    } finally {
      setLoadingMore(false);
    }
  }, [agentId, alerts, includeSynthetic, loadingMore, toAlert]);

  useAlertUpdates(useCallback(update => {
    setAlerts(previous => applyAlertUpdate(previous, update));
  }, []));
  // Covers alerts that changed while the live stream was disconnected.
  useSharedPolling(() => load(false), { intervalMs: 10000, immediate: false });
  useEffect(() => {
    void load(true);
  }, [load]);

  useEffect(() => {
    if (!alertCreated?.alert) return;
    void load(false);
  }, [alertCreated, load]);

  const refreshHealth = useCallback(() => api.detectionSourceHealth()
    .then(data => {
      setTelemetryHealth(data || null);
      setTelemetryHealthError("");
    })
    .catch(err => {
      setTelemetryHealthError(err instanceof Error ? err.message : "Telemetry health is unavailable.");
    }), []);
  useSharedPolling(refreshHealth, { intervalMs: 15000 });

  const refreshCoverage = useCallback(() => api.detectionCorrelationCoverage()
    .then(data => {
      setCorrelationCoverage(data || null);
      setCorrelationCoverageError("");
    })
    .catch(err => {
      setCorrelationCoverageError(err instanceof Error ? err.message : "Correlation coverage is unavailable.");
    }), []);
  useSharedPolling(refreshCoverage, { intervalMs: 60000 });

  return {
    alerts,
    setAlerts,
    loading,
    loadingMore,
    hasMoreBatches,
    loadMoreBatch,
    error,
    updatedAt,
    load,
    telemetryHealth,
    telemetryHealthError,
    correlationCoverage,
    correlationCoverageError,
  };
}
