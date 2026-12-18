import { useCallback, useEffect, useRef, useState } from "react";
import { api, detectionAgentApi } from "../api/client.js";
import { useLiveEvents } from "../context/LiveContext.jsx";
import { useSharedPolling } from "./useSharedPolling.js";

const FETCH_SIZE = 100;

function normalizeId(value) {
  const num = Number(value);
  return Number.isFinite(num) && num > 0 ? num : null;
}

export function useAlertsPageData(includeSynthetic, toAlert) {
  const [alerts, setAlerts] = useState([]);
  const alertsRequestInFlight = useRef(false);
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
    if (alertsRequestInFlight.current) return;
    alertsRequestInFlight.current = true;
    if (showLoading) setLoading(true);
    setError("");
    try {
      const response = await detectionAgentApi.alerts({ include_synthetic: includeSynthetic, limit: FETCH_SIZE });
      const detections = Array.isArray(response) ? response : (response?.items || []);
      const mapped = detections.map(toAlert);
      setAlerts(mapped);
      setHasMoreBatches(detections.length >= FETCH_SIZE);
      setUpdatedAt(Date.now());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load detection alerts.");
    } finally {
      alertsRequestInFlight.current = false;
      if (showLoading) setLoading(false);
    }
  }, [includeSynthetic, toAlert]);

  const loadMoreBatch = useCallback(async () => {
    if (loadingMore || alertsRequestInFlight.current) return;
    const last = alerts[alerts.length - 1];
    const beforeId = normalizeId(last?.id);
    if (beforeId == null) return;
    alertsRequestInFlight.current = true;
    setLoadingMore(true);
    setError("");
    try {
      const response = await detectionAgentApi.alerts({
        include_synthetic: includeSynthetic,
        limit: FETCH_SIZE,
        before_id: beforeId,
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
      alertsRequestInFlight.current = false;
      setLoadingMore(false);
    }
  }, [alerts, includeSynthetic, loadingMore, toAlert]);

  useSharedPolling(() => load(false), { intervalMs: 10000, pauseWhenSseConnected: true, immediate: false });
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
