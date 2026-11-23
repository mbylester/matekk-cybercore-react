import { useCallback, useEffect } from "react";
import { socApi } from "../services/socApi.js";
import { useSocResource } from "./useSocResource.js";

export function useCollectorStatus() {
  const loader = useCallback(() => socApi.getCollectorStatus(), []);
  const resource = useSocResource(loader, { state: "starting", lastUpdate: null });
  useEffect(() => {
    const timer = window.setInterval(() => void resource.refresh(), 15_000);
    return () => window.clearInterval(timer);
  }, [resource.refresh]);
  return resource;
}
