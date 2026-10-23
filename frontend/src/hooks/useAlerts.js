import { useCallback } from "react";
import { alerts as demoAlerts } from "../../../backend/data/mock.js";
import { socApi } from "../services/socApi.js";
import { useSocResource } from "./useSocResource.js";

export function useAlerts() {
  const loader = useCallback(() => socApi.getAlerts(), []);
  return useSocResource(loader, demoAlerts);
}
