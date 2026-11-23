import { useCallback } from "react";
import demoData from "../../../backend/app/data/mock_data.json";
import { socApi } from "../services/socApi.js";
import { useSocResource } from "./useSocResource.js";

const { alerts: demoAlerts } = demoData;

export function useAlerts() {
  const loader = useCallback(() => socApi.getAlerts(), []);
  return useSocResource(loader, demoAlerts);
}
