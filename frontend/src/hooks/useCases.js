import { useCallback } from "react";
import demoData from "../../../backend/app/data/mock_data.json";
import { socApi } from "../services/socApi.js";
import { useSocResource } from "./useSocResource.js";

const { cases: demoCases } = demoData;

export function useCases() {
  const loader = useCallback(() => socApi.getCases(), []);
  return useSocResource(loader, demoCases);
}
