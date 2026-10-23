import { useCallback } from "react";
import { cases as demoCases } from "../../../backend/data/mock.js";
import { socApi } from "../services/socApi.js";
import { useSocResource } from "./useSocResource.js";

export function useCases() {
  const loader = useCallback(() => socApi.getCases(), []);
  return useSocResource(loader, demoCases);
}
