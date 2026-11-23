export function entityType(v = "") {
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(v)) return "IP";
  if (/^[a-f0-9]{32,64}$/i.test(v)) return "Hash";
  if (/^(https?|hxxps?):/i.test(v)) return "URL";
  if (/\.[a-z]{2,}$/i.test(v)) return "Domain";
  return "Host";
}
export const isEntity = v => !!v && !/^(n\/a|unknown|-)$/i.test(v);
