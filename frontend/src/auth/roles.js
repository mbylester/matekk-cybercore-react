// Mirrors backend/app/core/oidc.py: any CyberCore role can read, and only
// analyst and admin can write. The API enforces both; this only shapes the UI.
const READ_ROLES = ["viewer", "agent-owner", "analyst", "approver", "admin"];
const WRITE_ROLES = ["analyst", "admin"];

const hasAny = (roles, allowed) => Array.isArray(roles) && roles.some(role => allowed.includes(role));

export const canSignIn = roles => hasAny(roles, READ_ROLES);
export const canWrite = roles => hasAny(roles, WRITE_ROLES);
export const canAdminister = roles => hasAny(roles, ["admin"]);
export const canApprove = roles => hasAny(roles, ["approver", "admin"]);

export function readOnlyNotice(roles) {
  if (canWrite(roles)) return "";
  return canApprove(roles)
    ? "You can view everything here and decide approvals. Other changes need the analyst or admin role."
    : "Read-only access: you can view data, but changes need the analyst or admin role.";
}
