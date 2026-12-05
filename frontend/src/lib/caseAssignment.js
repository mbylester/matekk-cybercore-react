export function getCaseAssignmentValue(item) {
  if (item?.ownerSub) return `user:${encodeURIComponent(item.ownerSub)}`;
  if (!item?.owner || item.owner === "Unassigned") return "unassigned";
  return `team:${encodeURIComponent(item.owner)}`;
}

export function getCaseAssignmentRequest(value) {
  if (value === "unassigned") return { assignment_type: "unassigned" };
  const separator = value.indexOf(":");
  if (separator < 0) throw new Error("Choose a valid case assignment.");

  const type = value.slice(0, separator);
  const target = decodeURIComponent(value.slice(separator + 1));
  if (type === "user" && target) {
    return { assignment_type: "user", assignee_sub: target };
  }
  if (type === "team" && target) {
    return { assignment_type: "team", team: target };
  }
  throw new Error("Choose a valid case assignment.");
}

export function matchesCaseQueue(item, queue, currentUserSub) {
  if (queue === "all") return true;
  if (queue === "mine") return Boolean(currentUserSub && item?.ownerSub === currentUserSub);
  if (queue === "unassigned") {
    return !item?.ownerSub && (!item?.owner || item.owner === "Unassigned");
  }
  if (queue.startsWith("team:")) {
    return !item?.ownerSub
      && item?.owner === decodeURIComponent(queue.slice("team:".length));
  }
  return false;
}
