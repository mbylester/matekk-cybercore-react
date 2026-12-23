function userLabel(user) {
  if (!user.display_name) return user.username || user.sub;
  return user.username ? `${user.display_name} (${user.username})` : user.display_name;
}

export function ownerOptions(users) {
  return (users || [])
    .filter(user => user.enabled)
    .map(user => ({ id: user.sub, label: userLabel(user) }));
}

export function ownerLabel(ownerId, users) {
  if (!ownerId) return "Unassigned";
  const user = (users || []).find(item => item.sub === ownerId);
  return user ? userLabel(user) : ownerId;
}

export function ownerIdFromInput(input, options) {
  const text = input.trim();
  return options.find(option => option.label === text)?.id || text;
}
