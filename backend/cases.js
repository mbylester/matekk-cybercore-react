import { db } from "./db.js";

export function normalizeCase(row) {
  return {
    id: row.id,
    title: row.title,
    owner: row.owner || "Unassigned",
    status: row.status || "open",
    severity: row.severity || "medium",
    opened: row.opened || new Date().toISOString().slice(0, 10),
    summary: row.summary || row.title,
    updated: row.updated || row.opened || new Date().toISOString().slice(0, 10),
    notes: [],
    attachments: []
  };
}

export function listCases() {
  const rows = db.prepare(`SELECT * FROM cases ORDER BY opened DESC`).all();
  return rows.map(normalizeCase);
}

export function createCase({ title, severity = "medium", owner = "Tier 1 Analyst", summary = title }) {
  const existingIds = db.prepare("SELECT id FROM cases").all();
  const highestId = existingIds.reduce((highest, row) => {
    const match = /^C-(\d+)$/.exec(row.id);
    return match ? Math.max(highest, Number(match[1])) : highest;
  }, 0);
  const id = `C-${String(highestId + 1).padStart(3, "0")}`;
  const opened = new Date().toISOString().slice(0, 10);

  db.prepare(`
    INSERT INTO cases (id, title, owner, status, severity, opened, summary, updated)
    VALUES (?, ?, ?, 'open', ?, ?, ?, ?)
  `).run(id, title, owner, severity, opened, summary, opened);

  return getCaseById(id);
}

export function getCaseById(id) {
  const row = db.prepare(`SELECT * FROM cases WHERE id = ?`).get(id);
  if (!row) return null;

  const notes = db.prepare(`
    SELECT * FROM case_notes WHERE case_id = ? ORDER BY created DESC
  `).all(id);

  const attachments = db.prepare(`
    SELECT * FROM case_attachments WHERE case_id = ? ORDER BY created DESC
  `).all(id);

  return {
    ...normalizeCase(row),
    notes,
    attachments
  };
}

export function updateCase(id, fields = {}) {
  const allowed = ["title", "owner", "status", "severity", "summary"];
  const updates = {};

  for (const key of allowed) {
    if (Object.prototype.hasOwnProperty.call(fields, key) && fields[key] !== undefined && fields[key] !== null) {
      updates[key] = fields[key];
    }
  }

  if (Object.keys(updates).length === 0) {
    return getCaseById(id);
  }

  const assignments = Object.keys(updates).map(key => `${key} = ?`).join(", ");
  const values = Object.keys(updates).map(key => updates[key]);
  values.push(new Date().toISOString().slice(0, 10));
  values.push(id);

  db.prepare(`UPDATE cases SET ${assignments}, updated = ? WHERE id = ?`).run(...values);
  return getCaseById(id);
}

export function addCaseNote(id, payload = {}) {
  const author = String(payload.author || "Analyst").trim() || "Analyst";
  const body = String(payload.body || "").trim();
  if (!body) return getCaseById(id);

  const created = new Date().toISOString();
  db.prepare(`
    INSERT INTO case_notes (case_id, author, body, created)
    VALUES (?, ?, ?, ?)
  `).run(id, author, body, created);

  return getCaseById(id);
}

export function addAttachment(id, item) {
  const created = new Date().toISOString();
  db.prepare(`
    INSERT INTO case_attachments (case_id, name, path, size, mime, created)
    VALUES (?, ?, ?, ?, ?, ?)
  `).run(id, item.name, item.path, item.size || 0, item.mime || "application/octet-stream", created);

  return getCaseById(id);
}
