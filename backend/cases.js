import { db } from "./db.js";
import fs from "node:fs";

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

function recordActivity(caseId, action, details, actor = "SOC Analyst") {
  db.prepare(`
    INSERT INTO case_activity (case_id, actor, action, details, created)
    VALUES (?, ?, ?, ?, ?)
  `).run(caseId, actor, action, details, new Date().toISOString());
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

  recordActivity(id, "Case created", `Created with ${severity} severity and assigned to ${owner}.`);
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
  `).all(id).map(({ id: attachmentId, name, size, mime, created }) => ({
    id: attachmentId, name, size, mime, created
  }));
  const activity = db.prepare(`
    SELECT * FROM case_activity WHERE case_id = ? ORDER BY created DESC, id DESC
  `).all(id);
  const tasks = db.prepare(`
    SELECT * FROM case_tasks WHERE case_id = ? ORDER BY completed ASC, created DESC, id DESC
  `).all(id).map(task => ({ ...task, dueDate: task.due_date, completed: Boolean(task.completed) }));
  const linkedAlertIds = db.prepare(`
    SELECT alert_id FROM case_alerts WHERE case_id = ? ORDER BY created DESC
  `).all(id).map(row => row.alert_id);

  return {
    ...normalizeCase(row),
    notes,
    attachments,
    activity,
    tasks,
    linkedAlertIds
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

  const current = getCaseById(id);
  db.prepare(`UPDATE cases SET ${assignments}, updated = ? WHERE id = ?`).run(...values);
  for (const [key, value] of Object.entries(updates)) {
    if (current && current[key] !== value) {
      if (key === "status" && value === "closed") {
        recordActivity(id, "Case closed", `Case closed by analyst.`);
      } else if (key === "status" && current.status === "closed") {
        recordActivity(id, "Case reopened", `Case reopened with status "${value}".`);
      } else {
        recordActivity(id, "Case updated", `${key[0].toUpperCase()}${key.slice(1)} changed from "${current[key]}" to "${value}".`);
      }
    }
  }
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
  recordActivity(id, "Note added", `${author} added an investigation note.`, author);

  return getCaseById(id);
}

export function createCaseTask(caseId, { title, assignee = "", dueDate = "" }) {
  const now = new Date().toISOString();
  const result = db.prepare(`
    INSERT INTO case_tasks (case_id, title, assignee, due_date, completed, created, updated)
    VALUES (?, ?, ?, ?, 0, ?, ?)
  `).run(caseId, title, assignee, dueDate, now, now);
  recordActivity(caseId, "Task created", `Added task "${title}".`);
  return getCaseTask(caseId, Number(result.lastInsertRowid));
}

export function getCaseTask(caseId, taskId) {
  const task = db.prepare("SELECT * FROM case_tasks WHERE case_id = ? AND id = ?").get(caseId, taskId);
  return task ? { ...task, dueDate: task.due_date, completed: Boolean(task.completed) } : null;
}

export function updateCaseTask(caseId, taskId, fields) {
  const current = getCaseTask(caseId, taskId);
  if (!current) return null;

  const updates = {};
  if (typeof fields.completed === "boolean") updates.completed = fields.completed ? 1 : 0;
  if (typeof fields.title === "string") updates.title = fields.title.trim();
  if (typeof fields.assignee === "string") updates.assignee = fields.assignee.trim();
  if (typeof fields.dueDate === "string") updates.due_date = fields.dueDate;
  const changed = Object.entries(updates).filter(([key, value]) => current[key] !== value);
  if (!changed.length) return current;

  const assignments = changed.map(([key]) => `${key} = ?`).join(", ");
  db.prepare(`UPDATE case_tasks SET ${assignments}, updated = ? WHERE case_id = ? AND id = ?`)
    .run(...changed.map(([, value]) => value), new Date().toISOString(), caseId, taskId);
  const details = changed.map(([key, value]) => {
    const label = key === "due_date" ? "due date" : key;
    const displayValue = key === "completed" ? (value ? "complete" : "incomplete") : value || "none";
    return `${label} set to "${displayValue}"`;
  }).join(", ");
  recordActivity(caseId, "Task updated", `Task "${current.title}": ${details}.`);
  return getCaseTask(caseId, taskId);
}

export function deleteCaseTask(caseId, taskId) {
  const current = getCaseTask(caseId, taskId);
  if (!current) return false;
  db.prepare("DELETE FROM case_tasks WHERE case_id = ? AND id = ?").run(caseId, taskId);
  recordActivity(caseId, "Task removed", `Removed task "${current.title}".`);
  return true;
}

export function linkAlertToCase(caseId, alertId) {
  const result = db.prepare(`
    INSERT OR IGNORE INTO case_alerts (case_id, alert_id, created) VALUES (?, ?, ?)
  `).run(caseId, alertId, new Date().toISOString());
  if (result.changes) recordActivity(caseId, "Alert linked", `Linked alert #${alertId}.`);
  return getCaseById(caseId);
}

export function unlinkAlertFromCase(caseId, alertId) {
  const result = db.prepare("DELETE FROM case_alerts WHERE case_id = ? AND alert_id = ?").run(caseId, alertId);
  if (result.changes) recordActivity(caseId, "Alert unlinked", `Unlinked alert #${alertId}.`);
  return result.changes > 0;
}

export function addAttachment(id, item) {
  const created = new Date().toISOString();
  db.prepare(`
    INSERT INTO case_attachments (case_id, name, path, size, mime, created)
    VALUES (?, ?, ?, ?, ?, ?)
  `).run(id, item.name, item.path, item.size || 0, item.mime || "application/octet-stream", created);
  recordActivity(id, "Evidence uploaded", `Uploaded evidence file "${item.name}".`);

  return getCaseById(id);
}

export function getCaseAttachment(caseId, attachmentId) {
  return db.prepare("SELECT * FROM case_attachments WHERE case_id = ? AND id = ?").get(caseId, attachmentId) || null;
}

export function deleteCaseAttachment(caseId, attachmentId) {
  const attachment = getCaseAttachment(caseId, attachmentId);
  if (!attachment) return false;
  if (fs.existsSync(attachment.path)) fs.unlinkSync(attachment.path);
  db.prepare("DELETE FROM case_attachments WHERE case_id = ? AND id = ?").run(caseId, attachmentId);
  recordActivity(caseId, "Evidence removed", `Removed evidence file "${attachment.name}".`);
  return true;
}

export function getCaseDashboardStats() {
  const today = new Date().toISOString().slice(0, 10);
  const overdue = db.prepare(`
    SELECT COUNT(*) AS count
    FROM case_tasks t
    JOIN cases c ON c.id = t.case_id
    WHERE t.completed = 0 AND t.due_date IS NOT NULL AND t.due_date != ''
      AND t.due_date < ? AND c.status != 'closed'
  `).get(today).count;

  const caseCounts = db.prepare(`
    SELECT COALESCE(NULLIF(owner, ''), 'Unassigned') AS name,
      SUM(CASE WHEN status = 'open' THEN 1 ELSE 0 END) AS open,
      SUM(CASE WHEN status = 'investigating' THEN 1 ELSE 0 END) AS investigating
    FROM cases
    WHERE status != 'closed'
    GROUP BY COALESCE(NULLIF(owner, ''), 'Unassigned')
    ORDER BY (open + investigating) DESC, name ASC
  `).all().map(row => ({
    ...row,
    total: row.open + row.investigating
  }));

  const days = Array.from({ length: 7 }, (_, index) => {
    const date = new Date();
    date.setUTCHours(0, 0, 0, 0);
    date.setUTCDate(date.getUTCDate() - (6 - index));
    return date.toISOString().slice(0, 10);
  });
  const resolutionsByDate = db.prepare(`
    SELECT substr(created, 1, 10) AS day, COUNT(*) AS count
    FROM case_activity
    WHERE action = 'Case closed' AND substr(created, 1, 10) >= ?
    GROUP BY substr(created, 1, 10)
  `).all(days[0]);
  const resolutionCounts = new Map(resolutionsByDate.map(row => [row.day, row.count]));
  const resolutions = days.map(day => ({
    day,
    label: new Date(`${day}T00:00:00Z`).toLocaleDateString("en-US", { weekday: "short", timeZone: "UTC" }),
    count: resolutionCounts.get(day) || 0
  }));

  return { overdueTasks: overdue, casesByAnalyst: caseCounts, resolutions };
}
