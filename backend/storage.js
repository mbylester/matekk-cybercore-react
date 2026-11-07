import fs from "node:fs";
import path from "node:path";
import { randomUUID } from "node:crypto";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const uploadsDir = path.join(__dirname, "uploads");

fs.mkdirSync(uploadsDir, { recursive: true });

export function safeFileName(name = "upload") {
  const base = path.basename(name.replace(/\\/g, "/")).replace(/[^a-zA-Z0-9._-]/g, "-").replace(/-+/g, "-");
  return base || "upload";
}

export function saveUploadedFile(fileName, buffer) {
  const extension = path.extname(safeFileName(fileName)).toLowerCase();
  const safeName = `${randomUUID()}${extension}`;
  const filePath = path.join(uploadsDir, safeName);
  fs.writeFileSync(filePath, buffer, { flag: "wx" });
  return {
    path: filePath,
    publicPath: `/uploads/${safeName}`,
    fileName: safeName
  };
}

export { uploadsDir };
