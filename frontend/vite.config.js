import { defineConfig, loadEnv } from "vite";
import react from "@vitejs/plugin-react";
import { fileURLToPath } from "node:url";

export default defineConfig(({ mode }) => {
  const envDir = fileURLToPath(new URL("../", import.meta.url));
  const env = loadEnv(mode, envDir, ["FASTAPI_TARGET", "VITE_"]);
  return {
    envDir,
    plugins: [react()],
    server: {
      host: env.VITE_HOST || process.env.VITE_HOST || "127.0.0.1",
      port: 5173,
      proxy: {
        "/api": process.env.FASTAPI_TARGET || env.FASTAPI_TARGET || "http://127.0.0.1:8000"
      }
    }
  };
});
