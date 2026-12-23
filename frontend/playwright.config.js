import { defineConfig } from "@playwright/test";

const API_PORT = 8765;
const WEB_PORT = 5199;

// Runs the real frontend against a small API with made-up data (e2e/mockApi.js).
export default defineConfig({
  testDir: "./e2e",
  fullyParallel: true,
  reporter: "list",
  use: {
    baseURL: `http://127.0.0.1:${WEB_PORT}`,
    viewport: { width: 1366, height: 768 },
    actionTimeout: 5000
  },
  webServer: [
    {
      command: `node e2e/mockApi.js ${API_PORT}`,
      url: `http://127.0.0.1:${API_PORT}/api/ready`
    },
    {
      command: `npx vite --port ${WEB_PORT} --strictPort`,
      url: `http://127.0.0.1:${WEB_PORT}`,
      env: {
        FASTAPI_TARGET: `http://127.0.0.1:${API_PORT}`,
        VITE_AUTH_MODE: "demo",
        VITE_DEMO_USERNAME: "test-analyst",
        VITE_DEMO_ROLES: "analyst,admin"
      }
    }
  ]
});
