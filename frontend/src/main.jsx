import React from "react";
import ReactDOM from "react-dom/client";
import { BrowserRouter } from "react-router-dom";
import { ThemeModeProvider } from "./context/ThemeMode.jsx";
import { ToastProvider } from "./context/Toast.jsx";
import { EntityProvider } from "./context/Entity.jsx";
import { AuthProvider } from "./context/AuthContext.jsx";
import App from "./App.jsx";

const preloadReloadKey = "matekk-cybercore-preload-reload";
const entryUrl = import.meta.url;

if (sessionStorage.getItem(preloadReloadKey) !== entryUrl) {
  sessionStorage.removeItem(preloadReloadKey);
}

window.addEventListener("vite:preloadError", (event) => {
  event.preventDefault();
  if (sessionStorage.getItem(preloadReloadKey) === entryUrl) return;
  sessionStorage.setItem(preloadReloadKey, entryUrl);
  window.location.reload();
});

ReactDOM.createRoot(document.getElementById("root")).render(
  <React.StrictMode>
    <ThemeModeProvider>
      <BrowserRouter>
        <ToastProvider>
          <EntityProvider>
            <AuthProvider>
              <App />
            </AuthProvider>
          </EntityProvider>
        </ToastProvider>
      </BrowserRouter>
    </ThemeModeProvider>
  </React.StrictMode>
);
