import React from "react";
import ReactDOM from "react-dom/client";
import { BrowserRouter } from "react-router-dom";
import { ThemeModeProvider } from "./context/ThemeMode.jsx";
import { ToastProvider } from "./context/Toast.jsx";
import { EntityProvider } from "./context/Entity.jsx";
import { AuthProvider } from "./context/AuthContext.jsx";
import App from "./App.jsx";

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
