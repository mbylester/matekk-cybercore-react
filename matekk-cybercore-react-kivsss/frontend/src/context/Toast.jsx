import { createContext, useCallback, useContext, useState } from "react";
import { Snackbar, Alert } from "@mui/material";

const Ctx = createContext(() => {});
export const useToast = () => useContext(Ctx);

// toast("Saved", { severity: "success" | "info" | "warning" | "error", action: <Button/> })
export function ToastProvider({ children }) {
  const [t, setT] = useState(null);
  const toast = useCallback((message, opts = {}) => setT({ message, key: Date.now(), ...opts }), []);
  return (
    <Ctx.Provider value={toast}>
      {children}
      <Snackbar key={t?.key} open={!!t} autoHideDuration={5000} anchorOrigin={{ vertical: "bottom", horizontal: "right" }}
        onClose={(_, r) => r !== "clickaway" && setT(null)}>
        <Alert severity={t?.severity || "success"} variant="filled" onClose={t?.action ? undefined : () => setT(null)} action={t?.action}
          sx={{ alignItems: "center", fontWeight: 600 }}>
          {t?.message}
        </Alert>
      </Snackbar>
    </Ctx.Provider>
  );
}
