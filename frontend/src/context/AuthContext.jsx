import { createContext, useContext, useEffect, useMemo, useState } from "react";
import { Alert, Box, Button, CircularProgress, Stack, Typography } from "@mui/material";
import { getIdentity, initializeKeycloak, signOut } from "../auth/keycloak.js";

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [identity, setIdentity] = useState(null);
  const [error, setError] = useState("");

  useEffect(() => {
    let active = true;
    initializeKeycloak()
      .then(authenticated => {
        if (!active) return;
        if (!authenticated) {
          setError("Keycloak did not complete sign-in.");
          return;
        }
        const signedInUser = getIdentity();
        if (!signedInUser.roles.some(role => role === "analyst" || role === "admin")) {
          setError("Your account needs the analyst or admin realm role.");
          return;
        }
        setIdentity(signedInUser);
      })
      .catch(initError => {
        if (active) {
          setError(initError instanceof Error ? initError.message : String(initError));
        }
      });
    return () => {
      active = false;
    };
  }, []);

  const value = useMemo(() => ({
    ...identity,
    authenticated: Boolean(identity),
    signOut
  }), [identity]);

  if (error) {
    return (
      <Box sx={{ maxWidth: 520, mx: "auto", mt: 10, p: 3 }}>
        <Alert severity="error" sx={{ mb: 2 }}>Could not sign in to CyberCore: {error}</Alert>
        <Button onClick={signOut} sx={{ mr: 1 }}>Sign out</Button>
        <Button onClick={() => window.location.reload()}>Retry sign-in</Button>
      </Box>
    );
  }

  if (!identity) {
    return (
      <Stack role="status" alignItems="center" justifyContent="center" spacing={2} sx={{ minHeight: "100vh" }}>
        <CircularProgress />
        <Typography color="text.secondary">Connecting to Keycloak…</Typography>
      </Stack>
    );
  }

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const value = useContext(AuthContext);
  if (!value) {
    throw new Error("useAuth must be used within AuthProvider");
  }
  return value;
}
