import { createContext, useContext, useEffect, useMemo, useState } from "react";
import { Alert, Box, Button, CircularProgress, Paper, Stack, Typography } from "@mui/material";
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
    const identityProviderUnavailable = error.includes("Could not connect to Keycloak")
      || error.includes("Keycloak returned HTTP")
      || error.includes("Keycloak sign-in initialization timed out");
    return (
      <Box sx={{ minHeight: "100vh", display: "grid", placeItems: "center", p: 2 }}>
        <Paper role="alert" sx={{ width: "100%", maxWidth: 560, p: { xs: 2.5, sm: 4 } }}>
          <Typography variant="h5" sx={{ mb: 2, fontWeight: 700 }}>
            {identityProviderUnavailable ? "Sign-in service unavailable" : "Sign-in required"}
          </Typography>
          <Alert severity="error" sx={{ mb: 2 }}>
            Could not sign in to CyberCore: {error}
          </Alert>
          {identityProviderUnavailable && (
            <>
              <Typography color="text.secondary" sx={{ mb: 1 }}>
                For local development, create the bootstrap config, replace its placeholder
                password, and start Keycloak from the repository root:
              </Typography>
              <Box
                component="code"
                sx={{
                  display: "block",
                  p: 1.5,
                  mb: 2.5,
                  borderRadius: 1,
                  bgcolor: "action.hover",
                  whiteSpace: "pre",
                  overflowX: "auto"
                }}
              >
                Copy-Item .env.keycloak.example .env.keycloak{"\n"}
                notepad .env.keycloak{"\n"}
                docker compose --profile identity up -d keycloak
              </Box>
            </>
          )}
          <Stack direction="row" spacing={1}>
            <Button variant="contained" onClick={() => window.location.reload()}>
              Retry sign-in
            </Button>
            {!identityProviderUnavailable && <Button onClick={signOut}>Sign out</Button>}
          </Stack>
        </Paper>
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
