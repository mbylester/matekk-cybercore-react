import Keycloak from "keycloak-js";

const demoAuthEnabled = () => {
  const mode = (import.meta.env.VITE_AUTH_MODE || import.meta.env.VITE_DEMO_AUTH || "oidc").toString().trim().toLowerCase();
  return ["demo", "local", "true", "1", "yes"].includes(mode);
};

const keycloak = new Keycloak({
  url: import.meta.env.VITE_KEYCLOAK_URL || "http://localhost:8081",
  realm: import.meta.env.VITE_KEYCLOAK_REALM || "cybercore",
  clientId: import.meta.env.VITE_KEYCLOAK_CLIENT_ID || "cybercore-web"
});

let initialization;

const getDemoUsername = () => {
  const value = (import.meta.env.VITE_DEMO_USERNAME || import.meta.env.VITE_DEMO_USER || "demo-user").toString().trim();
  return value || "demo-user";
};

const getDemoRoles = () => {
  const raw = (import.meta.env.VITE_DEMO_ROLES || import.meta.env.VITE_DEMO_AUTH_ROLES || "").toString().trim();
  if (!raw) {
    return [];
  }
  return raw
    .split(",")
    .map(role => role.trim().toLowerCase())
    .filter(Boolean);
};

export function initializeKeycloak() {
  if (demoAuthEnabled()) {
    return Promise.resolve(true);
  }

  if (!initialization) {
    initialization = keycloak.init({
      onLoad: "login-required",
      pkceMethod: "S256",
      checkLoginIframe: false
    });
  }
  return initialization;
}

export async function getAccessToken() {
  if (demoAuthEnabled()) {
    return "demo-token";
  }
  if (!keycloak.authenticated) {
    throw new Error("You are not signed in.");
  }
  await keycloak.updateToken(30);
  if (!keycloak.token) {
    throw new Error("Keycloak did not provide an access token.");
  }
  return keycloak.token;
}

export function getIdentity() {
  if (demoAuthEnabled()) {
    return {
      username: getDemoUsername(),
      roles: getDemoRoles()
    };
  }
  const claims = keycloak.tokenParsed || {};
  const roles = claims.realm_access?.roles;
  return {
    username: claims.preferred_username || claims.name || claims.sub || "Analyst",
    roles: Array.isArray(roles) ? roles : []
  };
}

export function signOut() {
  if (demoAuthEnabled()) {
    return Promise.resolve();
  }
  return keycloak.logout({ redirectUri: window.location.origin });
}
