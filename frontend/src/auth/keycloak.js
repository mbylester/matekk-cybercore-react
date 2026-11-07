import Keycloak from "keycloak-js";

const defaultKeycloakUrl = "http://localhost:8081";

const keycloak = new Keycloak({
  url: import.meta.env.VITE_KEYCLOAK_URL || defaultKeycloakUrl,
  realm: import.meta.env.VITE_KEYCLOAK_REALM || "cybercore",
  clientId: import.meta.env.VITE_KEYCLOAK_CLIENT_ID || "cybercore-web"
});

let initialization;

export function initializeKeycloak() {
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
  const claims = keycloak.tokenParsed || {};
  const roles = claims.realm_access?.roles;
  return {
    username: claims.preferred_username || claims.name || claims.sub || "Analyst",
    roles: Array.isArray(roles) ? roles : []
  };
}

export function signOut() {
  return keycloak.logout({ redirectUri: window.location.origin });
}
