import Keycloak from "keycloak-js";

const identityProviderUrl = (import.meta.env.VITE_KEYCLOAK_URL || "http://localhost:8081").replace(/\/+$/, "");
const identityRealm = import.meta.env.VITE_KEYCLOAK_REALM || "cybercore";
const keycloak = new Keycloak({
  url: identityProviderUrl,
  realm: identityRealm,
  clientId: import.meta.env.VITE_KEYCLOAK_CLIENT_ID || "cybercore-web"
});

let initialization;

function getDiscoveryUrl() {
  const normalizedProviderUrl = identityProviderUrl.replace(/\/+$/, "");
  if (/\/realms\//i.test(normalizedProviderUrl)) {
    return `${normalizedProviderUrl}/.well-known/openid-configuration`;
  }
  return `${normalizedProviderUrl}/realms/${encodeURIComponent(identityRealm)}/.well-known/openid-configuration`;
}

export function initializeKeycloak() {
  if (!initialization) {
    initialization = (async () => {
      const discoveryUrl = getDiscoveryUrl();
      const controller = new AbortController();
      const timeout = window.setTimeout(() => controller.abort(), 5000);
      let response;
      try {
        response = await fetch(discoveryUrl, { signal: controller.signal });
      } catch (error) {
        initialization = null;
        const reason = error.name === "AbortError"
          ? "the connection timed out"
          : "the service could not be reached";
        throw new Error(
          `Could not connect to Keycloak at ${identityProviderUrl} (${reason}). ` +
          "Start the local identity service, then retry sign-in."
        );
      } finally {
        window.clearTimeout(timeout);
      }
      if (!response.ok) {
        initialization = null;
        throw new Error(
          `Keycloak returned HTTP ${response.status} for realm "${identityRealm}". ` +
          "Check the identity provider and realm configuration."
        );
      }

      return keycloak.init({
        onLoad: "login-required",
        pkceMethod: "S256",
        checkLoginIframe: false,
        redirectUri: window.location.origin
      });
    })().catch((error) => {
      initialization = null;
      throw error;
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
