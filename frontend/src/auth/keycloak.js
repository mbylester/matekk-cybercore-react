import Keycloak from "keycloak-js";

const identityProviderUrl = (import.meta.env.VITE_KEYCLOAK_URL || "http://localhost:8081").replace(/\/+$/, "");
const identityRealm = import.meta.env.VITE_KEYCLOAK_REALM || "cybercore";

const demoAuthEnabled = () => {
  const mode = (import.meta.env.VITE_AUTH_MODE || import.meta.env.VITE_DEMO_AUTH || "oidc").toString().trim().toLowerCase();
  return ["demo", "local", "true", "1", "yes"].includes(mode);
};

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

const KEYCLOAK_INIT_RETRIES = 3;
const KEYCLOAK_INIT_RETRY_DELAY_MS = 2000;
const KEYCLOAK_INIT_TIMEOUT_MS = 30000;

async function fetchKeycloakDiscovery(discoveryUrl) {
  let lastNetworkError;

  for (let attempt = 1; attempt <= KEYCLOAK_INIT_RETRIES; attempt += 1) {
    const controller = new AbortController();
    const timeout = window.setTimeout(() => controller.abort(), 10000);
    try {
      const response = await fetch(discoveryUrl, { signal: controller.signal });
      if (!response.ok) {
        throw new Error(
          `Keycloak returned HTTP ${response.status} for realm "${identityRealm}". ` +
          "Check the identity provider and realm configuration."
        );
      }
      return response;
    } catch (error) {
      const isNetworkError = error?.name === "AbortError" || error instanceof TypeError;
      if (!isNetworkError) {
        throw error;
      }
      lastNetworkError = error;
      if (attempt < KEYCLOAK_INIT_RETRIES) {
        await new Promise(resolve => window.setTimeout(resolve, KEYCLOAK_INIT_RETRY_DELAY_MS));
      }
    } finally {
      window.clearTimeout(timeout);
    }
  }

  const reason = lastNetworkError?.name === "AbortError"
    ? "the connection timed out"
    : "the service could not be reached";
  throw new Error(
    `Could not connect to Keycloak at ${identityProviderUrl} (${reason}). ` +
    "Start the local identity service, then retry sign-in."
  );
}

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
    initialization = (async () => {
      const discoveryUrl = getDiscoveryUrl();
      await fetchKeycloakDiscovery(discoveryUrl);

      let timeoutId;
      try {
        return await Promise.race([
          keycloak.init({
            onLoad: "login-required",
            pkceMethod: "S256",
            checkLoginIframe: false,
            redirectUri: window.location.origin
          }),
          new Promise((_, reject) => {
            timeoutId = window.setTimeout(() => {
              reject(new Error(
                "Keycloak sign-in initialization timed out. Check that the local Keycloak service is healthy, then retry sign-in."
              ));
            }, KEYCLOAK_INIT_TIMEOUT_MS);
          })
        ]);
      } finally {
        window.clearTimeout(timeoutId);
      }
    })().catch((error) => {
      initialization = null;
      throw error;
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
      sub: "local-demo-user",
      username: getDemoUsername(),
      roles: getDemoRoles()
    };
  }
  const claims = keycloak.tokenParsed || {};
  const roles = claims.realm_access?.roles;
  return {
    sub: claims.sub || "",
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
