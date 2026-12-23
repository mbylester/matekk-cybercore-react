"""OIDC access-token validation and analyst role authorization."""
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from typing import Any

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jwt import PyJWKClient
from jwt.exceptions import InvalidTokenError, PyJWKClientError

from .config import (
    DEMO_AUTH,
    DEMO_AUTH_GROUPS,
    DEMO_AUTH_ROLES,
    DEMO_AUTH_USERNAME,
    OIDC_AUDIENCE,
    OIDC_ISSUER_URL,
    OIDC_JWKS_URL,
)

_bearer_scheme = HTTPBearer(auto_error=False)


@lru_cache(maxsize=1)
def _jwks_client(jwks_url: str) -> PyJWKClient:
    return PyJWKClient(
        jwks_url,
        cache_keys=True,
        cache_jwk_set=True,
        lifespan=300,
        timeout=5,
    )


def _dev_claims() -> dict[str, Any]:
    expires_at = datetime.now(timezone.utc) + timedelta(hours=12)
    return {
        "sub": "local-demo-user",
        "preferred_username": DEMO_AUTH_USERNAME,
        "name": DEMO_AUTH_USERNAME.replace("-", " ").title(),
        "iss": "local-dev",
        "aud": OIDC_AUDIENCE or "cybercore-api",
        "exp": int(expires_at.timestamp()),
        "iat": int(datetime.now(timezone.utc).timestamp()),
        "realm_access": {"roles": list(DEMO_AUTH_ROLES)},
        "groups": list(DEMO_AUTH_GROUPS),
    }


def _demo_auth_enabled() -> bool:
    return bool(DEMO_AUTH)


def token_roles(claims: dict[str, Any]) -> set[str]:
    roles: set[str] = set()
    realm = claims.get("realm_access")
    if isinstance(realm, dict) and isinstance(realm.get("roles"), list):
        roles.update(str(role) for role in realm["roles"])
    if isinstance(claims.get("roles"), list):
        roles.update(str(role) for role in claims["roles"])
    resources = claims.get("resource_access")
    if isinstance(resources, dict):
        for resource in resources.values():
            if isinstance(resource, dict) and isinstance(resource.get("roles"), list):
                roles.update(str(role) for role in resource["roles"])
    return roles


# These roles work the whole queue, so they see every agent. This assumes one
# team per deployment. Any other role, such as agent-owner, sees only the agents
# it owns.
TEAM_VIEW_ROLES = frozenset({"admin", "analyst", "approver", "viewer"})


def has_team_view(claims: dict[str, Any]) -> bool:
    return bool(TEAM_VIEW_ROLES & token_roles(claims))


def verify_access_token(token: str) -> dict[str, Any]:
    if _demo_auth_enabled():
        token_value = (token or "").strip()
        if not token_value or token_value in {"demo-token", "local-demo-token"}:
            return _dev_claims()

    if not OIDC_ISSUER_URL or not OIDC_AUDIENCE:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="OIDC issuer and audience must be configured",
        )

    try:
        jwks_url = OIDC_JWKS_URL or (
            f"{OIDC_ISSUER_URL}/protocol/openid-connect/certs"
        )
        signing_key = _jwks_client(jwks_url).get_signing_key_from_jwt(token)
    except PyJWKClientError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Could not retrieve OIDC signing keys",
        ) from exc
    except InvalidTokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired access token",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    try:
        claims = jwt.decode(
            token,
            signing_key.key,
            algorithms=["RS256"],
            audience=OIDC_AUDIENCE,
            issuer=OIDC_ISSUER_URL,
            options={"require": ["exp", "iat", "iss", "aud", "sub"]},
        )
    except InvalidTokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired access token",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc
    return claims


def require_analyst(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
) -> dict[str, Any]:
    """Write access: only analyst and admin. Read routes use require_viewer."""
    if _demo_auth_enabled() and (
        credentials is None
        or credentials.scheme.lower() != "bearer"
        or credentials.credentials in {"demo-token", "local-demo-token"}
    ):
        return _dev_claims()
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Bearer access token required",
            headers={"WWW-Authenticate": "Bearer"},
        )

    claims = verify_access_token(credentials.credentials)
    roles = token_roles(claims)
    if not {"analyst", "admin"}.intersection(roles):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="The analyst or admin realm role is required",
        )
    return claims


def require_admin(claims: dict[str, Any] = Depends(require_analyst)) -> dict[str, Any]:
    if "admin" not in token_roles(claims):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                            detail="The admin realm role is required")
    return claims


async def require_scoped_analyst(claims: dict[str, Any] = Depends(require_analyst)):
    """Require an identity; request middleware applies its row ownership scope."""
    return claims


def require_viewer(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
) -> dict[str, Any]:
    if _demo_auth_enabled() and (
        credentials is None
        or credentials.scheme.lower() != "bearer"
        or credentials.credentials in {"demo-token", "local-demo-token"}
    ):
        return _dev_claims()
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED,
                            detail="Bearer access token required",
                            headers={"WWW-Authenticate": "Bearer"})
    claims = verify_access_token(credentials.credentials)
    roles = token_roles(claims)
    if not {"viewer", "agent-owner", "analyst", "approver", "admin"}.intersection(roles):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                            detail="A CyberCore realm role is required")
    return claims


async def require_scoped_viewer(claims: dict[str, Any] = Depends(require_viewer)):
    """Read-only access; request middleware applies its row ownership scope."""
    return claims


def require_approver(claims: dict[str, Any] = Depends(require_viewer)) -> dict[str, Any]:
    if not {"approver", "admin"}.intersection(token_roles(claims)):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                            detail="The approver or admin realm role is required")
    return claims
