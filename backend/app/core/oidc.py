"""OIDC access-token validation and analyst role authorization."""
from functools import lru_cache
from typing import Any

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jwt import PyJWKClient
from jwt.exceptions import InvalidTokenError, PyJWKClientError

from .config import OIDC_AUDIENCE, OIDC_ISSUER_URL, OIDC_JWKS_URL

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


def verify_access_token(token: str) -> dict[str, Any]:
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
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Bearer access token required",
            headers={"WWW-Authenticate": "Bearer"},
        )

    claims = verify_access_token(credentials.credentials)
    realm_access = claims.get("realm_access")
    roles = realm_access.get("roles") if isinstance(realm_access, dict) else None
    if not isinstance(roles, list) or not {"analyst", "admin"}.intersection(roles):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="The analyst or admin realm role is required",
        )
    return claims


def require_admin(claims: dict[str, Any] = Depends(require_analyst)) -> dict[str, Any]:
    realm_access = claims.get("realm_access")
    roles = realm_access.get("roles") if isinstance(realm_access, dict) else None
    if not isinstance(roles, list) or "admin" not in roles:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                            detail="The admin realm role is required")
    return claims


def require_viewer(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
) -> dict[str, Any]:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED,
                            detail="Bearer access token required",
                            headers={"WWW-Authenticate": "Bearer"})
    claims = verify_access_token(credentials.credentials)
    realm_access = claims.get("realm_access")
    roles = realm_access.get("roles") if isinstance(realm_access, dict) else None
    if not isinstance(roles, list) or not {"viewer", "analyst", "approver", "admin"}.intersection(roles):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                            detail="A CyberCore realm role is required")
    return claims


def require_approver(claims: dict[str, Any] = Depends(require_viewer)) -> dict[str, Any]:
    realm_access = claims.get("realm_access")
    roles = realm_access.get("roles") if isinstance(realm_access, dict) else None
    if not isinstance(roles, list) or not {"approver", "admin"}.intersection(roles):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                            detail="The approver or admin realm role is required")
    return claims
