from __future__ import annotations

import hashlib
import hmac
import json
import os
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey

import jwt


def normalise_pem(value: str) -> str:
    """Accept PEM material from an environment variable or an escaped-newline secret."""
    return value.strip().replace("\\n", "\n")

def load_key_material(value: str, file_path: str, setting_name: str) -> str:
    """Load PEM material directly or from a protected file path."""
    if file_path.strip():
        path = Path(file_path).expanduser()
        try:
            if "PRIVATE_KEY" in setting_name and os.name != "nt":
                file_mode = path.stat().st_mode & 0o777
                if file_mode & 0o077:
                    raise RuntimeError(f"{setting_name} file permissions must not allow group or other access.")
            return normalise_pem(path.read_text(encoding="utf-8"))
        except OSError as exc:
            raise RuntimeError(f"{setting_name} file could not be read.") from exc
    return normalise_pem(value)


def require_private_key(value: str, setting_name: str) -> str:
    pem = normalise_pem(value)
    if not pem:
        raise RuntimeError(f"{setting_name} must be configured; refusing to use an insecure default.")
    if "PRIVATE KEY" not in pem:
        raise RuntimeError(f"{setting_name} must contain a PEM private key.")
    try:
        key = serialization.load_pem_private_key(pem.encode("utf-8"), password=None)
    except (TypeError, ValueError) as exc:
        raise RuntimeError(f"{setting_name} is not a valid PEM private key.") from exc
    if not isinstance(key, RSAPrivateKey) or key.key_size < 2048:
        raise RuntimeError(f"{setting_name} must be an RSA private key of at least 2048 bits.")
    return pem


def require_public_key(value: str, setting_name: str) -> str:
    pem = normalise_pem(value)
    if not pem:
        raise RuntimeError(f"{setting_name} must be configured; refusing to trust an unpinned signer.")
    if "PUBLIC KEY" not in pem:
        raise RuntimeError(f"{setting_name} must contain a PEM public key.")
    try:
        key = serialization.load_pem_public_key(pem.encode("utf-8"))
    except (TypeError, ValueError) as exc:
        raise RuntimeError(f"{setting_name} is not a valid PEM public key.") from exc
    if not isinstance(key, RSAPublicKey) or key.key_size < 2048:
        raise RuntimeError(f"{setting_name} must be an RSA public key of at least 2048 bits.")
    return pem


def validate_rsa_key_pair(private_key: str, public_key: str, purpose: str) -> None:
    """Fail startup if the configured signing key and verifier key do not form a pair."""
    try:
        probe = jwt.encode(
            {"iss": "veritas-key-check", "aud": purpose, "probe": "ok"},
            require_private_key(private_key, f"{purpose} private key"),
            algorithm="RS256",
        )
        claims = jwt.decode(
            probe,
            require_public_key(public_key, f"{purpose} public key"),
            algorithms=["RS256"],
            issuer="veritas-key-check",
            audience=purpose,
        )
        if claims.get("probe") != "ok":
            raise RuntimeError(f"{purpose} key-pair validation failed.")
    except (jwt.PyJWTError, TypeError, ValueError) as exc:
        raise RuntimeError(f"{purpose} private and public keys do not match.") from exc


def issue_execution_permit(
    private_key: str,
    *,
    reviewer: str,
    approval_method: str,
    change_id: str,
    action: str,
    risk_level: str,
    run_id: str,
    lifetime_seconds: int = 180,
    review_comment: str = "",
) -> str:
    """Issue a short-lived, signed, action-scoped permit for one MCP mutation."""
    if not 1 <= lifetime_seconds <= 600:
        raise ValueError("Execution permit lifetime must be between 1 and 600 seconds.")
    if approval_method not in {"human", "low_risk_policy"}:
        raise ValueError("Unsupported approval method.")
    if approval_method == "human" and not reviewer.strip():
        raise ValueError("A reviewer identity is required for human approval.")
    if approval_method == "low_risk_policy" and risk_level.lower() != "low":
        raise ValueError("Automatic execution permits are restricted to low-risk changes.")
    now = datetime.now(UTC)
    claims = {
        "iss": "veritas-api",
        "aud": "veritas-mcp",
        "sub": reviewer,
        "approval_method": approval_method,
        "review_comment_sha256": hashlib.sha256(review_comment.encode("utf-8")).hexdigest(),
        "change_id": change_id,
        "action": action,
        "risk_level": risk_level.lower(),
        "run_id": run_id,
        "jti": str(uuid.uuid4()),
        "iat": now,
        "nbf": now,
        "exp": now + timedelta(seconds=lifetime_seconds),
    }
    return jwt.encode(claims, require_private_key(private_key, "VERITAS_APPROVAL_PRIVATE_KEY"), algorithm="RS256")


def verify_execution_permit(
    token: str,
    public_key: str,
    *,
    change_id: str,
    action: str,
    risk_level: str,
    idempotency_key: str,
    review_comment: str = "",
) -> dict[str, Any]:
    """Verify issuer, audience, expiry and exact change scope before any database mutation."""
    try:
        claims = jwt.decode(
            token,
            require_public_key(public_key, "VERITAS_APPROVAL_PUBLIC_KEY"),
            algorithms=["RS256"],
            issuer="veritas-api",
            audience="veritas-mcp",
            options={"require": ["exp", "iat", "nbf", "jti", "sub", "change_id", "action", "risk_level", "run_id", "approval_method", "review_comment_sha256"]},
        )
    except (jwt.PyJWTError, RuntimeError) as exc:
        raise PermissionError("Execution permit is missing, invalid, expired or untrusted.") from exc

    expected_key = f"{claims['run_id']}:{change_id}"
    if (
        claims.get("change_id") != change_id
        or claims.get("action") != action
        or claims.get("risk_level") != risk_level.lower()
        or idempotency_key != expected_key
        or claims.get("review_comment_sha256") != hashlib.sha256(review_comment.encode("utf-8")).hexdigest()
    ):
        raise PermissionError("Execution permit scope does not match the requested mutation.")
    if risk_level.lower() != "low" and claims.get("approval_method") != "human":
        raise PermissionError("This risk level requires an authenticated human approval.")
    if risk_level.lower() == "low" and claims.get("approval_method") not in {"human", "low_risk_policy"}:
        raise PermissionError("No acceptable approval method was supplied.")
    if claims.get("approval_method") == "low_risk_policy" and claims.get("sub") != "policy:low-risk":
        raise PermissionError("Automatic approval principal is invalid.")
    if claims.get("approval_method") == "human" and not str(claims.get("sub", "")).strip():
        raise PermissionError("Human reviewer identity is missing.")
    return claims


def resolve_api_principal(token: str, configured_tokens_json: str) -> str:
    """Resolve a bearer token to a server-configured reviewer identity."""
    try:
        token_map = json.loads(configured_tokens_json)
    except json.JSONDecodeError as exc:
        raise RuntimeError("VERITAS_API_TOKENS_JSON must be a JSON object of identity-to-token entries.") from exc
    if not isinstance(token_map, dict) or not token_map:
        raise RuntimeError("VERITAS_API_TOKENS_JSON must define at least one API identity.")
    for identity, expected in token_map.items():
        if isinstance(identity, str) and isinstance(expected, str) and hmac.compare_digest(token, expected):
            return identity
    raise PermissionError("Bearer token is not recognised.")
