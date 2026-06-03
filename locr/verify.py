"""
LOCR Verification Module — Local + Remote verification paths.

Two-path verification for LOCR credential attestation tokens:

  1. LOCAL (token-only): Uses maestro.tokens.validate_token for cryptographic
     integrity, then checks issuer trust, payload type, and credential UID.
     No HTTP calls needed — the issuer already signed it.

  2. REMOTE (endpoint fallback): Calls the issuer's verifyEndpoint for a
     live status check.  Use when the public key is unavailable, the token
     is expired, or revocation is suspected.

This module is a CONSUMER of the Maestro token primitive.  It does not define
token schema or validation logic — only LOCR-specific payload conventions and
issuer trust checks on top of the primitive.
"""

from typing import Optional, Callable
import urllib.request
import json

from maestro.tokens import validate_token  # noqa: F401


def verify_attestation_local(
    token: dict,
    trusted_issuers: set,
    required_uid: str,
    revocation_lists: Optional[dict] = None,
) -> tuple:
    """Verify a LOCR attestation token locally (no HTTP calls).

    Steps:
        1. Validate the Maestro token (signature, expiry, revocation)
        2. Check issuer_id is in the trusted set
        3. Check payload.type == "credential_attestation"
        4. Check payload.credential_uid matches required_uid

    Args:
        token: Maestro token dict with LOCR payload
        trusted_issuers: Set of issuer_id strings this Venue trusts
        required_uid: The credential UID required for this check
        revocation_lists: Optional dict of issuer_id → set of revoked token_ids

    Returns:
        (valid: bool, reason: str) — reason is empty string when valid
    """
    # 1. Maestro token validation (signature, expiry, revocation)
    valid, reason = validate_token(token, revocation_lists=revocation_lists)
    if not valid:
        return False, f"token_invalid:{reason}"

    # 2. Issuer trust
    if token.get("issuer_id") not in trusted_issuers:
        return False, "untrusted_issuer"

    # 3. Payload type convention
    payload = token.get("payload", {})
    if payload.get("type") != "credential_attestation":
        return False, "not_a_credential_attestation"

    # 4. Credential UID match
    if payload.get("credential_uid") != required_uid:
        return False, "wrong_credential"

    return True, ""


def verify_attestation_remote(
    verify_endpoint: str,
    wallet: str,
    uid: str,
    http_get: Optional[Callable] = None,
) -> tuple:
    """Verify a LOCR credential via the issuer's remote endpoint.

    Calls GET {verifyEndpoint}?wallet={wallet}&uid={uid} and expects
    a JSON response {"valid": true} or {"valid": false}.

    Args:
        verify_endpoint: URL of the issuer's verification endpoint
        wallet: Wallet address to verify
        uid: Credential UID to verify
        http_get: Optional callable for HTTP GET (for testing).  Receives
                  a URL string, returns the response body as a string.
                  Defaults to urllib-based GET.

    Returns:
        (valid: bool, reason: str) — reason is empty string when valid
    """
    url = f"{verify_endpoint}?wallet={wallet}&uid={uid}"

    try:
        if http_get is not None:
            body = http_get(url)
        else:
            req = urllib.request.Request(url)
            with urllib.request.urlopen(req, timeout=10) as resp:
                body = resp.read().decode("utf-8")

        data = json.loads(body)
        if data.get("valid") is True:
            return True, ""
        return False, "remote_verification_failed"

    except Exception as exc:
        return False, f"remote_error:{exc}"