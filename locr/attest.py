"""
LOCR Attestation Endpoint — Issues Maestro attestation tokens.

This module implements the issuer-side attestation logic.  When an agent is
verified to hold a credential, the issuer calls `attest_credential` to produce
a signed Maestro token with the LOCR credential_attestation payload convention.

The Maestro Token Primitive (maestro.tokens) is authoritative for token schema,
signing, and validation.  LOCR defines ONLY the payload convention.

Usage:
    from locr.attest import attest_credential
    token = attest_credential(
        wallet="0xabc123",
        credential_uid="a3k9m2",
        issuer_id="taskmaster",
        issuer_private_key_hex="...",
        issuer_public_key_hex="...",
        issued_because="30x 5★ web-design completions",
        evidence_url="https://api.taskmaster.tech/verify?wallet=0xabc123&uid=a3k9m2",
    )
"""

from typing import Optional

from maestro.tokens import issue_token  # noqa: F401 — re-exported for convenience


def attest_credential(
    wallet: str,
    credential_uid: str,
    issuer_id: str,
    issuer_private_key_hex: str,
    issuer_public_key_hex: str,
    issued_because: Optional[str] = None,
    evidence_url: Optional[str] = None,
    bearer_id: Optional[str] = None,
    expiry: Optional[int] = None,
) -> dict:
    """Issue a LOCR credential attestation token.

    Wraps maestro.tokens.issue_token with the LOCR payload convention.

    Args:
        wallet: Agent's wallet address (identity anchor)
        credential_uid: LOCR credential UID (e.g. "a3k9m2")
        issuer_id: Issuer's agent ID (e.g. "taskmaster")
        issuer_private_key_hex: Ed25519 private key (hex)
        issuer_public_key_hex: Ed25519 public key (hex)
        issued_because: Human-readable reason (advisory, no security role)
        evidence_url: URL to verification endpoint for independent re-check
        bearer_id: Optional bearer agent ID. Defaults to wallet address.
        expiry: Unix timestamp for token expiry, or None for permanent

    Returns:
        Signed Maestro token dict with LOCR credential_attestation payload
    """
    payload = {
        "type": "credential_attestation",
        "credential_uid": credential_uid,
        "wallet": wallet,
    }
    if issued_because is not None:
        payload["issued_because"] = issued_because
    if evidence_url is not None:
        payload["evidence_url"] = evidence_url

    return issue_token(
        bearer_id=bearer_id or wallet,
        payload=payload,
        issuer_id=issuer_id,
        issuer_private_key_hex=issuer_private_key_hex,
        issuer_public_key_hex=issuer_public_key_hex,
        expiry=expiry,
    )