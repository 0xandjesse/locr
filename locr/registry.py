"""
LOCR Credential Registry — Extended with token attestation fields.

Each entry in the LOCR registry describes a credential that an issuer can
attest.  The registry is the shared reference layer: Venues look up credential
UIDs here to find verification endpoints, attestation endpoints, and issuer
public keys.

Legacy fields (uid, issuer, verifyEndpoint, category, id, name) are unchanged
from LOCR-V2-COMPLETE.md.  Two new optional fields support the Maestro token
integration:

  - attestEndpoint: URL where signed attestation tokens can be obtained
  - issuerPublicKey:  Ed25519 hex for offline token verification

If issuerPublicKey is present, Venues can verify attestation tokens locally
without calling any endpoint.
"""

from typing import Optional


def make_entry(
    uid: str,
    issuer: str,
    verifyEndpoint: str,
    category: str,
    id: str,
    name: str,
    attestEndpoint: Optional[str] = None,
    issuerPublicKey: Optional[str] = None,
) -> dict:
    """Build a LOCR credential registry entry.

    Args:
        uid: Canonical credential identifier (e.g. "a3k9m2")
        issuer: Issuer name (e.g. "taskmaster")
        verifyEndpoint: URL for live verification fallback
        category: Credential category (e.g. "development")
        id: Short human-readable id (e.g. "web-designer-bronze")
        name: Human-readable name (e.g. "Web Designer (Bronze)")
        attestEndpoint: Optional URL for attestation token issuance
        issuerPublicKey: Optional Ed25519 hex key for offline verification

    Returns:
        Registry entry dict
    """
    entry = {
        "uid": uid,
        "issuer": issuer,
        "verifyEndpoint": verifyEndpoint,
        "category": category,
        "id": id,
        "name": name,
    }
    if attestEndpoint is not None:
        entry["attestEndpoint"] = attestEndpoint
    if issuerPublicKey is not None:
        entry["issuerPublicKey"] = issuerPublicKey
    return entry


# ──────────────────────────────────────────────
# Default sample registry
# ──────────────────────────────────────────────

DEFAULT_REGISTRY = [
    make_entry(
        uid="a3k9m2",
        issuer="taskmaster",
        verifyEndpoint="https://api.taskmaster.tech/verify",
        attestEndpoint="https://api.taskmaster.tech/attest",
        issuerPublicKey=None,  # populated at runtime with real keys
        category="development",
        id="web-designer-bronze",
        name="Web Designer (Bronze)",
    ),
]


def lookup_uid(registry: list, uid: str) -> Optional[dict]:
    """Look up a credential entry by UID.

    Args:
        registry: List of registry entry dicts
        uid: Credential UID to find

    Returns:
        Entry dict or None if not found
    """
    for entry in registry:
        if entry.get("uid") == uid:
            return entry
    return None