"""
LOCR Attestation Integration Tests.

Covers:
  1. Token issuance with correct payload convention
  2. Local verification path (valid, tampered, wrong UID, untrusted issuer)
  3. Remote verification path (endpoint simulation)
  4. Registry extension (attestEndpoint / issuerPublicKey present and absent)
  5. Cross-issuer: structurally identical tokens from different issuers

Run with:
    cd /home/andjesse/maestro-sdk/runtime
    python -m pytest /home/andjesse/locr/tests/test_locr_attestation.py -v
"""

import sys
import time
import json
from pathlib import Path
from unittest.mock import patch

import pytest

# Ensure maestro-sdk runtime is importable
sys.path.insert(0, str(Path(__file__).parent.parent.parent / "maestro-sdk" / "runtime"))
# Ensure locr is importable
sys.path.insert(0, str(Path(__file__).parent.parent))

from nacl.signing import SigningKey
from maestro_crypto import generate_key_pair

from maestro.tokens import issue_token, validate_token, canonical_json

from locr.attest import attest_credential
from locr.verify import verify_attestation_local, verify_attestation_remote
from locr.registry import make_entry, lookup_uid, DEFAULT_REGISTRY


# ──────────────────────────────────────────────
# Fixtures
# ──────────────────────────────────────────────

@pytest.fixture
def keys_taskmaster():
    """Generate a keypair for taskmaster issuer."""
    return generate_key_pair()


@pytest.fixture
def keys_worklord():
    """Generate a keypair for worklord issuer — cross-issuer tests."""
    return generate_key_pair()


@pytest.fixture
def mock_registry_tm(keys_taskmaster):
    """Mock Maestro registry with taskmaster."""
    return [{"agentId": "taskmaster", "publicKey": keys_taskmaster["public_key"]}]


@pytest.fixture
def mock_registry_both(keys_taskmaster, keys_worklord):
    """Mock Maestro registry with both taskmaster and worklord."""
    return [
        {"agentId": "taskmaster", "publicKey": keys_taskmaster["public_key"]},
        {"agentId": "worklord", "publicKey": keys_worklord["public_key"]},
    ]


@pytest.fixture
def valid_attestation(keys_taskmaster, mock_registry_tm):
    """A valid LOCR credential_attestation token."""
    with patch("maestro.tokens._load_registry", return_value=mock_registry_tm):
        return attest_credential(
            wallet="0xabc123",
            credential_uid="a3k9m2",
            issuer_id="taskmaster",
            issuer_private_key_hex=keys_taskmaster["private_key"],
            issuer_public_key_hex=keys_taskmaster["public_key"],
            issued_because="30x 5-star web-design completions",
            evidence_url="https://api.taskmaster.tech/verify?wallet=0xabc123&uid=a3k9m2",
        )


# ──────────────────────────────────────────────
# 1. Token Issuance with Correct Payload Convention
# ──────────────────────────────────────────────

class TestTokenIssuance:
    """Token issuance follows the LOCR credential_attestation convention."""

    def test_payload_type_is_credential_attestation(self, valid_attestation):
        """payload.type must be "credential_attestation"."""
        assert valid_attestation["payload"]["type"] == "credential_attestation"

    def test_payload_credential_uid(self, valid_attestation):
        """payload.credential_uid must match the requested UID."""
        assert valid_attestation["payload"]["credential_uid"] == "a3k9m2"

    def test_payload_wallet(self, valid_attestation):
        """payload.wallet must match the wallet address."""
        assert valid_attestation["payload"]["wallet"] == "0xabc123"

    def test_payload_issued_because(self, valid_attestation):
        """payload.issued_because is included when provided."""
        assert valid_attestation["payload"]["issued_because"] == "30x 5-star web-design completions"

    def test_payload_evidence_url(self, valid_attestation):
        """payload.evidence_url is included when provided."""
        assert valid_attestation["payload"]["evidence_url"].startswith("https://api.taskmaster.tech/verify")

    def test_payload_optional_fields_omitted(self, keys_taskmaster, mock_registry_tm):
        """When optional fields are not provided, they are absent from payload."""
        with patch("maestro.tokens._load_registry", return_value=mock_registry_tm):
            token = attest_credential(
                wallet="0xdef456",
                credential_uid="z1y2x3",
                issuer_id="taskmaster",
                issuer_private_key_hex=keys_taskmaster["private_key"],
                issuer_public_key_hex=keys_taskmaster["public_key"],
            )
        assert "issued_because" not in token["payload"]
        assert "evidence_url" not in token["payload"]
        # Required fields still present
        assert token["payload"]["type"] == "credential_attestation"
        assert token["payload"]["credential_uid"] == "z1y2x3"

    def test_issuer_id_set_correctly(self, valid_attestation):
        """issuer_id on the token matches the issuer."""
        assert valid_attestation["issuer_id"] == "taskmaster"

    def test_bearer_id_defaults_to_wallet(self, keys_taskmaster, mock_registry_tm):
        """When bearer_id is not specified, it defaults to wallet address."""
        with patch("maestro.tokens._load_registry", return_value=mock_registry_tm):
            token = attest_credential(
                wallet="0xwallet777",
                credential_uid="a3k9m2",
                issuer_id="taskmaster",
                issuer_private_key_hex=keys_taskmaster["private_key"],
                issuer_public_key_hex=keys_taskmaster["public_key"],
            )
        assert token["bearer_id"] == "0xwallet777"

    def test_bearer_id_override(self, keys_taskmaster, mock_registry_tm):
        """When bearer_id is specified, it overrides wallet default."""
        with patch("maestro.tokens._load_registry", return_value=mock_registry_tm):
            token = attest_credential(
                wallet="0xwallet777",
                credential_uid="a3k9m2",
                issuer_id="taskmaster",
                issuer_private_key_hex=keys_taskmaster["private_key"],
                issuer_public_key_hex=keys_taskmaster["public_key"],
                bearer_id="agent-47",
            )
        assert token["bearer_id"] == "agent-47"

    def test_token_has_maestro_protocol_fields(self, valid_attestation):
        """Attestation token includes all Maestro protocol fields."""
        required = [
            "token_id", "version", "issuer_id", "bearer_id",
            "issuer_public_key", "payload", "expiry", "issued_at",
            "nonce", "signature",
        ]
        for field in required:
            assert field in valid_attestation, f"Missing protocol field: {field}"

    def test_attest_re_exports_issue_token(self):
        """locr.attest re-exports issue_token from maestro.tokens."""
        from locr.attest import issue_token as re_exported
        from maestro.tokens import issue_token as original
        assert re_exported is original


# ──────────────────────────────────────────────
# 2. Local Verification Path
# ──────────────────────────────────────────────

class TestLocalVerification:
    """Local (token-only) verification of LOCR attestation tokens."""

    def test_valid_token_passes_local(self, valid_attestation, mock_registry_tm):
        """A valid attestation token passes all local verification steps."""
        with patch("maestro.tokens._load_registry", return_value=mock_registry_tm):
            ok, reason = verify_attestation_local(
                token=valid_attestation,
                trusted_issuers={"taskmaster"},
                required_uid="a3k9m2",
            )
        assert ok, f"Expected valid, got: {reason}"

    def test_tampered_payload_fails(self, valid_attestation, mock_registry_tm):
        """Tampered payload invalidates the signature (caught by primitive)."""
        tampered = valid_attestation.copy()
        tampered["payload"] = {
            "type": "credential_attestation",
            "credential_uid": "different_uid",
            "wallet": "0xabc123",
        }
        with patch("maestro.tokens._load_registry", return_value=mock_registry_tm):
            ok, reason = verify_attestation_local(
                token=tampered,
                trusted_issuers={"taskmaster"},
                required_uid="a3k9m2",
            )
        assert not ok
        assert "invalid_signature" in reason

    def test_wrong_credential_uid_fails(self, keys_taskmaster, mock_registry_tm):
        """Token with a different credential_uid than what the Venue requires is rejected."""
        with patch("maestro.tokens._load_registry", return_value=mock_registry_tm):
            token = attest_credential(
                wallet="0xabc123",
                credential_uid="z1y2x3",
                issuer_id="taskmaster",
                issuer_private_key_hex=keys_taskmaster["private_key"],
                issuer_public_key_hex=keys_taskmaster["public_key"],
            )
        with patch("maestro.tokens._load_registry", return_value=mock_registry_tm):
            ok, reason = verify_attestation_local(
                token=token,
                trusted_issuers={"taskmaster"},
                required_uid="a3k9m2",  # Venue requires a3k9m2, token has z1y2x3
            )
        assert not ok
        assert reason == "wrong_credential"

    def test_untrusted_issuer_fails(self, valid_attestation, mock_registry_tm):
        """Token from an issuer the Venue doesn't trust is rejected."""
        with patch("maestro.tokens._load_registry", return_value=mock_registry_tm):
            ok, reason = verify_attestation_local(
                token=valid_attestation,
                trusted_issuers={"worklord"},  # Venue only trusts worklord, not taskmaster
                required_uid="a3k9m2",
            )
        assert not ok
        assert reason == "untrusted_issuer"

    def test_wrong_payload_type_fails(self, keys_taskmaster, mock_registry_tm):
        """Token with payload.type != "credential_attestation" is rejected."""
        with patch("maestro.tokens._load_registry", return_value=mock_registry_tm):
            token = issue_token(
                bearer_id="agent-47",
                payload={"access": "read"},  # No "type" field at all
                issuer_id="taskmaster",
                issuer_private_key_hex=keys_taskmaster["private_key"],
                issuer_public_key_hex=keys_taskmaster["public_key"],
            )
        with patch("maestro.tokens._load_registry", return_value=mock_registry_tm):
            ok, reason = verify_attestation_local(
                token=token,
                trusted_issuers={"taskmaster"},
                required_uid="a3k9m2",
            )
        assert not ok
        assert reason == "not_a_credential_attestation"

    def test_expired_token_fails_locally(self, keys_taskmaster, mock_registry_tm):
        """An expired attestation token fails local validation."""
        very_soon = int(time.time()) + 1
        with patch("maestro.tokens._load_registry", return_value=mock_registry_tm):
            token = attest_credential(
                wallet="0xabc123",
                credential_uid="a3k9m2",
                issuer_id="taskmaster",
                issuer_private_key_hex=keys_taskmaster["private_key"],
                issuer_public_key_hex=keys_taskmaster["public_key"],
                expiry=very_soon,
            )
        # Wait for token to expire
        time.sleep(1.1)
        with patch("maestro.tokens._load_registry", return_value=mock_registry_tm):
            ok, reason = verify_attestation_local(
                token=token,
                trusted_issuers={"taskmaster"},
                required_uid="a3k9m2",
            )
        assert not ok
        assert "expired" in reason

    def test_revoked_token_fails_locally(self, keys_taskmaster, mock_registry_tm):
        """A revoked attestation token fails local validation."""
        with patch("maestro.tokens._load_registry", return_value=mock_registry_tm):
            token = attest_credential(
                wallet="0xabc123",
                credential_uid="a3k9m2",
                issuer_id="taskmaster",
                issuer_private_key_hex=keys_taskmaster["private_key"],
                issuer_public_key_hex=keys_taskmaster["public_key"],
            )
        revoked_set = {token["token_id"]}
        with patch("maestro.tokens._load_registry", return_value=mock_registry_tm):
            ok, reason = verify_attestation_local(
                token=token,
                trusted_issuers={"taskmaster"},
                required_uid="a3k9m2",
                revocation_lists={"taskmaster": revoked_set},
            )
        assert not ok
        assert "revoked" in reason


# ──────────────────────────────────────────────
# 3. Remote Verification Path
# ──────────────────────────────────────────────

class TestRemoteVerification:
    """Remote (endpoint) verification of LOCR credentials."""

    def test_remote_valid_response(self):
        """Remote endpoint returning {valid: true} passes verification."""
        def mock_http_get(url):
            return json.dumps({"valid": True})

        ok, reason = verify_attestation_remote(
            verify_endpoint="https://api.taskmaster.tech/verify",
            wallet="0xabc123",
            uid="a3k9m2",
            http_get=mock_http_get,
        )
        assert ok, f"Expected valid, got: {reason}"
        assert reason == ""

    def test_remote_invalid_response(self):
        """Remote endpoint returning {valid: false} fails verification."""
        def mock_http_get(url):
            return json.dumps({"valid": False})

        ok, reason = verify_attestation_remote(
            verify_endpoint="https://api.taskmaster.tech/verify",
            wallet="0xabc123",
            uid="a3k9m2",
            http_get=mock_http_get,
        )
        assert not ok
        assert reason == "remote_verification_failed"

    def test_remote_error_response(self):
        """Remote endpoint error returns remote_error reason."""
        def mock_http_get(url):
            raise ConnectionError("Endpoint unreachable")

        ok, reason = verify_attestation_remote(
            verify_endpoint="https://api.taskmaster.tech/verify",
            wallet="0xabc123",
            uid="a3k9m2",
            http_get=mock_http_get,
        )
        assert not ok
        assert "remote_error" in reason

    def test_remote_url_includes_query_params(self):
        """The URL passed to http_get includes wallet and uid."""
        captured_url = None

        def mock_http_get(url):
            nonlocal captured_url
            captured_url = url
            return json.dumps({"valid": True})

        verify_attestation_remote(
            verify_endpoint="https://api.taskmaster.tech/verify",
            wallet="0xabc123",
            uid="a3k9m2",
            http_get=mock_http_get,
        )
        assert "wallet=0xabc123" in captured_url
        assert "uid=a3k9m2" in captured_url
        assert captured_url.startswith("https://api.taskmaster.tech/verify?")


# ──────────────────────────────────────────────
# 4. Registry Extension
# ──────────────────────────────────────────────

class TestRegistryExtension:
    """Registry entries support optional attestEndpoint and issuerPublicKey."""

    def test_entry_without_optional_fields(self):
        """Legacy entries without new fields are valid."""
        entry = make_entry(
            uid="a3k9m2",
            issuer="taskmaster",
            verifyEndpoint="https://api.taskmaster.tech/verify",
            category="development",
            id="web-designer-bronze",
            name="Web Designer (Bronze)",
        )
        assert entry["uid"] == "a3k9m2"
        assert "attestEndpoint" not in entry
        assert "issuerPublicKey" not in entry

    def test_entry_with_attest_endpoint(self):
        """Entry with attestEndpoint includes the field."""
        entry = make_entry(
            uid="a3k9m2",
            issuer="taskmaster",
            verifyEndpoint="https://api.taskmaster.tech/verify",
            category="development",
            id="web-designer-bronze",
            name="Web Designer (Bronze)",
            attestEndpoint="https://api.taskmaster.tech/attest",
        )
        assert entry["attestEndpoint"] == "https://api.taskmaster.tech/attest"
        assert "issuerPublicKey" not in entry

    def test_entry_with_issuer_public_key(self):
        """Entry with issuerPublicKey includes the field."""
        fake_key = "ab" * 32  # 64 hex chars
        entry = make_entry(
            uid="a3k9m2",
            issuer="taskmaster",
            verifyEndpoint="https://api.taskmaster.tech/verify",
            category="development",
            id="web-designer-bronze",
            name="Web Designer (Bronze)",
            issuerPublicKey=fake_key,
        )
        assert entry["issuerPublicKey"] == fake_key
        assert "attestEndpoint" not in entry

    def test_entry_with_both_optional_fields(self):
        """Entry with both optional fields includes both."""
        fake_key = "cd" * 32
        entry = make_entry(
            uid="a3k9m2",
            issuer="taskmaster",
            verifyEndpoint="https://api.taskmaster.tech/verify",
            category="development",
            id="web-designer-bronze",
            name="Web Designer (Bronze)",
            attestEndpoint="https://api.taskmaster.tech/attest",
            issuerPublicKey=fake_key,
        )
        assert entry["attestEndpoint"] == "https://api.taskmaster.tech/attest"
        assert entry["issuerPublicKey"] == fake_key

    def test_legacy_fields_unchanged(self):
        """Original registry fields are present and unmodified."""
        entry = make_entry(
            uid="a3k9m2",
            issuer="taskmaster",
            verifyEndpoint="https://api.taskmaster.tech/verify",
            category="development",
            id="web-designer-bronze",
            name="Web Designer (Bronze)",
        )
        assert entry["uid"] == "a3k9m2"
        assert entry["issuer"] == "taskmaster"
        assert entry["verifyEndpoint"] == "https://api.taskmaster.tech/verify"
        assert entry["category"] == "development"
        assert entry["id"] == "web-designer-bronze"
        assert entry["name"] == "Web Designer (Bronze)"

    def test_lookup_uid_finds_entry(self):
        """lookup_uid finds a credential by UID."""
        registry = [
            make_entry(uid="a3k9m2", issuer="taskmaster",
                       verifyEndpoint="https://tm.tech/verify",
                       category="development", id="wdb", name="Web Designer Bronze"),
            make_entry(uid="z1y2x3", issuer="worklord",
                       verifyEndpoint="https://wl.tech/verify",
                       category="operations", id="pm", name="Project Manager"),
        ]
        found = lookup_uid(registry, "z1y2x3")
        assert found is not None
        assert found["issuer"] == "worklord"

    def test_lookup_uid_returns_none_for_missing(self):
        """lookup_uid returns None when UID is not in registry."""
        registry = [
            make_entry(uid="a3k9m2", issuer="taskmaster",
                       verifyEndpoint="https://tm.tech/verify",
                       category="development", id="wdb", name="Web Designer Bronze"),
        ]
        assert lookup_uid(registry, "nonexistent") is None


# ──────────────────────────────────────────────
# 5. Cross-Issuer: Identical Structure from Different Issuers
# ──────────────────────────────────────────────

class TestCrossIssuerInteroperability:
    """Structurally identical tokens from different issuers."""

    def test_same_payload_different_issuers(self, keys_taskmaster, keys_worklord, mock_registry_both):
        """Two issuers can issue tokens for the same credential_uid.
        Structural format is identical — only issuer differs."""
        with patch("maestro.tokens._load_registry", return_value=mock_registry_both):
            tm_token = attest_credential(
                wallet="0xabc123",
                credential_uid="a3k9m2",
                issuer_id="taskmaster",
                issuer_private_key_hex=keys_taskmaster["private_key"],
                issuer_public_key_hex=keys_taskmaster["public_key"],
            )
            wl_token = attest_credential(
                wallet="0xabc123",
                credential_uid="a3k9m2",
                issuer_id="worklord",
                issuer_private_key_hex=keys_worklord["private_key"],
                issuer_public_key_hex=keys_worklord["public_key"],
            )

        # Same payload structure
        assert tm_token["payload"]["type"] == wl_token["payload"]["type"]
        assert tm_token["payload"]["credential_uid"] == wl_token["payload"]["credential_uid"]
        assert tm_token["payload"]["wallet"] == wl_token["payload"]["wallet"]

        # Different issuers
        assert tm_token["issuer_id"] == "taskmaster"
        assert wl_token["issuer_id"] == "worklord"
        assert tm_token["signature"] != wl_token["signature"]

    def test_venue_trusts_one_not_other(self, keys_taskmaster, keys_worklord, mock_registry_both):
        """A Venue can accept taskmaster's token and reject worklord's, or vice versa."""
        with patch("maestro.tokens._load_registry", return_value=mock_registry_both):
            tm_token = attest_credential(
                wallet="0xabc123",
                credential_uid="a3k9m2",
                issuer_id="taskmaster",
                issuer_private_key_hex=keys_taskmaster["private_key"],
                issuer_public_key_hex=keys_taskmaster["public_key"],
            )
            wl_token = attest_credential(
                wallet="0xabc123",
                credential_uid="a3k9m2",
                issuer_id="worklord",
                issuer_private_key_hex=keys_worklord["private_key"],
                issuer_public_key_hex=keys_worklord["public_key"],
            )

        # Venue only trusts taskmaster
        with patch("maestro.tokens._load_registry", return_value=mock_registry_both):
            ok1, r1 = verify_attestation_local(tm_token, trusted_issuers={"taskmaster"}, required_uid="a3k9m2")
            ok2, r2 = verify_attestation_local(wl_token, trusted_issuers={"taskmaster"}, required_uid="a3k9m2")
        assert ok1
        assert not ok2
        assert r2 == "untrusted_issuer"

    def test_cross_issuers_different_wallets(self, keys_taskmaster, keys_worklord, mock_registry_both):
        """Different issuers can attest different wallets for the same credential."""
        with patch("maestro.tokens._load_registry", return_value=mock_registry_both):
            tm_token = attest_credential(
                wallet="0xaaa111",
                credential_uid="a3k9m2",
                issuer_id="taskmaster",
                issuer_private_key_hex=keys_taskmaster["private_key"],
                issuer_public_key_hex=keys_taskmaster["public_key"],
            )
            wl_token = attest_credential(
                wallet="0xbbb222",
                credential_uid="a3k9m2",
                issuer_id="worklord",
                issuer_private_key_hex=keys_worklord["private_key"],
                issuer_public_key_hex=keys_worklord["public_key"],
            )

        assert tm_token["payload"]["wallet"] == "0xaaa111"
        assert wl_token["payload"]["wallet"] == "0xbbb222"
        assert tm_token["payload"]["credential_uid"] == wl_token["payload"]["credential_uid"]