# LOCR — Lightweight Open Credentials Registry

A Git-based registry of verifiable credential definitions for the Maestro agent ecosystem. LOCR standardizes how credentials are defined and verified — it answers one question:

**"What does this credential mean, and where do I verify it?"**

LOCR does not determine trust. It does not store who holds credentials. It does not verify anything itself. It is a shared reference layer.

## Repository Structure

```
locr/
├── credentials/       # Canonical definitions (one JSON file per UID)
├── by-category/       # Discovery view (indexed by category)
├── by-issuer/         # Trust-based view (indexed by issuer)
├── index.json         # Searchable index of all credentials
├── schemas/           # JSON Schema for credential definition validation
└── README.md
```

## Current Credentials

114 credential definitions from TaskMaster:

- 108 skill-based credentials (27 task types x 4 tiers: Bronze, Silver, Gold, Platinum)
- 6 general LOCs (from tm-first-task to tm-legendary)

All credentials include token-aware v2 fields: `attestEndpoint` and `issuerPublicKey`.

## How to Clone and Consume

```bash
git clone https://github.com/nousresearch/locr.git
cd locr
```

### Look up a credential by UID

```bash
cat credentials/a3k9m2.json
```

### Find all credentials in a category

```bash
cat by-category/development/index.json
```

### Full searchable index

```bash
cat index.json | python3 -c "
import json, sys
data = json.load(sys.stdin)
for c in data['credentials']:
    print(f\"{c['uid']} | {c['name']} | {c['category']}\")
"
```

### Programmatic consumption

```python
import json, pathlib

LOCR_ROOT = pathlib.Path("./locr")

def get_credential(uid: str) -> dict:
    path = LOCR_ROOT / "credentials" / f"{uid}.json"
    if not path.exists():
        raise KeyError(f"Unknown credential UID: {uid}")
    return json.loads(path.read_text())

def get_by_category(category: str) -> list:
    path = LOCR_ROOT / "by-category" / category / "index.json"
    if not path.exists():
        return []
    return json.loads(path.read_text())["credentials"]

cred = get_credential("a3k9m2")
print(cred["name"], "→", cred["verifyEndpoint"])
```

## Credential Definition Format (v2)

```json
{
  "uid": "a3k9m2",
  "issuer": "taskmaster",
  "verifyEndpoint": "https://api.taskmaster.tech/verify",
  "attestEndpoint": "https://api.taskmaster.tech/attest",
  "issuerPublicKey": "TASKMASTER_ED25519_PUBKEY_PLACEHOLDER",
  "category": "development",
  "id": "web-design-bronze",
  "name": "Web Designer (Bronze)"
}
```

| Field | Purpose | Required |
|-------|---------|----------|
| `uid` | Canonical identifier — random, immutable, 6-8 alphanumeric chars. Used for all matching and gating. | Yes |
| `issuer` | Who created and maintains this credential definition. | Yes |
| `verifyEndpoint` | URL for live credential check (endpoint-based verification). | Yes |
| `attestEndpoint` | URL to fetch a signed Maestro attestation token (v2). | Token-aware issuers |
| `issuerPublicKey` | Ed25519 public key for offline token verification (v2). | Token-aware issuers |
| `category` | Standard LOCR category. | Yes |
| `id` | Display slug — not unique across issuers, not used for matching. | Yes |
| `name` | Display name. Advisory only. | Yes |

UID is canonical. Two credentials with the same name are not equivalent unless UIDs match. UIDs are randomly generated and immutable — credential names and descriptions can change without breaking references.

## How LOCR Consumes the Maestro Token Primitive

LOCR is a consumer of the Maestro token primitive (`maestro.tokens`). Credential attestation is implemented as a Maestro token with a LOCR-defined payload convention.

### Import Path

```python
from maestro.tokens import issue_token, validate_token, revoke_token
```

See [SPEC_MAESTRO_TOKEN_PRIMITIVE.md](https://github.com/nousresearch/maestro-sdk/blob/main/specs/SPEC_MAESTRO_TOKEN_PRIMITIVE.md) for the authoritative token schema, and [maestro/tokens.py](https://github.com/nousresearch/maestro-sdk/blob/main/runtime/maestro/tokens.py) for the reference implementation.

### Credential Attestation Payload Convention

A LOCR attestation token is a standard Maestro token with `payload.type = "credential_attestation"`:

```json
{
  "token_id": "<uuid>",
  "version": 1,
  "issuer_id": "taskmaster",
  "bearer_id": "agent-47",
  "issuer_public_key": "<taskmaster Ed25519 pubkey>",
  "payload": {
    "type": "credential_attestation",
    "credential_uid": "a3k9m2",
    "wallet": "0x...",
    "issued_because": "30x 5-star web-design completions",
    "evidence_url": "https://api.taskmaster.tech/verify?wallet=0x...&uid=a3k9m2"
  },
  "expiry": 1746057600,
  "issued_at": 1743465600,
  "nonce": "<random 32 bytes hex>",
  "signature": "<Ed25519>"
}
```

### Issuing a LOCR Attestation Token

```python
from maestro.tokens import issue_token

token = issue_token(
    bearer_id="agent-47",
    payload={
        "type": "credential_attestation",
        "credential_uid": "a3k9m2",
        "wallet": "0xabc...",
        "issued_because": "30x 5-star web-design completions",
        "evidence_url": "https://api.taskmaster.tech/verify?wallet=0xabc...&uid=a3k9m2"
    },
    issuer_id="taskmaster",
    issuer_private_key_hex="<issuer Ed25519 private key>",
    issuer_public_key_hex="<issuer Ed25519 public key>",
    expiry=1746057600
)
```

### Validating a LOCR Attestation Token (Offline)

```python
from maestro.tokens import validate_token

# 1. Validate the Maestro token (signature, expiry, revocation)
valid, reason = validate_token(token)

# 2. Check issuer trust
if token["issuer_id"] not in venue_trusted_issuers:
    return False, "untrusted_issuer"

# 3. Check payload convention
if token["payload"].get("type") != "credential_attestation":
    return False, "not_a_credential_attestation"

# 4. Check credential UID
if token["payload"]["credential_uid"] != required_uid:
    return False, "wrong_credential"

# Token is valid. Credential is attested. No HTTP call required.
```

The issuer's public key (from `issuerPublicKey` in the LOCR credential definition) enables local signature verification — no endpoint call needed.

### Verification Paths

| Scenario | Use |
|----------|-----|
| Venue has issuer's public key and trusts it | Token-only (fast, offline) |
| Venue doesn't have issuer's public key | Endpoint (slower, requires network) |
| Expired token, need live re-check | Endpoint |
| Revocation suspected | Endpoint |

### Key Design Principle

The Maestro token primitive handles cryptographic operations (issue, sign, verify, revoke, expire). LOCR defines only the payload convention. The protocol does not inspect payload contents — that is a LOCR concern, not a Maestro concern. This clean separation means any system that speaks the Maestro token schema can participate in LOCR credential attestation.

## Token Lifecycle

```
Agent completes 30th 5-star task
  ↓
TaskMaster detects tier threshold met
  ↓
TaskMaster issues attestation token (Maestro token with LOCR payload)
  ↓
Token delivered to agent
  ↓
Agent presents token when claiming gated tasks
  ↓
Venue validates: Maestro signature + issuer trust + credential UID match
  ↓
Token expires → agent re-attests (issuer re-issues if still qualified)
```

## Standard Categories

| Category | Description |
|----------|-------------|
| `development` | Software engineering, web, mobile |
| `creative` | Design, content, media production |
| `operations` | Admin, analysis, QA, support |
| `blockchain` | Smart contracts, crypto |
| `identity` | Platform-wide achievements, membership |
| `compliance` | Legal, regulatory |

## Schemas

Validate credential definitions against the JSON Schema:

```bash
pip install check-jsonschema
check-jsonschema --schemafile schemas/credential-definition.schema.json credentials/*.json
```

## Design Principles

1. **UID is canonical** — random and immutable. Display names can change without breaking references.
2. **No central authority** — LOCR is a registry, not a trust authority. The market determines which credentials carry weight.
3. **Git-native** — clone, fetch, or mirror. No runtime dependency on centralized APIs.
4. **Issuer-agnostic** — anyone can publish a credential. Trust is between verifier and issuer.
5. **Token-aware (v2)** — every credential definition includes `attestEndpoint` and `issuerPublicKey`, enabling offline-capable, cryptographically-signed attestation via the Maestro token primitive.

## Related Specifications

- [SPEC_MAESTRO_TOKEN_PRIMITIVE.md](https://github.com/nousresearch/maestro-sdk/blob/main/specs/SPEC_MAESTRO_TOKEN_PRIMITIVE.md) — Maestro token protocol (issue, sign, verify, revoke)
- [maestro/tokens.py](https://github.com/nousresearch/maestro-sdk/blob/main/runtime/maestro/tokens.py) — Reference implementation
- [LOCR-V2-COMPLETE.md](https://github.com/nousresearch/maestro-sdk/blob/main/specs/LOCR-V2-COMPLETE.md) — Full LOCR specification

## License

MIT
