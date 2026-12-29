# Mandate Protocol v0.1 — Specification

**Status:** Draft wire format `"0.1"`, implemented in reference SDK & Studio **v0.3.0**. Not an IETF/W3C standard.
**Date:** 2026-12-28
**Language:** The key words MUST, MUST NOT, REQUIRED, SHALL, SHALL NOT, SHOULD, SHOULD NOT, RECOMMENDED, MAY and OPTIONAL are to be interpreted as in RFC 2119 and RFC 8174.

---

## 0. Abstract and scope

Mandate Protocol lets a human delegate a **bounded, revocable, cryptographically verifiable** set of actions to an AI agent, and lets any API or MCP server verify that delegation in a few lines of code.

A **Signed Mandate Token (SMT)** is a statement, authorised by a human with a WebAuthn/Passkey credential, that says:

> "Human *H* authorises the holder of agent key *A* to perform actions in *scopes*, within *constraints*, for audience *aud*, from *iat* until *exp*, unless revoked earlier."

Every request made under a mandate carries a **proof of possession**: an Ed25519 signature by the agent key bound in the mandate, covering the request itself.

The protocol is deliberately built only from existing standards: WebAuthn Level 3, COSE/ES256, Ed25519 (RFC 8032), JWS (RFC 7515), JWK/JWK thumbprints (RFC 7517/7638), JCS (RFC 8785), HTTP Message Signatures (RFC 9421), Content-Digest (RFC 9530), and optionally SD-JWT (RFC 9901) for privacy.

### 0.1 What v0.1 does NOT claim

- **It is not proof of unique humanity.** A passkey with user verification proves that *someone who can unlock a registered authenticator* approved the mandate. It does not prove that the approver is a unique biological human. See §3.1 and THREAT_MODEL.md §9.
- **It does not make the human's consent legally equivalent to a qualified electronic signature** under eIDAS. Receipts are strong technical evidence, not a legal opinion.
- **It does not stop an agent from misusing authority the human actually granted.** It bounds that authority.

---

## 1. Roles

| Role | Description |
|---|---|
| **Human Principal (H)** | The person delegating. Holds one or more WebAuthn credentials (passkeys). |
| **Consent Surface / Issuer (I)** | The non-agentic web origin that renders the mandate for approval, runs the WebAuthn ceremony, and issues the SMT. Identified by an HTTPS URL (`iss`). Publishes keys and metadata (§10). In the MVP this is the Mandate vault PWA. |
| **Agent Principal (A)** | Software acting for H. Holds an Ed25519 key pair. The private key SHOULD live in a deterministic executor/signer, not be readable by the LLM. |
| **Verifier / Resource (R)** | An API or MCP server that receives agent requests and enforces mandates. Identified by an audience URI (`aud`). |
| **Revocation Authority** | Serves mandate status. By default the Issuer (`revocation_endpoint`). |
| **Receipt Issuer** | Signs execution receipts. By default the Verifier. |

A single deployment MAY combine Issuer, Revocation Authority and the human's vault.

---

## 2. Notation and encodings

- `b64u(x)`: base64url encoding without padding (RFC 4648 §5).
- `SHA-256`: FIPS 180-4.
- `JCS(x)`: JSON Canonicalization Scheme, RFC 8785.
- `ASCII(s)`: ASCII bytes of string s.
- All timestamps are **NumericDate**: integer seconds since 1970-01-01T00:00:00Z UTC (RFC 7519 §2).
- JSON objects MUST be parsed with duplicate-member rejection. Parsers MUST reject invalid UTF-8.

---

## 3. Core primitives

### 3.1 Human Principal and WebAuthn credential

- Credential type: WebAuthn public-key credential, COSE algorithm **-7 (ES256, ECDSA on P-256 with SHA-256)**. ES256 is REQUIRED for interoperability in v0.1 because it is supported by all major passkey providers. Other algorithms are out of scope for v0.1.
- Registration MUST request `authenticatorSelection.userVerification = "required"` and SHOULD request `residentKey = "required"` (discoverable credential).
- Every mandate approval MUST be a WebAuthn **assertion** with user verification performed (UV flag set). User verification is local to the user's device (platform biometrics or device PIN). No external biometric hardware is required or used.
- **Synced vs device-bound passkeys:** synced passkeys are convenient and usually report a signature counter of 0. v0.1 MUST NOT rely on signature counters for clone detection.
- **Human identifier:** `sub` SHOULD be a pseudonymous, issuer-scoped identifier. Issuers SHOULD support pairwise `sub` values per audience so that unrelated verifiers cannot correlate the same human. `sub` MUST NOT be an email address or phone number.

### 3.2 Agent Principal

- Key pair: **Ed25519** (RFC 8032).
- Public key representation: JWK `{"kty":"OKP","crv":"Ed25519","x":"<b64u 32-byte public key>"}`.
- Agent key identifier: `kid = b64u(SHA-256(JCS({"crv":"Ed25519","kty":"OKP","x":"<x>"})))`, i.e. the RFC 7638 JWK thumbprint.
- The agent key SHOULD be unique per agent instance and SHOULD be rotated regularly. Compromise impact is bounded by mandate TTL and revocation (§7).

### 3.3 Signed Mandate Token (SMT)

#### 3.3.1 Serialisation

The SMT uses a JWS-style compact serialisation with three dot-separated parts:

```
SMT = b64u(JCS(protected_header)) "." b64u(JCS(payload)) "." b64u(JCS(human_attestation))
```

It is **JWS-like but not a plain JWS**: the third part is not a raw signature over the first two parts. It is a JSON object containing a WebAuthn assertion (and, in issuer-countersigned mode, an issuer signature). Plain JWT libraries MUST NOT be used to verify it. The signing input is nevertheless the standard JWS signing input:

```
signing_input = ASCII( b64u(JCS(protected_header)) "." b64u(JCS(payload)) )
```

The header and payload MUST be encoded from their JCS form, so that the token is reproducible and hashable byte-for-byte.

**Why `human_attestation` is the signature part and not a payload claim.** The brief lists `human_attestation` among payload fields. A signature cannot cover itself, so v0.1 places the attestation in the third compact part. When a decoded JSON view is needed, implementations MAY expose it as a top-level member next to `protected` and `payload`.

**Size.** HTTP header values are often limited to 8 KB by servers and proxies. SMTs SHOULD stay below 6 KB. If larger, MCP transport or an HTTP body field MAY be used, but the proof of possession MUST still cover the token (§8).

#### 3.3.2 Protected header

| Member | Required | Value |
|---|---|---|
| `typ` | yes | `"mandate+jwt"` |
| `alg` | yes | `"webauthn-es256"` (direct mode) or `"EdDSA"` / `"ES256"` (issuer-countersigned mode, §3.3.5) |
| `ver` | yes | `"0.1"` |
| `mode` | yes | `"direct"` or `"issuer"` |
| `kid` | issuer mode | Issuer signing key id |

`alg` values other than those listed MUST be rejected. `alg: "none"` MUST be rejected. A verifier MUST NOT accept a token whose `mode` it does not support; it MUST NOT fall back to a weaker mode.

#### 3.3.3 Payload

| Claim | Type | Required | Meaning |
|---|---|---|---|
| `version` | string | yes | `"0.1"`. Must match header `ver`. |
| `jti` | string | yes | Unique mandate id, ≥128 bits of entropy, b64u. Used for revocation and counters. |
| `iss` | string (HTTPS URL) | yes | Consent Surface / Issuer that ran the ceremony. |
| `sub` | string | yes | Human principal, issuer-scoped (§3.1). |
| `aud` | string | yes | Single verifier audience URI (HTTPS URL or MCP server URI). One audience per mandate in v0.1 (§6.3). |
| `agent_pub_key` | JWK | yes | Agent Ed25519 public key. Equivalent to RFC 7800 `cnf.jwk`. |
| `scopes` | array of strings | yes | Permitted action classes, e.g. `"payments:charge"`, `"crm:contacts.write"`. Non-empty, no duplicates. |
| `constraints` | object | yes | Limits (§3.3.4). MAY be empty only if every scope is declared non-sensitive by verifier policy. |
| `iat` | integer | yes | Issuance time. |
| `nbf` | integer | no | Not valid before. Defaults to `iat`. |
| `exp` | integer | yes | Expiry. `exp - iat` MUST be ≤ 86400 in v0.1; SHOULD be ≤ 900 for sensitive scopes. |
| `nonce` | string | yes | Ceremony nonce chosen by the Issuer, ≥128 bits, b64u. Binds the approval to one issuance session and prevents re-use of an old assertion. |
| `revocation_endpoint` | string (HTTPS URL) | yes | Status endpoint (§7.1). Its origin MUST equal the origin of `iss`. |
| `display` | object | no | Human-readable summary shown at consent: `{"title": ..., "description": ...}`. Informational; enforcement uses structured fields only. |
| `parent_jti` | string | no | Reserved for future sub-delegation. v0.1 verifiers MUST reject tokens containing it unless they implement sub-delegation, which v0.1 does not define. |

Unknown payload members MUST be rejected if listed in header `crit_claims` (reserved), and otherwise MUST be ignored. Unknown members inside `constraints` MUST cause rejection (§6.2 step 14), because ignoring an unknown constraint would silently widen authority.

#### 3.3.4 Constraints

| Member | Type | Semantics |
|---|---|---|
| `maxAmount` | decimal string | Maximum amount for a **single** action, e.g. `"50.00"`. Compared as decimal, never as floating point. |
| `maxTotalAmount` | decimal string | Maximum **cumulative** amount across all accepted actions under this `jti`. |
| `currency` | string | ISO 4217 alphabetic code, uppercase. REQUIRED if `maxAmount` or `maxTotalAmount` is present. Actions in another currency MUST be rejected (no FX conversion in v0.1). |
| `allowedMerchants` | array of strings | Allowed payees/merchants, exact string match on the verifier's canonical merchant identifier. |
| `allowedTargets` | array of strings | Allowed non-payment targets (resource ids, tool names, record ids, URL prefixes ending in `/`). Exact match, except entries ending in `/` match by prefix on path segment boundaries. |
| `maxCalls` | integer ≥ 1 | Maximum number of accepted actions under this `jti`. |
| `rateLimit` | object | `{"max": n, "windowSeconds": w}`: at most `n` accepted actions in any rolling window of `w` seconds. |
| `requireStepUp` | boolean | If true, every action additionally requires a fresh human WebAuthn approval bound to that action (reserved; verifiers that do not implement it MUST reject). |

Rules:
- An empty array means "nothing allowed".
- If a monetary scope is used, `maxAmount` and `currency` MUST be present.
- If `maxTotalAmount` or `maxCalls` is present, the verifier MUST keep atomic counters per `(iss, jti)`.

#### 3.3.5 Human attestation and issuance modes

`human_attestation` (direct mode):

```json
{
  "format": "webauthn.get",
  "credential_id": "<b64u credential id>",
  "authenticator_data": "<b64u>",
  "client_data_json": "<b64u of the exact clientDataJSON bytes>",
  "signature": "<b64u ASN.1 DER ECDSA signature>",
  "credential_binding": "<compact JWS signed by the Issuer>"
}
```

**Challenge binding.** The WebAuthn challenge MUST be:

```
challenge = b64u( SHA-256( signing_input ) )
```

Because `signing_input` covers header and payload, the human's approval is bound to every claim, including header algorithm and mode.

**Credential binding.** A public key embedded by the presenter proves nothing by itself. The Issuer therefore signs a binding that ties a credential to a `sub`:

```
credential_binding = b64u(JCS(binding_header)) "." b64u(JCS(binding_payload)) "." b64u(signature)
binding_header  = {"alg":"EdDSA","typ":"mandate-credential-binding+jwt","kid":"<issuer kid>"}
binding_payload = {
  "version": "0.1",
  "iss": "https://vault.example",
  "sub": "h_7f3...",
  "credential_id": "<b64u>",
  "credential_public_key": {"kty":"EC","crv":"P-256","x":"<b64u>","y":"<b64u>"},
  "rp_id": "vault.example",
  "uv_required": true,
  "registered_at": 1798473600
}
```

The binding signature is Ed25519 over `ASCII(b64u(JCS(binding_header)) "." b64u(JCS(binding_payload)))`.

**Direct mode (`mode: "direct"`).** The verifier checks the WebAuthn assertion itself. The Issuer cannot forge a mandate without the human's authenticator. This is the RECOMMENDED mode.

**Issuer-countersigned mode (`mode: "issuer"`).** The third part is:

```json
{
  "format": "issuer-jws",
  "issuer_signature": "<b64u signature by issuer key over signing_input>",
  "webauthn": { ...same members as direct mode... }
}
```

The verifier checks only the issuer signature (plus binding consistency if `webauthn` is included). This is simpler, but the Issuer can forge mandates. Verifiers MUST record the mode in receipts. Direct mode SHOULD be preferred where the verifier can perform WebAuthn verification.

---

## 4. Issuance flow

1. The agent generates (or reuses) its Ed25519 key and sends a **mandate request** to the Issuer: desired `aud`, `scopes`, `constraints`, lifetime, `agent_pub_key`, and optional `display`.
2. The Issuer, **not the agent**, renders the consent screen from the structured request. It MUST show: agent identity/key fingerprint, audience, scopes in plain language, every constraint, and expiry. Agent-supplied free text MUST be visually distinguished as unverified.
3. The Issuer builds the final payload, sets `jti`, `nonce`, `iat`, `exp`, computes `challenge = b64u(SHA-256(signing_input))`, and calls `navigator.credentials.get()` with `userVerification: "required"` and the Issuer's `rpId`.
4. The authenticator signs `authenticatorData || SHA-256(clientDataJSON)` after local user verification.
5. The Issuer verifies the assertion (same checks as §6.2 steps 7–11), stores the mandate as `active` in its revocation registry, and returns the SMT to the agent.
6. If the human denies, nothing is issued.

The Issuer MUST rate-limit consent prompts per human (§ THREAT_MODEL, consent fatigue).

---

## 5. Proof of possession: agent request signing

A stolen SMT is useless without the agent private key.

### 5.1 HTTP (RFC 9421)

Covered components, in this order, are REQUIRED:

```
"@method" "@target-uri" "content-digest" "x-mandate-token"
```

plus signature parameters `created`, `nonce`, `keyid`, `alg="ed25519"`, `tag="mandate-v0.1"`.

- `content-digest` (RFC 9530) MUST be present and MUST be `sha-256`. For requests without a body, it is the digest of the empty byte string.
- `keyid` MUST equal the agent key thumbprint (§3.2).
- `nonce` MUST have ≥128 bits of entropy, b64u, and be unique per request.

Example:

```http
POST /v1/charges HTTP/1.1
Host: api.merchant.example
Content-Type: application/json
Content-Digest: sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:
X-Mandate-Token: eyJ...header.eyJ...payload.eyJ...attestation
Signature-Input: mandate=("@method" "@target-uri" "content-digest" "x-mandate-token");created=1798473610;nonce="q4o1...";keyid="0v8...";alg="ed25519";tag="mandate-v0.1"
Signature: mandate=:BASE64_ED25519_SIGNATURE:
X-Agent-Signature: mandate=:BASE64_ED25519_SIGNATURE:
```

`X-Agent-Signature` carries the same signature dictionary member as `Signature`. It exists for deployments that cannot expose or read `Signature`. If both are present they MUST be identical; otherwise reject. `Signature-Input` is REQUIRED in all HTTP cases.

If the request also carries a Web Bot Auth signature (label/tag `web-bot-auth`), both signatures coexist as separate dictionary members. Web Bot Auth identifies the bot operator; Mandate proves human authorisation for this action. Neither replaces the other.

### 5.2 MCP and non-HTTP transports

Where RFC 9421 is unavailable (e.g. MCP over stdio), the agent signs a **request proof JWS**:

```
proof = b64u(JCS({"alg":"EdDSA","typ":"mandate-proof+jwt","kid":"<agent thumbprint>"}))
        "." b64u(JCS(proof_claims)) "." b64u(Ed25519 signature)

proof_claims = {
  "htm": "<HTTP method, or 'MCP'>",
  "htu": "<target URI, or MCP method e.g. 'tools/call'>",
  "ath": "<b64u(SHA-256(ASCII(SMT)))>",
  "rqh": "<b64u(SHA-256(JCS(request content)))>",
  "iat": <created>,
  "nonce": "<b64u>"
}
```

For MCP `tools/call`, *request content* is `{"name": <tool name>, "arguments": <arguments>}`, excluding `_meta`.

---

## 6. Verification

### 6.1 Action context

The verifier MUST derive the **action context** from the request it actually received and from its own authoritative data, never from agent claims alone:

```json
{ "scope": "payments:charge", "amount": "20.00", "currency": "EUR", "merchant": "merchant:acme", "target": "tools/call:create_charge" }
```

For payments, the amount and currency MUST come from the verifier's own order/checkout record when one exists. If a client-supplied amount disagrees with the authoritative record, reject.

### 6.2 Deterministic verification algorithm

Input: SMT, request, proof, local policy, current time `now`. Output: ACCEPT or REJECT with an error code. On any failure, stop and reject. Do not execute side effects before step 20 completes.

1. **Policy gate.** If local policy requires a mandate for this action and no SMT is present, reject `mandate_required`. Never fall back to unauthenticated or weaker access for a mandate-protected action.
2. **Parse.** Split SMT into exactly three parts. Decode b64u strictly. Parse JSON rejecting duplicates. Reject if header or payload bytes are not equal to their JCS re-encoding (`non_canonical`).
3. **Header.** `typ == "mandate+jwt"`, `ver == "0.1"`, `mode` supported, `alg` consistent with `mode`. Otherwise reject.
4. **Schema.** Payload MUST validate against `mandate.schema.json`; attestation against the attestation definition. `version == "0.1"`.
5. **Issuer trust.** `iss` MUST be in the verifier's trusted issuer list (or satisfy its trust policy). Fetch issuer metadata/JWKS from `iss` (§10) with caching. Reject unknown issuers.
6. **Audience.** `aud` MUST equal the verifier's own audience identifier exactly.
7. **Credential binding.** Verify `credential_binding` signature with an Issuer key valid at `iat`. Check binding `iss == payload.iss`, binding `sub == payload.sub`, binding `credential_id == attestation.credential_id`, `uv_required == true`.
8. **Client data.** Decode `client_data_json`. `type == "webauthn.get"`. `challenge == b64u(SHA-256(signing_input))`. `origin` is in the Issuer's allowed origins. `crossOrigin` absent or false. In **direct mode**, `topOrigin`, if present, MUST be in the Issuer's allowed origins. In **issuer mode**, embedded iframe ceremonies are allowed only if the Issuer's policy permits the embedding origin; the Issuer is then responsible for clickjacking protections. If `tokenBinding` is present, reject in v0.1.
9. **Authenticator data.** `rpIdHash == SHA-256(binding.rp_id)`. UP flag (bit 0) set. UV flag (bit 2) set. Extension data (ED flag), if present, is ignored.
10. **WebAuthn signature (direct mode).** Verify the DER ECDSA ES256 signature over `authenticatorData || SHA-256(clientDataJSON bytes)` using `binding.credential_public_key`. Reject high-S? Not required; accept both S forms. Issuer mode: verify `issuer_signature` over `signing_input` with the Issuer key named by header `kid`.
11. **Time.** Let `skew = 60` seconds. Reject `not_yet_valid` unless `iat <= now + skew` and `(nbf if present, else iat) <= now + skew`. Reject `expired` if `now > exp + skew`. Reject unless `exp > iat` and `exp - iat <= 86400` and `exp - iat` is within the verifier's policy maximum for the scope (`lifetime_too_long`).
12. **Proof of possession.** Verify the agent signature (§5) with `agent_pub_key`. Check `keyid` equals the thumbprint of `agent_pub_key`. Check the signature covers the mandate token (`x-mandate-token`, or `ath`). Check `content-digest`/`rqh` matches the received content.
13. **Freshness and replay of the request.** `created`/`iat` of the proof MUST satisfy `|now - created| <= 300` seconds and `created <= exp + skew`. The pair `(agent key thumbprint, nonce)` MUST NOT have been seen before; record it atomically until `max(created + 300, exp) + skew`.
14. **Scopes and constraints.** The action's `scope` MUST be in `scopes`. Reject unknown members in `constraints`. Evaluate every constraint:
    - `maxAmount`: action amount ≤ maxAmount, same currency.
    - `currency`: action currency equals constraint currency.
    - `allowedMerchants`: action merchant ∈ list.
    - `allowedTargets`: action target matches list.
    - `maxCalls`, `maxTotalAmount`, `rateLimit`: checked in step 16.
    If a constraint is present but the action context lacks the corresponding value, reject.
15. **Revocation.** Check status per §7. If status is `revoked` or `unknown`, reject. If status cannot be obtained within policy freshness, reject (`revocation_unavailable`) unless local policy explicitly allows a bounded stale window for low-risk scopes.
16. **Atomic consume.** In one atomic transaction keyed by `(iss, jti)`: re-check revocation cache, increment call counter if `maxCalls`, add amount if `maxTotalAmount`, record rate-limit timestamp, and commit only if all limits still hold. Otherwise reject.
17. **Execute** the action.
18. **Receipt.** Produce a signed execution receipt (§9), including denials if the verifier issues denial receipts.
19. Return the result.

Steps 15 and 16 MUST be ordered so that a revocation observed before commit prevents execution.

### 6.3 Why one audience per mandate

Usage counters (`maxCalls`, `maxTotalAmount`, `rateLimit`) are enforced by the verifier. If one mandate were valid at several independent verifiers, each could allow up to the full limit. v0.1 therefore requires a single `aud`. Cross-audience mandates need a shared counter authority and are deferred.

### 6.4 Error codes

`mandate_required`, `malformed`, `non_canonical`, `unsupported_version`, `unsupported_alg`, `unsupported_mode`, `untrusted_issuer`, `audience_mismatch`, `binding_invalid`, `human_signature_invalid`, `user_verification_missing`, `origin_mismatch`, `not_yet_valid`, `expired`, `lifetime_too_long`, `agent_signature_invalid`, `digest_mismatch`, `request_stale`, `replay`, `scope_denied`, `constraint_violated`, `limit_exceeded`, `revoked`, `revocation_unavailable`, `downgrade_rejected`.

Error responses MUST NOT reveal whether a `sub` exists.

---

## 7. Instant revocation

Three mechanisms combine; none is sufficient alone.

### 7.1 Revocation Status Endpoint (pull)

```
GET {revocation_endpoint}?jti={jti}
Accept: application/mandate-status+jwt
```

Response: a compact JWS signed by the Issuer (`typ: "mandate-status+jwt"`, `alg: "EdDSA"`):

```json
{
  "version": "0.1",
  "iss": "https://vault.example",
  "jti": "m_3n...",
  "status": "active",
  "issued_at": 1798473600,
  "expires_at": 1798474500,
  "as_of": 1798473700,
  "next_update": 1798473730
}
```

- `status` ∈ `"active"`, `"revoked"`, `"unknown"`.
- If revoked, `revoked_at` and optional `reason` are included.
- The endpoint SHOULD return `unknown` for jtis it never issued, and SHOULD NOT reveal `sub`.
- Responses SHOULD carry `Cache-Control: max-age` no larger than `next_update - as_of`.
- Verifiers MUST verify the status JWS signature, `iss`, and `jti`, and MUST reject a status whose `as_of` is older than the verifier's freshness policy (RECOMMENDED ≤ 30 s for sensitive scopes).

A batch form, `POST {revocation_endpoint}/batch` with `{"jtis":[...]}`, MAY be offered.

Privacy note: querying by `jti` tells the Issuer which verifier is asking and when, if the verifier is authenticated or identifiable by IP. Future versions MAY use status lists.

### 7.2 Webhook push

Verifiers MAY register webhook URLs with an Issuer. On revocation the Issuer sends:

```http
POST /mandate/revocations HTTP/1.1
Content-Type: application/mandate-revocation+jwt
```

Body: compact JWS (`typ: "mandate-revocation+jwt"`) with claims `version`, `iss`, `jti`, `event: "revoked"`, `revoked_at`, `iat`, `event_id`.

- The receiver MUST verify the signature and `iss`, and MUST de-duplicate by `event_id`.
- Delivery MUST be retried with exponential backoff for at least the maximum mandate lifetime.
- Push is an optimisation. Verifiers MUST still pull status according to their freshness policy, because pushes can be lost or delayed.

### 7.3 Short TTL

Mandates are short-lived by design (§3.3.3). Even if status checks fail open due to misconfiguration, exposure is bounded by `exp`. Renewal requires a new human approval or an Issuer policy that allows silent renewal only for low-risk scopes; v0.1 Issuers SHOULD require fresh user verification for renewal of sensitive scopes.

### 7.4 Human kill-switch

The vault lists active mandates and revokes one or all with one action. "Revoke all for this agent key" MUST be supported by Issuers: it marks every active mandate whose `agent_pub_key` matches as revoked, which is the response to a stolen agent key.

### 7.5 Race conditions

- A request verified before the revocation is committed at the Issuer MAY complete. The residual window is bounded by status freshness plus in-flight execution time.
- Verifiers MUST check revocation as late as possible, inside the atomic consume step (§6.2 step 16).
- Receipts record `revocation_checked_at` and the `as_of` of the status used, so disputes can see what was known at execution time.

---

## 8. Interoperability mapping

### 8.1 HTTP

| Header | Content |
|---|---|
| `X-Mandate-Token` | SMT compact serialisation |
| `Signature-Input` / `Signature` | RFC 9421 agent signature, label `mandate` |
| `X-Agent-Signature` | Same value as the `mandate` member of `Signature` |
| `Content-Digest` | `sha-256` digest of the body |

### 8.2 MCP

MCP reserves `_meta` and requires prefixed keys in reverse-DNS form (`prefix/` + name), per the MCP specification (2025-11-25, "General fields: `_meta`"). The bare key `mandate` is therefore not the conforming choice. v0.1 uses:

```json
{
  "jsonrpc": "2.0",
  "id": 7,
  "method": "tools/call",
  "params": {
    "name": "create_charge",
    "arguments": { "amount": "20.00", "currency": "EUR" },
    "_meta": {
      "protocol.mandate/authorization": {
        "token": "<SMT>",
        "proof": "<request proof JWS, §5.2>"
      }
    }
  }
}
```

The prefix `protocol.mandate/` is provisional until the project controls a domain; it can be migrated by accepting both keys during a transition, rejecting requests where both are present and differ.

- Over the Streamable HTTP transport, clients MAY instead send `X-Mandate-Token`, `Signature-Input`, `Signature`/`X-Agent-Signature` and `Content-Digest` as HTTP headers over the JSON-RPC body. If both headers and `_meta` are present they MUST carry the same SMT.
- Servers that require mandates MUST reject `tools/call` without them with JSON-RPC error `-32001` (`mandate_required`) and include the error code from §6.4 in `error.data.code`.
- The MCP `aud` SHOULD be the server's canonical URI.

### 8.3 Google AP2 / FIDO Alliance bridge

Context: Google announced on 2026-04-28 that it is donating AP2 to the FIDO Alliance, and released AP2 v0.2 with "Human Not Present" autonomous payments. AP2 v0.2 defines user-approved **open mandates** that bind an agent key via `cnf`, and agent-signed **closed mandates** for a specific checkout/payment, plus receipts usable as dispute evidence.

Mapping (conceptual bridge, not wire compatibility):

| Mandate Protocol v0.1 | AP2 v0.2 |
|---|---|
| SMT (human-approved, agent key bound) | Open Mandate (Human Not Present) |
| Agent request + proof of possession | Closed Mandate signed by agent key |
| `agent_pub_key` | `cnf` |
| `constraints.maxAmount` / `maxTotalAmount` | Amount Range / Budget constraints |
| `constraints.allowedMerchants` | Allowed Payees |
| `exp` | `exp` (AP2 recommends shortest workable value) |
| Consent Surface / Issuer | Trusted Surface (+ User Credential Issuer) |
| Execution Receipt | Checkout / Payment Receipt |
| `human_attestation` WebAuthn | "directly trusted user key, such as a passkey" (listed by AP2 as a future model) |

Bridge rules:
- A bridge MUST NOT re-sign or alter AP2 artefacts. It translates constraints and carries the original AP2 objects as evidence.
- AP2 states that the Checkout JWT must use a non-deterministic signature scheme such as ECDSA, not Ed25519. Bridges MUST respect AP2's algorithm rules for AP2 objects; Mandate's Ed25519 is used only for agent request proofs.
- Mandate adds what AP2 does not target: non-payment actions (MCP tools, SaaS writes), a cross-service human kill-switch, and a neutral revocation status endpoint.
- Verifiable Intent (co-developed with Mastercard, also being donated to FIDO) logs user-authorised agent actions; Mandate receipts can be exported as entries in such logs.

### 8.4 SD-JWT

v0.1 sends the full payload to the verifier, because the verifier must evaluate constraints. A future profile MAY encode the SMT as SD-JWT (RFC 9901) with the WebAuthn attestation carried in a `webauthn` header or confirmation structure, to hide constraints irrelevant to a given verifier.

---

## 9. Signed Execution Receipt

A receipt is the verifier's signed statement about one decision.

Serialisation: compact JWS, `typ: "mandate-receipt+jwt"`, `alg: "EdDSA"`, signed by the receipt issuer's Ed25519 key.

```json
{
  "version": "0.1",
  "receipt_id": "r_9a...",
  "iss": "https://api.merchant.example",
  "iat": 1798473611,
  "aud_verifier": "https://api.merchant.example",
  "mandate_iss": "https://vault.example",
  "jti": "m_3n...",
  "sub": "h_7f3...",
  "mandate_hash": "<b64u SHA-256 of ASCII(SMT)>",
  "human_mode": "direct",
  "agent_kid": "<agent thumbprint>",
  "request_hash": "<b64u SHA-256 of JCS(action context) or request content>",
  "request_nonce": "<nonce>",
  "action": { "scope": "payments:charge", "amount": "20.00", "currency": "EUR", "merchant": "merchant:acme" },
  "decision": "accepted",
  "error": null,
  "revocation_status": "active",
  "revocation_as_of": 1798473605,
  "revocation_checked_at": 1798473611,
  "usage_after": { "calls": 1, "totalAmount": "20.00" },
  "prev_receipt_hash": "<b64u SHA-256 of previous receipt JWS for this jti, or null>",
  "result_ref": "charge_123"
}
```

- `decision` ∈ `"accepted"`, `"rejected"`.
- `prev_receipt_hash` forms a per-mandate hash chain, making deletion or reordering detectable.
- Receipts SHOULD be delivered to the agent and MAY be retrievable by the human through the Issuer.
- Retention: receipts contain pseudonymous identifiers and action metadata. Store the minimum needed, define a retention period, and support deletion of personal data where law requires; the hash chain can keep hashes of deleted receipts. "Immutable" means tamper-evident, not exempt from data-protection duties.
- Receipts are evidence for chargebacks, SOC 2 audit trails and GDPR accountability. They prove what was verified and decided; they do not by themselves prove legal consent.

---

## 10. Issuer metadata

```
GET {iss}/.well-known/mandate-issuer
```

```json
{
  "issuer": "https://vault.example",
  "jwks_uri": "https://vault.example/.well-known/mandate-jwks.json",
  "revocation_endpoint": "https://vault.example/v1/revocation",
  "credential_directory_endpoint": "https://vault.example/v1/credentials",
  "modes_supported": ["direct", "issuer"],
  "rp_ids": ["vault.example"],
  "origins": ["https://vault.example"],
  "versions_supported": ["0.1"]
}
```

The `issuer` value MUST equal the URL prefix used to build the well-known URL. JWKS keys MUST include `kid`, and MAY include validity windows for rotation.

---

## 11. Versioning

- `version` and `ver` MUST be `"0.1"`.
- A verifier that does not support the version MUST reject. It MUST NOT try older interpretations.
- Breaking changes require a new version string.

---

## 12. References

- W3C Web Authentication Level 3 — https://www.w3.org/TR/webauthn-3/
- RFC 8032 Edwards-Curve Digital Signature Algorithm (EdDSA)
- RFC 7515 JSON Web Signature; RFC 7517 JWK; RFC 7518 JWA; RFC 7638 JWK Thumbprint; RFC 7800 Proof-of-Possession Key Semantics
- RFC 8785 JSON Canonicalization Scheme
- RFC 9421 HTTP Message Signatures; RFC 9530 Digest Fields
- RFC 9901 Selective Disclosure for JWTs — https://www.rfc-editor.org/info/rfc9901/
- IETF Web Bot Auth, draft-ietf-webbotauth-httpsig-protocol-01 (2026-10-29) — https://datatracker.ietf.org/doc/html/draft-ietf-webbotauth-httpsig-protocol-01
- MCP specification 2025-11-25, `_meta` — https://modelcontextprotocol.io/specification/2025-11-25/basic
- AP2 v0.2 specification — https://github.com/google-agentic-commerce/AP2/blob/main/docs/ap2/specification.md
- Google donates AP2 to FIDO Alliance (2026-04-28) — https://blog.google/products-and-platforms/platforms/google-pay/agent-payments-protocol-fido-alliance/

---

## 13. v0.1.20 Extensions & Changelog

Mandate Protocol **v0.1.20** adds four backward-compatible extensions while keeping the wire `version` string at `"0.1"` (all existing v0.1.0 mandates and 17/17 test vectors remain valid):

1. **Cryptographic Sub-Delegation Chains (`SignedSubMandate`):** Bounded multi-hop delegation (Human → Agent A → Specialist Agent B → …) with strict mathematical attenuation of scopes, targets, budget, calls, time window, and policy, plus cascading ancestor revocation (`PARENT_MANDATE_REVOKED`) and cross-chain cumulative spend enforcement. See `spec/DELEGATION_CHAINS.md`.
2. **Privacy-Preserving Pairwise Proof-of-Humanity (`did:mandate:pwh:…`):** Deterministic, domain-separated SHA-256 per-audience pseudonymous `sub` derivation so merchants cannot correlate humans across sites.
3. **Prompt-Injection Policy Firewall & Exact Decimal Amounts:** Optional `policy` claims (`intentHash`, `allowedUtcHours`, `stepUpThreshold` + fresh human ES256 `stepUpProof`, `allowedCountries`) and exact integer minor-unit decimal string amounts (`amountDecimal` / `maxAmountDecimal`).
4. **Tamper-Evident Hash-Chained Receipt Ledger & CLI:** Append-only `ReceiptLedger` with Merkle-root compliance/chargeback bundle export, Verifier API `/v1/verify-chain` and `/v1/ledger/verify` endpoints, HTTP `X-Mandate-Chain` header, and the zero-dependency `@mandate-protocol/cli` (`mandate`) binary.

---

## 14. v0.2.0 Extensions & Closed Limitations

Mandate Protocol **v0.2.0** preserves full wire compatibility with `version: "0.1"` (all 17/17 v0.1 test vectors remain unchanged and passing) while closing four production limitations and adding developer ergonomics:

1. **Server-Side `intentHash` Recomputation:** Verifiers accepting `expectedIntentParams` (and MCP `extractIntentParams`) recompute `computeIntentHash({ action, target, params })` directly from live server-observed arguments and reject with `INTENT_HASH_MISMATCH` on any argument tampering, even if the agent copied a valid `intentHash`.
2. **Crash-Safe Persistent State Stores:** `FileMandateStore` (atomic write-to-temp + `fs.rename`) and `KvMandateStore` (Cloudflare Workers KV / generic async KV adapter) persist nonces, revocations, and cumulative spend across restarts.
3. **Compact Wire Token Mode (`mp1.`):** `X-Mandate-Token` / `X-Mandate-Proof` HTTP headers and MCP `_meta["protocol.mandate/authorization"]` `{ token, proof }` envelopes are accepted seamlessly alongside structured JSON envelopes.
4. **Key Rotation (`KeyRegistry` / `kid`) & Verifier Discovery:** Verifiers expose `GET /.well-known/mandate-jwks.json` (RFC 7517/8037 JWKS including retired keys for historical audit) and `POST /v1/receipts/verify`.
5. **Single-Use Interactive Step-Up Challenges & Plain-English Translator:** `createStepUpChallenge()` / `completeStepUpChallenge()` bind high-value approvals to a single-use nonce + action + target; `describeMandate()`, `MANDATE_PRESETS`, and `mandate describe <file>` translate mandates into clear human-readable English.

---

## 15. v0.4.0 Extensions — Enterprise Quorum, Velocity Controls, Signed Webhooks & Python SDK

Mandate Protocol **v0.4.0** maintains 100% wire compatibility with `version: "0.1"` (all 17/17 v0.1 test vectors remain unchanged and passing) while adding enterprise governance, runaway-loop protection, push kill-switch delivery, and cross-language Python support:

1. **M-of-N Co-Signed Mandates (`CoSignedMandate`):** High-value corporate treasury mandates may require `threshold` distinct trusted human ES256 co-signers (`issueCoSignedMandate` / `verifyCoSignedMandate`). Verifiers deduplicate `signerId` to block duplicate-signature quorum forgery and reject with `MULTISIG_QUORUM_NOT_MET` (HTTP 403) when fewer than `threshold` distinct trusted signatures verify.
2. **Sliding-Window Velocity Controls (`policy.velocity`):** Optional `{ windowSeconds, maxCallsPerWindow?, maxAmountPerWindow? }` constraints stop runaway agent loops from draining a valid budget in milliseconds. Verifiers evaluate `[now - windowSeconds, now]` before recording usage, reject bursts with `VELOCITY_LIMIT_EXCEEDED` (HTTP 429), persist velocity events across `InMemoryMandateStore`, `FileMandateStore`, and `KvMandateStore`, and prevent sub-mandates from loosening parent velocity limits.
3. **Signed Kill-Switch Webhooks (`mandate.revoked`):** Real-time revocation push events signed with `X-Mandate-Webhook-Timestamp` and `X-Mandate-Webhook-Signature` (`v1=<hex-hmac-sha256>` or `ed25519=<base64url>`) with constant-time verification and replay-window enforcement. Verifier API exposes `POST /v1/webhooks/register` and dispatches signed `mandate.revoked` notifications on `POST /v1/revoke`.
4. **Native Python SDK (`packages/sdk-py/`, `mandate-protocol` v0.4.0):** Installable Python package built on `cryptography` providing canonical JSON, pairwise Proof-of-Humanity subjects (`did:mandate:pwh:...`), anti-prompt-injection `compute_intent_hash`, Ed25519 & ES256 (P1363 + DER) signing/verification, attenuation checks, and plain-English descriptions — verified byte-for-byte interoperable with `@mandate-protocol/sdk`.

---

## 16. v0.5.0 Extensions — Recurring Budgets, Signed FX Rates & Merchant API

Mandate Protocol **v0.5.0** preserves 100% wire compatibility with `version: "0.1"` (all 17/17 v0.1 test vectors remain unchanged and passing) while adding calendar-aligned recurring spend caps, cryptographically signed multi-currency FX conversion, and a live Merchant Dashboard API:

1. **Recurring Budgets (`policy.recurringBudget`):** Optional `{ amount, currency, period: "day" | "week" | "month", anchor?, timezone?: "UTC" }` cap that resets at calendar-aligned UTC boundaries (daily at 00:00 UTC, weekly on Mondays at 00:00 UTC, monthly on `anchor` day-of-month or the 1st, clamped to month length). State stores track per-period spend via optional `getPeriodUsage` / `recordPeriodUsage` methods. Verifiers deny over-budget requests with `RECURRING_BUDGET_EXCEEDED` (**HTTP 402 Payment Required**) before recording nonces or usage, and delegation chains forbid children from exceeding or dropping a parent's recurring cap.
2. **Multi-Currency, FX-Aware Limits (`policy.fx` & `FxRateTable`):** Cross-currency requests are converted into the mandate's (and recurring budget's) currency using a signed `FxRateTable` (`{ base, rates, issuedAt, expiresAt, issuer, kid, alg?, signature }`, signed with Ed25519 or ES256) verified against server-configured `trustedFxIssuers` and `policy.fx.maxRateAgeSeconds`. Conversions use exact `bigint` rational arithmetic (no floating point) and always round **up** (ceiling) to protect the human. Missing, expired, untrusted, or incomplete FX tables fail closed with `FX_RATE_UNAVAILABLE` (**HTTP 503 Service Unavailable**); currencies outside `policy.fx.allowedCurrencies` fail with `CURRENCY_MISMATCH` (HTTP 403).
3. **Merchant Dashboard API (`/v1/merchant/*`):** Verifier API exposes `GET /v1/merchant/receipts` (paginated ledger query filtered by `audience`, `decision`, `since`, `limit`, `offset`), `GET /v1/merchant/stats` (allowed/denied counts, `denialReasons` breakdown, exact `totalAllowedSpend` per currency), and `GET /v1/merchant/events` (Server-Sent Events streaming live `receipt` and `revocation` events). Endpoints are protected by an optional Bearer API key (`merchantApiKey`, compared in constant time; returns HTTP 401 when invalid) and default to open access (dev mode) when `merchantApiKey` is unset.
