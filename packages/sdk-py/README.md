# mandate-protocol (Python SDK v0.5.0)

Native Python SDK for **Mandate Protocol** — cryptographic human-to-agent delegation built for OpenAI, Anthropic, LangChain, CrewAI, AutoGen, and FastMCP.

100% wire-compatible and cryptographically interoperable with `@mandate-protocol/sdk` (TypeScript) and the Mandate v0.1 specification test vectors.

## Features

- **Canonical JSON & Hashing:** `canonicalize`, `sha256_base64url`, `to_base64url`, `from_base64url`
- **Real Cryptography (`cryptography`):** Ed25519 (agent keys) and ECDSA P-256 / ES256 (human keys, both IEEE P1363 and ASN.1 DER)
- **Privacy-Preserving Pairwise Subjects:** `derive_pairwise_subject` (`did:mandate:pwh:...`)
- **Anti-Prompt-Injection Intent Hashing:** `compute_intent_hash`
- **Mandate Signing, Verification & Attenuation:** `sign_mandate`, `verify_mandate`, `verify_attenuation`, `sign_agent_request`, `verify_agent_request`
- **Drop-In Framework Adapters (`mandate_protocol.adapters`):** one-line guards for OpenAI tool calls, Anthropic `tool_use`, LangChain tools, and FastMCP / MCP Python SDK servers
- **Plain-English Mandate Translator:** `describe_mandate`

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```
