# Connect a Real AI Agent — End-to-End Quickstart (v0.7.0)

Mandate Wallet and Mandate Studio separate **Real data** ("My wallet" / "My data") from **Practice** (scripted examples). Everything in your Real space starts empty and only stores passes you actually signed and requests that were actually cryptographically verified on your device.

This guide shows the exact end-to-end flow to connect a real AI agent (via the Mandate CLI, an MCP server, or the Python/TypeScript SDK) to your real wallet.

---

## Option 1: Using the Mandate CLI (`packages/cli`)

### Step 1 — Generate an AI agent keypair (or let the Wallet generate one for you)
Either run:
```bash
node packages/cli/dist/cli.js agent keygen --out agent.key.json
```
and copy the `publicJwk` JSON, **or** leave **"Generate a test agent key for me"** selected when creating your pass in Mandate Wallet (the wallet will show `agent.key.json` once so you can copy or download it).

### Step 2 — Create a real pass in Mandate Wallet
1. Open **Mandate Wallet** in **My wallet** (Real space — green ribbon: *"Your real data · stored only on this device"*).
2. Tap **Give an assistant permission**.
3. Pick an assistant name, allowed actions (e.g. `purchase`), spending cap (e.g. `€150`), allowed stores (e.g. `store.example`), and duration.
4. On Step 5 (**Review**), either keep **"Generate a test agent key for me"** or choose **"Paste my agent's public key"** and paste the JSON from Step 1.
5. Sign the pass with Face ID / Touch ID (or your local device key if your device has no passkey — clearly labelled as fallback).
6. Tap **Share pass** and copy the full `mp1.` token into `pass.mp1`.

### Step 3 — Sign a real request with the CLI
```bash
node packages/cli/dist/cli.js agent request \
  --pass pass.mp1 \
  --action purchase \
  --amount 65 \
  --currency EUR \
  --target store.example \
  --key agent.key.json \
  --out request.mp1
```

You can also emit an MCP `_meta` JSON envelope with `--format mcp`, or verify from the terminal with:
```bash
node packages/cli/dist/cli.js verify-request --pass pass.mp1 --request request.mp1
```

### Step 4 — Verify live in Mandate Wallet (or Mandate Studio)
1. Open the **Requests** tab in **My wallet** (Real space).
2. Paste the contents of `request.mp1` (or upload the file) into **"Check a real request or receipt"** and tap **Verify live**.
3. Your browser runs real WebCrypto ECDSA P-256 verification:
   - Human pass signature
   - Agent ECDSA P-256 signature & key binding
   - SHA-256 `intent_hash`
   - Expiry, revocation/freeze status, allowed action, allowed store, and remaining budget
4. On **ALLOW**, your real pass budget drops immediately (e.g. `€150 → €85`) and a tamper-proof SHA-256 hash-chained receipt is saved to **Activity** with provenance *"Verified live just now (real signature check)"*.
5. Try an over-budget request (`--amount 200`) or mutate a byte in `request.mp1` — both are **BLOCKED** live with `BUDGET_EXCEEDED` / `INVALID_SIGNATURE` and recorded as real DENY receipts without deducting budget.

---

## Option 2: Connecting an MCP Server or Agent Framework

If your AI runs through OpenAI Agents SDK, Anthropic tool use, LangChain, or an MCP server:
- **TypeScript:** use `@mandate-protocol/agent-adapters` (`mandateMcpTool`, `mandateOpenAITool`, `mandateAnthropicTools`, `mandateLangChainTool`) to attach signed proofs in `_meta["mandate-protocol/request"]`.
- **Python:** use `mandate_protocol` (`packages/sdk-py`) to sign agent requests and verify mandates in FastMCP, LangChain, CrewAI, or AutoGen.
- Paste any MCP `_meta` JSON payload directly into **"Check a real request or receipt"** in Mandate Wallet or Mandate Studio, or point Mandate Studio's **Merchant Dashboard** at your live `packages/verifier-api` URL.

---

## Same-Origin Sync Between Wallet and Studio
Because Mandate Studio (`/mandate-protocol/`) and Mandate Wallet (`/mandate-protocol/wallet/`) share the same origin on GitHub Pages, Mandate Studio's **My data** (Real) space reads your real Mandate Wallet IndexedDB (`mandate-wallet-db`) **read-only**, so your real passes and receipts appear automatically in Studio too.
