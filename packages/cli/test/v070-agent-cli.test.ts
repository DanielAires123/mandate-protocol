import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runCli } from "../src/cli.js";
import {
  canonicalize,
  computeJwkThumbprint,
  encodeMp1,
  toBase64Url,
  type WalletMandateSnapshot,
} from "../src/agent.js";

async function makeSignedWalletPass(agentPublicJwk: JsonWebKey): Promise<string> {
  const humanKp = await globalThis.crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"]
  );
  const humanPub = await globalThis.crypto.subtle.exportKey("jwk", humanKp.publicKey);
  const issuerThumb = await computeJwkThumbprint(humanPub);
  const agentThumb = await computeJwkThumbprint(agentPublicJwk);

  const payload = {
    version: "0.7.0",
    mandate_id: "mnd_cli_test_001",
    issuer_key_thumbprint: issuerThumb,
    issuer_public_jwk: humanPub,
    issuer_auth_method: "ecdsa-p256-local",
    agent_name: "CLI Test Agent",
    agent_key_thumbprint: agentThumb,
    agent_public_jwk: agentPublicJwk,
    scopes: ["purchase", "travel:book_flight"],
    max_spend_cents: 15000,
    step_up_threshold_cents: 10000,
    currency: "EUR",
    allowed_stores: ["store.example"],
    issued_at: new Date().toISOString(),
    expires_at: new Date(Date.now() + 3600_000).toISOString(),
  };

  const sigBuf = await globalThis.crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    humanKp.privateKey,
    new TextEncoder().encode(canonicalize(payload))
  );

  const snapshot: WalletMandateSnapshot = {
    version: "0.7.0",
    kind: "mandate_snapshot",
    payload,
    human_signature: toBase64Url(sigBuf),
    shared_at: new Date().toISOString(),
  };
  return encodeMp1(snapshot);
}

describe("CLI v0.7.0 agent keygen, request & verify-request", () => {
  it("generates an ECDSA P-256 agent key, signs mp1. request, verifies ALLOW, blocks over-budget & tampered requests", async () => {
    const dir = mkdtempSync(join(tmpdir(), "mandate-v070-cli-"));
    const keyPath = join(dir, "agent.key.json");
    const passPath = join(dir, "pass.mp1");
    const reqPath = join(dir, "req.mp1");

    // 1. Keygen
    const kg = await runCli(["agent", "keygen", "--out", keyPath]);
    assert.equal(kg.exitCode, 0, kg.stderr);
    const keyJson = JSON.parse(readFileSync(keyPath, "utf8"));
    assert.equal(keyJson.kind, "mandate_agent_key");
    assert.equal(keyJson.alg, "ES256");
    assert.ok(keyJson.thumbprint.startsWith("sha256:"));

    // 2. Create a wallet pass bound to this agent's public key
    const passToken = await makeSignedWalletPass(keyJson.publicJwk);
    writeFileSync(passPath, passToken, "utf8");

    // 3. Sign a valid €65 request
    const rq = await runCli([
      "agent", "request",
      "--pass", passPath,
      "--action", "purchase",
      "--amount", "65",
      "--currency", "EUR",
      "--target", "store.example",
      "--key", keyPath,
      "--out", reqPath,
    ]);
    assert.equal(rq.exitCode, 0, rq.stderr);
    const reqToken = rq.stdout.trim();
    assert.ok(reqToken.startsWith("mp1."));

    // 4. Verify ALLOW
    const vr = await runCli(["verify-request", "--pass", passPath, "--request", reqPath]);
    assert.equal(vr.exitCode, 0, vr.stderr);
    const vrJson = JSON.parse(vr.stdout);
    assert.equal(vrJson.decision, "ALLOW");
    assert.equal(vrJson.remaining_after_cents, 8500);

    // 5. Over-budget request (€200 > €150) -> DENY
    const over = await runCli([
      "agent", "request",
      "--pass", passPath,
      "--action", "purchase",
      "--amount", "200",
      "--currency", "EUR",
      "--target", "store.example",
      "--key", keyPath,
    ]);
    assert.equal(over.exitCode, 0, over.stderr);
    const vrOver = await runCli(["verify-request", "--pass", passPath, "--request", over.stdout.trim()]);
    assert.equal(vrOver.exitCode, 1);
    assert.equal(JSON.parse(vrOver.stdout).reason_code, "BUDGET_EXCEEDED");

    // 6. Tampered request -> DENY (INVALID_AGENT_SIGNATURE)
    const reqObj = JSON.parse(Buffer.from(reqToken.slice(4), "base64url").toString("utf8"));
    reqObj.payload.amount_cents = 100; // tamper!
    const tamperedToken = "mp1." + Buffer.from(canonicalize(reqObj)).toString("base64url");
    const vrTamper = await runCli(["verify-request", "--pass", passPath, "--request", tamperedToken]);
    assert.equal(vrTamper.exitCode, 1);
    assert.equal(JSON.parse(vrTamper.stdout).reason_code, "INVALID_AGENT_SIGNATURE");
  });
});
