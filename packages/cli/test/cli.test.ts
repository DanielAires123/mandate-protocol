import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { execFileSync } from "node:child_process";
import { runCli } from "../src/cli.js";

test("CLI: end-to-end keygen -> pairwise-sub -> issue -> delegate -> sign-request -> verify -> inspect", async () => {
  const dir = mkdtempSync(join(tmpdir(), "mandate-cli-test-"));
  try {
    const humanKey = join(dir, "human.json");
    const agentAKey = join(dir, "agentA.json");
    const agentBKey = join(dir, "agentB.json");
    const rootFile = join(dir, "root.json");
    const subFile = join(dir, "subB.json");
    const reqFile = join(dir, "reqB.json");

    // 1. Keygen
    assert.equal((await runCli(["keygen", "--role", "human", "--out", humanKey])).exitCode, 0);
    assert.equal((await runCli(["keygen", "--role", "agent", "--out", agentAKey])).exitCode, 0);
    assert.equal((await runCli(["keygen", "--role", "agent", "--out", agentBKey])).exitCode, 0);

    // 2. Pairwise sub
    const pwRes = await runCli([
      "pairwise-sub",
      "--human-pub",
      humanKey,
      "--audience",
      "https://merchant.example",
    ]);
    assert.equal(pwRes.exitCode, 0);
    const pwJson = JSON.parse(pwRes.stdout) as { sub: string; pairwise: boolean };
    assert.ok(pwJson.sub.startsWith("did:mandate:pwh:"));
    assert.equal(pwJson.pairwise, true);

    // 3. Issue root mandate with pairwise sub + policy
    const issueRes = await runCli([
      "issue",
      "--iss",
      "https://consent.mandate.example",
      "--aud",
      "https://merchant.example",
      "--sub",
      "pairwise",
      "--human-key",
      humanKey,
      "--agent-pub",
      agentAKey,
      "--scopes",
      "payments:create,orders:read",
      "--targets",
      "https://merchant.example/pay,https://merchant.example/orders",
      "--max-amount",
      "100",
      "--currency",
      "EUR",
      "--max-calls",
      "5",
      "--countries",
      "PT,DE",
      "--out",
      rootFile,
    ]);
    assert.equal(issueRes.exitCode, 0);

    // 4. Delegate attenuated sub-mandate to Agent B
    const delRes = await runCli([
      "delegate",
      "--parent",
      rootFile,
      "--delegator-key",
      agentAKey,
      "--delegate-pub",
      agentBKey,
      "--scopes",
      "payments:create",
      "--targets",
      "https://merchant.example/pay",
      "--max-amount",
      "30",
      "--max-calls",
      "2",
      "--out",
      subFile,
    ]);
    assert.equal(delRes.exitCode, 0);

    // 5. Sign request as Agent B
    const signRes = await runCli([
      "sign-request",
      "--mandate",
      subFile,
      "--agent-key",
      agentBKey,
      "--method",
      "POST",
      "--target",
      "https://merchant.example/pay",
      "--action",
      "payments:create",
      "--amount",
      "20",
      "--currency",
      "EUR",
      "--country",
      "PT",
      "--out",
      reqFile,
    ]);
    assert.equal(signRes.exitCode, 0);

    // 6. Verify full chain
    const verifyRes = await runCli([
      "verify",
      "--mandate",
      rootFile,
      "--sub-mandates",
      subFile,
      "--request",
      reqFile,
      "--audience",
      "https://merchant.example",
      "--trusted-human-key",
      humanKey,
    ]);
    assert.equal(verifyRes.exitCode, 0);
    const verified = JSON.parse(verifyRes.stdout) as { valid: boolean; delegationDepth: number };
    assert.equal(verified.valid, true);
    assert.equal(verified.delegationDepth, 1);

    // 7. Inspect root mandate and sub-mandate
    const inspRoot = await runCli(["inspect", rootFile]);
    assert.equal(inspRoot.exitCode, 0);
    const inspRootJson = JSON.parse(inspRoot.stdout) as { kind: string; summary: { pairwiseSubject: boolean } };
    assert.equal(inspRootJson.kind, "SignedMandate");
    assert.equal(inspRootJson.summary.pairwiseSubject, true);

    const inspSub = await runCli(["inspect", subFile]);
    assert.equal(inspSub.exitCode, 0);
    const inspSubJson = JSON.parse(inspSub.stdout) as { kind: string; summary: { depth: number } };
    assert.equal(inspSubJson.kind, "SignedSubMandate");
    assert.equal(inspSubJson.summary.depth, 1);

    // 8. Negative test: delegation escalation fails with exitCode 1
    const badDel = await runCli([
      "delegate",
      "--parent",
      rootFile,
      "--delegator-key",
      agentAKey,
      "--delegate-pub",
      agentBKey,
      "--scopes",
      "admin:root",
      "--targets",
      "https://merchant.example/pay",
      "--max-amount",
      "30",
    ]);
    assert.equal(badDel.exitCode, 1);
    assert.ok(badDel.stderr.includes("Scope escalation"));

    // 9. Negative test: verify with wrong audience fails with exitCode 1
    const badAud = await runCli([
      "verify",
      "--mandate",
      rootFile,
      "--sub-mandates",
      subFile,
      "--request",
      reqFile,
      "--audience",
      "https://other-merchant.example",
      "--trusted-human-key",
      humanKey,
    ]);
    assert.equal(badAud.exitCode, 1);
    assert.equal((JSON.parse(badAud.stdout) as { errorCode: string }).errorCode, "AUDIENCE_MISMATCH");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("CLI: compiled dist/cli.js binary executes directly with node", () => {
  const binPath = join(process.cwd(), "dist", "cli.js");
  const helpOut = execFileSync(process.execPath, [binPath, "--help"], { encoding: "utf8" });
  assert.ok(helpOut.includes("Mandate Protocol v0.1.20 CLI"));

  const keyOut = execFileSync(process.execPath, [binPath, "keygen", "--role", "agent"], { encoding: "utf8" });
  const parsed = JSON.parse(keyOut) as { role: string; alg: string; publicKeyBase64Url: string };
  assert.equal(parsed.role, "agent");
  assert.equal(parsed.alg, "EdDSA");
  assert.ok(parsed.publicKeyBase64Url.length > 20);
});

test("CLI: keygen supports issuer and verifier roles and rejects unknown roles", async () => {
  const issuer = await runCli(["keygen", "--role", "issuer"]);
  assert.equal(issuer.exitCode, 0);
  assert.equal((JSON.parse(issuer.stdout) as { alg: string }).alg, "EdDSA");

  const verifier = await runCli(["keygen", "--role", "verifier"]);
  assert.equal(verifier.exitCode, 0);
  assert.equal((JSON.parse(verifier.stdout) as { alg: string }).alg, "EdDSA");

  const bad = await runCli(["keygen", "--role", "unknown"]);
  assert.equal(bad.exitCode, 1);
});

test("CLI: issue with semantic intentHash, UTC hours, and stepUpThreshold policy flags", async () => {
  const dir = mkdtempSync(join(tmpdir(), "mandate-cli-policy-"));
  try {
    const hKey = join(dir, "h.json");
    const aKey = join(dir, "a.json");
    const mFile = join(dir, "m.json");
    await runCli(["keygen", "--role", "human", "--out", hKey]);
    await runCli(["keygen", "--role", "agent", "--out", aKey]);

    const res = await runCli([
      "issue",
      "--iss",
      "https://consent.mandate.example",
      "--aud",
      "https://merchant.example",
      "--sub",
      "human:alice@example.com",
      "--human-key",
      hKey,
      "--agent-pub",
      aKey,
      "--scopes",
      "payments:create",
      "--targets",
      "https://merchant.example/pay",
      "--max-amount-decimal",
      "49.99",
      "--currency",
      "EUR",
      "--intent-action",
      "payments:create",
      "--intent-target",
      "https://merchant.example/pay",
      "--intent-params",
      '{"sku":"PRO-1"}',
      "--utc-hours",
      "9-17",
      "--step-up",
      "25",
      "--out",
      mFile,
    ]);
    assert.equal(res.exitCode, 0);
    const insp = await runCli(["inspect", mFile]);
    const parsed = JSON.parse(insp.stdout) as {
      summary: { policy: { intentHash?: string; stepUpThreshold?: number; allowedUtcHours?: { startHour: number; endHour: number } } };
    };
    assert.ok(parsed.summary.policy.intentHash && parsed.summary.policy.intentHash.length > 20);
    assert.equal(parsed.summary.policy.stepUpThreshold, 25);
    assert.deepEqual(parsed.summary.policy.allowedUtcHours, { startHour: 9, endHour: 17 });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("CLI: unknown command returns exitCode 1 with helpful stderr", async () => {
  const res = await runCli(["not-a-command"]);
  assert.equal(res.exitCode, 1);
  assert.ok(res.stderr.includes("Unknown command"));
});
