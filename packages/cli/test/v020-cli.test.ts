import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { runCli } from "../src/cli.js";

test("CLI v0.2.0: mandate describe translates root mandate and sub-mandate into plain English", async () => {
  const dir = mkdtempSync(join(tmpdir(), "mandate-cli-describe-"));
  try {
    const hKey = join(dir, "h.json");
    const aKey = join(dir, "a.json");
    const bKey = join(dir, "b.json");
    const mFile = join(dir, "m.json");
    const subFile = join(dir, "sub.json");

    await runCli(["keygen", "--role", "human", "--out", hKey]);
    await runCli(["keygen", "--role", "agent", "--out", aKey]);
    await runCli(["keygen", "--role", "agent", "--out", bKey]);

    const issueRes = await runCli([
      "issue",
      "--iss",
      "https://consent.mandate.example",
      "--aud",
      "https://acme.example",
      "--sub",
      "human:alice@example.com",
      "--human-key",
      hKey,
      "--agent-pub",
      aKey,
      "--scopes",
      "payments:create",
      "--targets",
      "mcp://acme/checkout",
      "--max-amount",
      "150",
      "--currency",
      "EUR",
      "--max-calls",
      "5",
      "--step-up",
      "50",
      "--out",
      mFile,
    ]);
    assert.equal(issueRes.exitCode, 0);

    const descRes = await runCli(["describe", mFile]);
    assert.equal(descRes.exitCode, 0);
    assert.ok(descRes.stdout.includes("Allows this AI agent to perform payments:create on mcp://acme/checkout"));
    assert.ok(descRes.stdout.includes("up to 150.00 EUR"));
    assert.ok(descRes.stdout.includes("(max 5 calls)"));
    assert.ok(descRes.stdout.includes("requires human step-up above 50.00 EUR"));

    const jsonRes = await runCli(["describe", mFile, "--json"]);
    assert.equal(jsonRes.exitCode, 0);
    const parsed = JSON.parse(jsonRes.stdout) as { kind: string; description: string };
    assert.equal(parsed.kind, "SignedMandate");
    assert.ok(parsed.description.includes("payments:create"));

    const delRes = await runCli([
      "delegate",
      "--parent",
      mFile,
      "--delegator-key",
      aKey,
      "--delegate-pub",
      bKey,
      "--scopes",
      "payments:create",
      "--targets",
      "mcp://acme/checkout",
      "--max-amount",
      "50",
      "--out",
      subFile,
    ]);
    assert.equal(delRes.exitCode, 0);

    const subDesc = await runCli(["describe", subFile]);
    assert.equal(subDesc.exitCode, 0);
    assert.ok(subDesc.stdout.includes("Allows this sub-agent (delegation depth 1)"));
    assert.ok(subDesc.stdout.includes("up to 50.00 EUR"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("CLI v0.2.0: mandate describe rejects non-mandate JSON and missing file argument", async () => {
  const dir = mkdtempSync(join(tmpdir(), "mandate-cli-describe-err-"));
  try {
    const badFile = join(dir, "bad.json");
    writeFileSync(badFile, JSON.stringify({ hello: "world" }), "utf8");

    const badRes = await runCli(["describe", badFile]);
    assert.equal(badRes.exitCode, 1);
    assert.ok(badRes.stderr.includes("does not contain a Mandate"));

    const missingRes = await runCli(["describe"]);
    assert.equal(missingRes.exitCode, 1);
    assert.ok(missingRes.stderr.includes("requires a file path"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
