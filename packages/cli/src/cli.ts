#!/usr/bin/env node
import { readFileSync, writeFileSync } from "node:fs";
import {
  decodeMp1OrJson,
  encodeMp1,
  generateWalletAgentKey,
  signWalletAgentRequest,
  verifyWalletAgentRequest,
  type AgentKeyFile,
  type SignedWalletAgentRequest,
  type WalletMandateSnapshot,
} from "./agent.js";

import { pathToFileURL } from "node:url";
import {
  InMemoryMandateStore,
  computeIntentHash,
  createMandate,
  derivePairwiseSubject,
  describeMandate,
  generateAgentKeyPair,
  generateHumanKeyPair,
  generateVerifierKeyPair,
  isPairwiseSubject,
  issueSubMandate,
  signAgentRequest,
  signMandate,
  verifyAgentRequest,
  type MandatePolicy,
  type SignedAgentRequest,
  type SignedMandate,
  type SignedSubMandate,
} from "@mandate-protocol/sdk";

export interface CliResult {
  exitCode: number;
  stdout: string;
  stderr: string;
}

interface KeyFileJson {
  role: string;
  alg: "ES256" | "EdDSA";
  publicKeyBase64Url: string;
  privateKeyBase64Url: string;
  createdAt: string;
}

function parseFlags(args: string[]): { positional: string[]; flags: Record<string, string | boolean> } {
  const positional: string[] = [];
  const flags: Record<string, string | boolean> = {};
  for (let i = 0; i < args.length; i++) {
    const token = args[i]!;
    if (token.startsWith("--")) {
      const eq = token.indexOf("=");
      if (eq !== -1) {
        flags[token.slice(2, eq)] = token.slice(eq + 1);
      } else {
        const key = token.slice(2);
        const next = args[i + 1];
        if (next !== undefined && !next.startsWith("--")) {
          flags[key] = next;
          i++;
        } else {
          flags[key] = true;
        }
      }
    } else {
      positional.push(token);
    }
  }
  return { positional, flags };
}

function strFlag(flags: Record<string, string | boolean>, name: string): string | undefined {
  const v = flags[name];
  return typeof v === "string" ? v : undefined;
}

function reqFlag(flags: Record<string, string | boolean>, name: string): string {
  const v = strFlag(flags, name);
  if (!v) throw new Error(`Missing required flag --${name}`);
  return v;
}

function readJsonFile<T>(filePath: string): T {
  const raw = readFileSync(filePath, "utf8");
  return JSON.parse(raw) as T;
}

function resolvePublicKeyInput(value: string): string {
  // If value points to a JSON keyfile, extract publicKeyBase64Url; otherwise treat as raw base64url key
  if (value.endsWith(".json")) {
    const kf = readJsonFile<Partial<KeyFileJson>>(value);
    if (!kf.publicKeyBase64Url) {
      throw new Error(`Key file "${value}" does not contain publicKeyBase64Url`);
    }
    return kf.publicKeyBase64Url;
  }
  return value;
}

function writeOrReturn(obj: unknown, outPath?: string): string {
  const json = JSON.stringify(obj, null, 2);
  if (outPath) {
    writeFileSync(outPath, json + "\n", "utf8");
  }
  return json;
}

function splitCsv(val: string): string[] {
  return val
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

const HELP_TEXT = `Mandate Protocol v0.7.0 (Mandate Protocol v0.1.20 CLI compatible, zero runtime dependencies)

Usage:
  mandate <command> [options]

Commands:
  keygen         Generate an ES256 (human) or Ed25519 (agent/issuer/verifier) keypair
  issue          Create and sign a root Human Mandate (with optional policy firewall)
  delegate       Issue an attenuated child SubMandate from a parent Mandate/SubMandate
  sign-request   Sign an AgentRequest with an agent's Ed25519 key
  verify         Verify a Mandate (+ optional SubMandates chain) and SignedAgentRequest
  inspect        Inspect a Mandate, SubMandate, AgentRequest, Receipt, or Bundle JSON file
  describe       Translate a Mandate or SubMandate JSON file into plain English
  pairwise-sub   Derive a privacy-preserving pairwise Proof-of-Humanity subject DID
  agent keygen   Generate a WebCrypto ECDSA P-256 agent keypair (for Mandate Wallet & Studio)
  agent request  Sign a real mp1. agent request against a Wallet/Studio pass
  verify-request Verify a signed mp1. agent request against an mp1. Wallet/Studio pass
`;

export async function runCli(argv: string[]): Promise<CliResult> {
  const [command, ...rest] = argv;
  if (!command || command === "--help" || command === "-h" || command === "help") {
    return { exitCode: 0, stdout: HELP_TEXT, stderr: "" };
  }

  const { positional, flags } = parseFlags(rest);

  try {
    if (command === "keygen") {
      const role = strFlag(flags, "role") ?? "human";
      let kp;
      if (role === "human") {
        kp = await generateHumanKeyPair();
      } else if (role === "agent" || role === "issuer") {
        kp = await generateAgentKeyPair();
      } else if (role === "verifier") {
        kp = await generateVerifierKeyPair();
      } else {
        throw new Error(`Unknown role "${role}". Expected human|agent|issuer|verifier`);
      }

      const keyDoc: KeyFileJson = {
        role,
        alg: kp.alg,
        publicKeyBase64Url: kp.publicKeyBase64Url,
        privateKeyBase64Url: kp.privateKeyBase64Url,
        createdAt: new Date().toISOString(),
      };
      const out = writeOrReturn(keyDoc, strFlag(flags, "out"));
      return { exitCode: 0, stdout: out + "\n", stderr: "" };
    }

    if (command === "pairwise-sub") {
      const humanPub = resolvePublicKeyInput(reqFlag(flags, "human-pub"));
      const audience = reqFlag(flags, "audience");
      const salt = strFlag(flags, "salt");
      const sub = await derivePairwiseSubject(humanPub, audience, salt);
      const out = writeOrReturn({ sub, audience, pairwise: true }, strFlag(flags, "out"));
      return { exitCode: 0, stdout: out + "\n", stderr: "" };
    }

    if (command === "issue") {
      const iss = reqFlag(flags, "iss");
      const aud = reqFlag(flags, "aud");
      const humanKeyFile = readJsonFile<KeyFileJson>(reqFlag(flags, "human-key"));
      const agentPub = resolvePublicKeyInput(reqFlag(flags, "agent-pub"));
      const scopes = splitCsv(reqFlag(flags, "scopes"));
      const allowedTargets = splitCsv(reqFlag(flags, "targets"));
      const rawSub = reqFlag(flags, "sub");
      const sub =
        rawSub === "pairwise"
          ? await derivePairwiseSubject(humanKeyFile.publicKeyBase64Url, aud, strFlag(flags, "salt"))
          : rawSub;

      const maxAmountStr = strFlag(flags, "max-amount");
      const maxAmountDecimal = strFlag(flags, "max-amount-decimal");
      const currency = strFlag(flags, "currency");
      const maxCallsStr = strFlag(flags, "max-calls");
      const ttlStr = strFlag(flags, "ttl");

      const policy: MandatePolicy = {};
      const intentAction = strFlag(flags, "intent-action");
      const intentTarget = strFlag(flags, "intent-target");
      const intentParams = strFlag(flags, "intent-params");
      if (intentAction && intentTarget && intentParams) {
        policy.intentHash = await computeIntentHash({
          action: intentAction,
          target: intentTarget,
          params: JSON.parse(intentParams) as Record<string, unknown>,
        });
      }
      const utcHours = strFlag(flags, "utc-hours");
      if (utcHours) {
        const [s, e] = utcHours.split("-").map((n) => Number(n));
        if (s === undefined || e === undefined || Number.isNaN(s) || Number.isNaN(e)) {
          throw new Error('--utc-hours must be formatted as "start-end" (e.g. "9-17")');
        }
        policy.allowedUtcHours = { startHour: s, endHour: e };
      }
      const stepUpStr = strFlag(flags, "step-up");
      if (stepUpStr !== undefined) {
        policy.stepUpThreshold = Number(stepUpStr);
      }
      const countriesStr = strFlag(flags, "countries");
      if (countriesStr) {
        policy.allowedCountries = splitCsv(countriesStr);
      }

      const payload = createMandate({
        iss,
        aud,
        sub,
        humanPublicKey: humanKeyFile.publicKeyBase64Url,
        agentPublicKey: agentPub,
        scopes,
        allowedTargets,
        ...(maxAmountStr !== undefined ? { maxAmount: Number(maxAmountStr) } : {}),
        ...(maxAmountDecimal !== undefined ? { maxAmountDecimal } : {}),
        ...(currency !== undefined ? { currency } : {}),
        ...(maxCallsStr !== undefined ? { maxCalls: Number(maxCallsStr) } : {}),
        ...(ttlStr !== undefined ? { ttlSeconds: Number(ttlStr) } : {}),
        ...(Object.keys(policy).length > 0 ? { policy } : {}),
      });

      const signed = await signMandate(payload, humanKeyFile.privateKeyBase64Url);
      const out = writeOrReturn(signed, strFlag(flags, "out"));
      return { exitCode: 0, stdout: out + "\n", stderr: "" };
    }

    if (command === "delegate") {
      const parent = readJsonFile<SignedMandate | SignedSubMandate>(reqFlag(flags, "parent"));
      const delegatorKey = readJsonFile<KeyFileJson>(reqFlag(flags, "delegator-key"));
      const delegatePub = resolvePublicKeyInput(reqFlag(flags, "delegate-pub"));
      const scopes = splitCsv(reqFlag(flags, "scopes"));
      const allowedTargets = splitCsv(reqFlag(flags, "targets"));
      const maxAmountStr = strFlag(flags, "max-amount");
      const maxAmountDecimal = strFlag(flags, "max-amount-decimal");
      const currency = strFlag(flags, "currency");
      const maxCallsStr = strFlag(flags, "max-calls");
      const ttlStr = strFlag(flags, "ttl");
      const countriesStr = strFlag(flags, "countries");

      const sub = await issueSubMandate(
        {
          parent,
          delegatePublicKey: delegatePub,
          scopes,
          allowedTargets,
          ...(maxAmountStr !== undefined ? { maxAmount: Number(maxAmountStr) } : {}),
          ...(maxAmountDecimal !== undefined ? { maxAmountDecimal } : {}),
          ...(currency !== undefined ? { currency } : {}),
          ...(maxCallsStr !== undefined ? { maxCalls: Number(maxCallsStr) } : {}),
          ...(ttlStr !== undefined ? { ttlSeconds: Number(ttlStr) } : {}),
          ...(countriesStr ? { policy: { allowedCountries: splitCsv(countriesStr) } } : {}),
        },
        delegatorKey.privateKeyBase64Url,
      );

      const out = writeOrReturn(sub, strFlag(flags, "out"));
      return { exitCode: 0, stdout: out + "\n", stderr: "" };
    }

    if (command === "sign-request") {
      const mandateDoc = readJsonFile<SignedMandate | SignedSubMandate>(reqFlag(flags, "mandate"));
      const agentKey = readJsonFile<KeyFileJson>(reqFlag(flags, "agent-key"));
      const method = strFlag(flags, "method") ?? "POST";
      const target = reqFlag(flags, "target");
      const action = reqFlag(flags, "action");
      const amountStr = strFlag(flags, "amount");
      const amountDecimal = strFlag(flags, "amount-decimal");
      const currency = strFlag(flags, "currency");
      const intentHash = strFlag(flags, "intent-hash");
      const country = strFlag(flags, "country");

      const req = await signAgentRequest(
        {
          method,
          target,
          action,
          mandateJti: mandateDoc.payload.jti,
          ...(amountStr !== undefined ? { amount: Number(amountStr) } : {}),
          ...(amountDecimal !== undefined ? { amountDecimal } : {}),
          ...(currency !== undefined ? { currency } : {}),
          ...(intentHash !== undefined ? { intentHash } : {}),
          ...(country !== undefined ? { country } : {}),
        },
        agentKey.privateKeyBase64Url,
        agentKey.publicKeyBase64Url,
      );

      const out = writeOrReturn(req, strFlag(flags, "out"));
      return { exitCode: 0, stdout: out + "\n", stderr: "" };
    }

    if (command === "verify") {
      const mandate = readJsonFile<SignedMandate>(reqFlag(flags, "mandate"));
      const agentRequest = readJsonFile<SignedAgentRequest>(reqFlag(flags, "request"));
      const expectedAudience = reqFlag(flags, "audience");

      const subMandatesFlag = strFlag(flags, "sub-mandates");
      const subMandates = subMandatesFlag
        ? splitCsv(subMandatesFlag).map((p) => readJsonFile<SignedSubMandate>(p))
        : undefined;

      const trustedHumanKeys: Record<string, string> = {};
      const thk = strFlag(flags, "trusted-human-key");
      if (thk) {
        const eq = thk.indexOf("=");
        if (eq === -1) {
          trustedHumanKeys[mandate.payload.sub] = resolvePublicKeyInput(thk);
        } else {
          trustedHumanKeys[thk.slice(0, eq)] = resolvePublicKeyInput(thk.slice(eq + 1));
        }
      }

      const trustedIssuers: Record<string, string> = {};
      const ti = strFlag(flags, "trusted-issuer");
      if (ti) {
        const eq = ti.indexOf("=");
        if (eq === -1) {
          trustedIssuers[mandate.payload.iss] = resolvePublicKeyInput(ti);
        } else {
          trustedIssuers[ti.slice(0, eq)] = resolvePublicKeyInput(ti.slice(eq + 1));
        }
      }

      const store = new InMemoryMandateStore();
      const result = await verifyAgentRequest({
        mandate,
        agentRequest,
        ...(subMandates ? { subMandates } : {}),
        store,
        expectedAudience,
        ...(Object.keys(trustedHumanKeys).length > 0 ? { trustedHumanKeys } : {}),
        ...(Object.keys(trustedIssuers).length > 0 ? { trustedIssuers } : {}),
        ...(strFlag(flags, "expected-action") ? { expectedAction: strFlag(flags, "expected-action") } : {}),
        ...(strFlag(flags, "expected-target") ? { expectedTarget: strFlag(flags, "expected-target") } : {}),
        ...(strFlag(flags, "expected-amount") !== undefined
          ? { expectedAmount: Number(strFlag(flags, "expected-amount")) }
          : {}),
        ...(strFlag(flags, "expected-country") ? { expectedCountry: strFlag(flags, "expected-country") } : {}),
      });

      const out = JSON.stringify(result, null, 2) + "\n";
      return { exitCode: result.valid ? 0 : 1, stdout: out, stderr: "" };
    }

    if (command === "inspect") {
      const targetFile = positional[0] ?? strFlag(flags, "file");
      if (!targetFile) {
        throw new Error("inspect requires a file path: mandate inspect <file>");
      }
      const doc = readJsonFile<Record<string, unknown>>(targetFile);
      const now = Math.floor(Date.now() / 1000);
      let kind = "unknown";
      let summary: Record<string, unknown> = {};

      if ("humanSignature" in doc && doc["payload"] && typeof doc["payload"] === "object") {
        kind = "SignedMandate";
        const p = doc["payload"] as SignedMandate["payload"];
        summary = {
          jti: p.jti,
          iss: p.iss,
          aud: p.aud,
          sub: p.sub,
          pairwiseSubject: isPairwiseSubject(p.sub),
          scopes: p.scopes,
          allowedTargets: p.allowedTargets,
          maxAmount: p.maxAmount ?? p.maxAmountDecimal ?? null,
          currency: p.currency ?? null,
          maxCalls: p.maxCalls ?? null,
          policy: p.policy ?? null,
          ttlRemainingSeconds: p.exp - now,
          expired: now >= p.exp,
        };
      } else if ("delegatorSignature" in doc && doc["payload"] && typeof doc["payload"] === "object") {
        kind = "SignedSubMandate";
        const p = doc["payload"] as SignedSubMandate["payload"];
        summary = {
          jti: p.jti,
          parentJti: p.parentJti,
          rootJti: p.rootJti,
          depth: p.depth,
          aud: p.aud,
          sub: p.sub,
          scopes: p.scopes,
          allowedTargets: p.allowedTargets,
          maxAmount: p.maxAmount ?? p.maxAmountDecimal ?? null,
          currency: p.currency ?? null,
          maxCalls: p.maxCalls ?? null,
          policy: p.policy ?? null,
          ttlRemainingSeconds: p.exp - now,
          expired: now >= p.exp,
        };
      } else if ("agentSignature" in doc && doc["payload"] && typeof doc["payload"] === "object") {
        kind = "SignedAgentRequest";
        const p = doc["payload"] as SignedAgentRequest["payload"];
        summary = {
          mandateJti: p.mandateJti,
          method: p.method,
          action: p.action,
          target: p.target,
          amount: p.amount ?? p.amountDecimal ?? null,
          currency: p.currency ?? null,
          nonce: p.nonce,
          intentHash: p.intentHash ?? null,
          stepUpApproved: p.stepUpApproved ?? false,
          country: p.country ?? null,
        };
      } else if ("verifierSignature" in doc && doc["payload"] && typeof doc["payload"] === "object") {
        kind = "SignedExecutionReceipt";
        summary = doc["payload"] as Record<string, unknown>;
      } else if ("chainHeadHash" in doc && "merkleRoot" in doc) {
        kind = "ComplianceBundle";
        summary = {
          bundleId: (doc["metadata"] as Record<string, unknown> | undefined)?.["bundleId"] ?? null,
          entryCount: doc["entryCount"],
          chainHeadHash: doc["chainHeadHash"],
          merkleRoot: doc["merkleRoot"],
          verification: doc["verification"],
        };
      }

      const out = JSON.stringify({ kind, summary }, null, 2) + "\n";
      return { exitCode: 0, stdout: out, stderr: "" };
    }

    if (command === "describe") {
      const targetFile = positional[0] ?? strFlag(flags, "file");
      if (!targetFile) {
        throw new Error("describe requires a file path: mandate describe <file>");
      }
      const doc = readJsonFile<Record<string, unknown>>(targetFile);
      const isSignedMandate = "humanSignature" in doc && doc["payload"] && typeof doc["payload"] === "object";
      const isSignedSub = "delegatorSignature" in doc && doc["payload"] && typeof doc["payload"] === "object";
      const isPayload = typeof doc["jti"] === "string" && Array.isArray(doc["scopes"]) && Array.isArray(doc["allowedTargets"]);
      if (!isSignedMandate && !isSignedSub && !isPayload) {
        throw new Error(`File "${targetFile}" does not contain a Mandate or Sub-Mandate`);
      }
      const description = describeMandate(doc as unknown as SignedMandate | SignedSubMandate);
      if (flags["json"]) {
        const kind = isSignedMandate ? "SignedMandate" : isSignedSub ? "SignedSubMandate" : "MandatePayload";
        return { exitCode: 0, stdout: JSON.stringify({ kind, description }, null, 2) + "\n", stderr: "" };
      }
      return { exitCode: 0, stdout: description + "\n", stderr: "" };
    }


    if (command === "agent") {
      const sub = positional[0];
      if (sub === "keygen") {
        const keyFile = await generateWalletAgentKey();
        const out = writeOrReturn(keyFile, strFlag(flags, "out"));
        return { exitCode: 0, stdout: out + "\n", stderr: "" };
      }

      if (sub === "request") {
        const passInput = reqFlag(flags, "pass");
        const keyPath = reqFlag(flags, "key");
        const action = reqFlag(flags, "action");
        const target = reqFlag(flags, "target");
        const currency = (strFlag(flags, "currency") ?? "EUR").toUpperCase();
        const description = strFlag(flags, "description");
        const format = (strFlag(flags, "format") ?? "mp1").toLowerCase();

        const amountCentsRaw = strFlag(flags, "amount-cents");
        const amountRaw = strFlag(flags, "amount");
        let amountCents: number;
        if (amountCentsRaw !== undefined) {
          amountCents = Math.round(Number(amountCentsRaw));
        } else if (amountRaw !== undefined) {
          amountCents = Math.round(Number(amountRaw) * 100);
        } else {
          throw new Error("Missing required flag --amount (e.g. 65) or --amount-cents (e.g. 6500)");
        }
        if (!Number.isFinite(amountCents) || amountCents < 0) {
          throw new Error("Invalid --amount value");
        }

        const passDoc = decodeMp1OrJson<Record<string, unknown>>(passInput);
        let mandateId: string | undefined;
        if (passDoc["kind"] === "mandate_snapshot" && passDoc["payload"] && typeof passDoc["payload"] === "object") {
          mandateId = String((passDoc["payload"] as Record<string, unknown>)["mandate_id"] ?? "");
        } else if (typeof passDoc["id"] === "string") {
          // Compact QR mp1. token
          mandateId = passDoc["id"];
        } else if (passDoc["payload"] && typeof passDoc["payload"] === "object") {
          const p = passDoc["payload"] as Record<string, unknown>;
          mandateId = String(p["mandate_id"] ?? p["jti"] ?? "");
        }
        if (!mandateId) {
          throw new Error("Could not extract mandate_id from --pass token/file");
        }

        const keyFile = readJsonFile<AgentKeyFile>(keyPath);
        if (!keyFile.privateJwk || !keyFile.publicJwk) {
          throw new Error(`Key file "${keyPath}" is not a valid ECDSA P-256 agent key (run "mandate agent keygen")`);
        }

        const signed = await signWalletAgentRequest({
          mandateId,
          action,
          amountCents,
          currency,
          target,
          description,
          keyFile,
        });

        let outputText: string;
        if (format === "json") {
          outputText = JSON.stringify(signed, null, 2);
        } else if (format === "mcp") {
          outputText = JSON.stringify(
            {
              jsonrpc: "2.0",
              method: "tools/call",
              params: {
                name: action,
                arguments: { amount_cents: amountCents, currency, target },
                _meta: {
                  "mandate-protocol/request": signed,
                  "mandate-protocol/token": encodeMp1(signed),
                },
              },
            },
            null,
            2
          );
        } else {
          outputText = encodeMp1(signed);
        }

        const outPath = strFlag(flags, "out");
        if (outPath) {
          writeFileSync(outPath, outputText + "\n", "utf8");
        }
        return { exitCode: 0, stdout: outputText + "\n", stderr: "" };
      }

      throw new Error(`Unknown agent subcommand "${sub ?? ""}". Use "mandate agent keygen" or "mandate agent request".`);
    }

    if (command === "verify-request") {
      const passInput = reqFlag(flags, "pass");
      const reqInput = reqFlag(flags, "request");
      const spentCents = Number(strFlag(flags, "spent-cents") ?? "0");
      const revoked = Boolean(flags["revoked"]);

      const passSnapshot = decodeMp1OrJson<WalletMandateSnapshot>(passInput);
      const rawReq = decodeMp1OrJson<Record<string, unknown>>(reqInput);
      let reqDoc: SignedWalletAgentRequest;
      if (rawReq["kind"] === "mandate_agent_request") {
        reqDoc = rawReq as unknown as SignedWalletAgentRequest;
      } else if (
        rawReq["params"] &&
        typeof rawReq["params"] === "object" &&
        (rawReq["params"] as Record<string, unknown>)["_meta"]
      ) {
        const meta = (rawReq["params"] as Record<string, unknown>)["_meta"] as Record<string, unknown>;
        reqDoc = meta["mandate-protocol/request"] as SignedWalletAgentRequest;
      } else {
        throw new Error("Could not parse signed agent request from --request");
      }

      const result = await verifyWalletAgentRequest({
        passSnapshot,
        request: reqDoc,
        spentCents: Number.isFinite(spentCents) ? spentCents : 0,
        revoked,
      });
      const out = JSON.stringify(result, null, 2) + "\n";
      return { exitCode: result.decision === "DENY" ? 1 : 0, stdout: out, stderr: "" };
    }

    return { exitCode: 1, stdout: "", stderr: `Unknown command: "${command}". Run "mandate --help" for usage.\n` };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return { exitCode: 1, stdout: "", stderr: `Error: ${msg}\n` };
  }
}

// Run when invoked directly as a CLI binary
const isMain =
  typeof process !== "undefined" &&
  process.argv[1] !== undefined &&
  import.meta.url === pathToFileURL(process.argv[1]).href;

if (isMain) {
  const res = await runCli(process.argv.slice(2));
  if (res.stdout) process.stdout.write(res.stdout);
  if (res.stderr) process.stderr.write(res.stderr);
  process.exit(res.exitCode);
}
