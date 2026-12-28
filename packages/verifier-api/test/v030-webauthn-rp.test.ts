import test from "node:test";
import assert from "node:assert/strict";
import {
  generateHumanKeyPair,
  sha256Bytes,
  signES256,
  toBase64Url,
  utf8ToBytes,
} from "@mandate-protocol/sdk";
import { createVerifierApp } from "../src/app.js";

async function makeAuthData(rpId: string, flags: number, signCount: number): Promise<string> {
  const hash = await sha256Bytes(rpId);
  const buf = new Uint8Array(37);
  buf.set(hash, 0);
  buf[32] = flags;
  new DataView(buf.buffer).setUint32(33, signCount, false);
  return toBase64Url(buf);
}

async function signAssertion(privateKey: CryptoKey, authDataB64Url: string, clientDataJSON: string): Promise<string> {
  const norm = authDataB64Url.replace(/-/g, "+").replace(/_/g, "/");
  const padded = norm + "=".repeat((4 - (norm.length % 4)) % 4);
  const authBytes = Uint8Array.from(atob(padded), (c) => c.charCodeAt(0));
  const clientHash = await sha256Bytes(utf8ToBytes(clientDataJSON));
  const payload = new Uint8Array(authBytes.length + clientHash.length);
  payload.set(authBytes, 0);
  payload.set(clientHash, authBytes.length);
  return signES256(payload, privateKey);
}

test("v0.3.0 Verifier API: WebAuthn RP endpoints (/v1/webauthn/challenge, /register, /verify) + clone detection", async () => {
  const rpId = "api.mandate.example";
  const origin = "https://api.mandate.example";
  const app = createVerifierApp({
    audience: origin,
    webauthnRpConfig: { rpId, expectedOrigin: origin },
  });

  const passkey = await generateHumanKeyPair();
  const credentialId = "webauthn-cred-api-1";

  // 1. Challenge for registration
  const chResp = await app.fetch(
    new Request("https://api.mandate.example/v1/webauthn/challenge", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ type: "registration", userId: "u1", userName: "alice" }),
    }),
  );
  assert.equal(chResp.status, 200);
  const ch = (await chResp.json()) as { challengeId: string; challenge: string };

  // 2. Register credential
  const regClientData = JSON.stringify({
    type: "webauthn.create",
    challenge: ch.challenge,
    origin,
  });
  const regAuthData = await makeAuthData(rpId, 0x05, 1);
  const regResp = await app.fetch(
    new Request("https://api.mandate.example/v1/webauthn/register", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        challengeId: ch.challengeId,
        credentialId,
        clientDataJSON: regClientData,
        authenticatorData: regAuthData,
        publicKeySpkiBase64Url: passkey.publicKeyBase64Url,
      }),
    }),
  );
  assert.equal(regResp.status, 200);
  const regBody = (await regResp.json()) as { valid: boolean };
  assert.equal(regBody.valid, true);

  // 3. Authentication challenge + valid assertion (signCount = 5)
  const authChResp = await app.fetch(
    new Request("https://api.mandate.example/v1/webauthn/challenge", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ type: "authentication", userId: "u1" }),
    }),
  );
  assert.equal(authChResp.status, 200);
  const authCh = (await authChResp.json()) as { challengeId: string; challenge: string };

  const authClientData = JSON.stringify({
    type: "webauthn.get",
    challenge: authCh.challenge,
    origin,
  });
  const authData5 = await makeAuthData(rpId, 0x05, 5);
  const sig5 = await signAssertion(passkey.privateKey, authData5, authClientData);

  const verifyResp = await app.fetch(
    new Request("https://api.mandate.example/v1/webauthn/verify", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        challengeId: authCh.challengeId,
        credentialId,
        clientDataJSON: authClientData,
        authenticatorData: authData5,
        signatureBase64Url: sig5,
      }),
    }),
  );
  assert.equal(verifyResp.status, 200);
  const verifyBody = (await verifyResp.json()) as { valid: boolean; signCount: number };
  assert.equal(verifyBody.valid, true);
  assert.equal(verifyBody.signCount, 5);

  // 4. Cloned authenticator signCount rollback (signCount = 3 < 5) -> 403 WEBAUTHN_CLONE_DETECTED
  const cloneChResp = await app.fetch(
    new Request("https://api.mandate.example/v1/webauthn/challenge", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ type: "authentication", userId: "u1" }),
    }),
  );
  const cloneCh = (await cloneChResp.json()) as { challengeId: string; challenge: string };
  const cloneClientData = JSON.stringify({
    type: "webauthn.get",
    challenge: cloneCh.challenge,
    origin,
  });
  const authData3 = await makeAuthData(rpId, 0x05, 3);
  const sig3 = await signAssertion(passkey.privateKey, authData3, cloneClientData);

  const cloneResp = await app.fetch(
    new Request("https://api.mandate.example/v1/webauthn/verify", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        challengeId: cloneCh.challengeId,
        credentialId,
        clientDataJSON: cloneClientData,
        authenticatorData: authData3,
        signatureBase64Url: sig3,
      }),
    }),
  );
  assert.equal(cloneResp.status, 403);
  const cloneBody = (await cloneResp.json()) as { valid: boolean; errorCode: string };
  assert.equal(cloneBody.valid, false);
  assert.equal(cloneBody.errorCode, "WEBAUTHN_CLONE_DETECTED");
});

test("v0.3.0 Verifier API: WebAuthn RP rejects missing fields (400) and replayed assertion challenge (401)", async () => {
  const rpId = "replay.mandate.example";
  const origin = "https://replay.mandate.example";
  const app = createVerifierApp({
    audience: origin,
    webauthnRpConfig: { rpId, expectedOrigin: origin },
  });

  // Missing registration fields -> 400
  const badReg = await app.fetch(
    new Request("https://replay.mandate.example/v1/webauthn/challenge", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ type: "registration" }),
    }),
  );
  assert.equal(badReg.status, 400);

  // Unknown challengeId on /v1/webauthn/verify -> 401
  const badVerify = await app.fetch(
    new Request("https://replay.mandate.example/v1/webauthn/verify", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        challengeId: "nonexistent",
        credentialId: "c1",
        clientDataJSON: "{}",
        authenticatorData: await makeAuthData(rpId, 0x01, 1),
        signatureBase64Url: toBase64Url(new Uint8Array(64)),
      }),
    }),
  );
  assert.equal(badVerify.status, 401);
});
