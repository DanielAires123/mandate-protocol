import test from "node:test";
import assert from "node:assert/strict";
import { httpStatusForErrorCode, MandateGuardError } from "../src/index.js";

test("v0.4.0 Middleware: maps VELOCITY_LIMIT_EXCEEDED to HTTP 429 and MULTISIG_QUORUM_NOT_MET to HTTP 403", () => {
  assert.equal(httpStatusForErrorCode("VELOCITY_LIMIT_EXCEEDED"), 429);
  assert.equal(httpStatusForErrorCode("MULTISIG_QUORUM_NOT_MET"), 403);
  const err = new MandateGuardError("VELOCITY_LIMIT_EXCEEDED", "Too fast");
  assert.equal(err.statusCode, 429);
});
