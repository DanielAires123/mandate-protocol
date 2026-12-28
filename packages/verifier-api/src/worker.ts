import { createVerifierApp, type VerifierAppOptions } from "./app.js";

const defaultApp = createVerifierApp();

/**
 * Cloudflare Workers module entrypoint for Mandate Protocol v0.1.20 Verifier API.
 * Exposes /health, /v1/verify, /v1/verify-chain, /v1/ledger, /v1/ledger/verify,
 * /v1/revoke, /v1/status/:jti, and /v1/receipts.
 */
export function createWorkerHandler(options?: VerifierAppOptions) {
  const app = createVerifierApp(options);
  return {
    fetch(request: Request): Promise<Response> {
      return app.fetch(request);
    },
  };
}

export default {
  fetch(request: Request): Promise<Response> {
    return defaultApp.fetch(request);
  },
};
