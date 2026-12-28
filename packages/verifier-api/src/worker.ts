import { createVerifierApp } from "./app.js";

const defaultApp = createVerifierApp();

/**
 * Cloudflare Workers module entrypoint.
 */
export default {
  fetch(request: Request): Promise<Response> {
    return defaultApp.fetch(request);
  },
};
