import http from "node:http";
import { fileURLToPath } from "node:url";
import { createVerifierApp, type VerifierApp, type VerifierAppOptions } from "./app.js";

export interface StartVerifierServerOptions extends VerifierAppOptions {
  port?: number;
  host?: string;
}

export interface RunningVerifierServer {
  server: http.Server;
  app: VerifierApp;
  port: number;
  host: string;
  baseUrl: string;
  close: () => Promise<void>;
}

async function readNodeRequestBody(req: http.IncomingMessage): Promise<Uint8Array<ArrayBuffer> | undefined> {
  if (req.method === "GET" || req.method === "HEAD" || req.method === "OPTIONS") {
    return undefined;
  }
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(typeof chunk === "string" ? Buffer.from(chunk) : chunk);
  }
  const buf = Buffer.concat(chunks);
  const out = new Uint8Array(buf.byteLength);
  out.set(buf);
  return out;
}

export async function startVerifierServer(
  options: StartVerifierServerOptions = {},
): Promise<RunningVerifierServer> {
  const host = options.host ?? "127.0.0.1";
  const requestedPort = options.port ?? 8787;
  const app = createVerifierApp(options);

  const server = http.createServer(async (req, res) => {
    try {
      const origin = `http://${req.headers.host ?? `${host}:${requestedPort}`}`;
      const url = new URL(req.url ?? "/", origin);
      const headers = new Headers();
      for (const [k, v] of Object.entries(req.headers)) {
        if (typeof v === "string") headers.set(k, v);
        else if (Array.isArray(v)) headers.set(k, v.join(", "));
      }

      const body = await readNodeRequestBody(req);
      const webReq = new Request(url.toString(), {
        method: req.method ?? "GET",
        headers,
        ...(body && body.byteLength > 0 ? { body } : {}),
      });

      const abortController = new AbortController();
      req.on("close", () => abortController.abort());
      const reqWithSignal = new Request(webReq, { signal: abortController.signal });

      const webRes = await app.fetch(reqWithSignal);
      res.statusCode = webRes.status;
      webRes.headers.forEach((value, key) => {
        res.setHeader(key, value);
      });

      const contentType = webRes.headers.get("content-type") ?? "";
      if (webRes.body && contentType.includes("text/event-stream")) {
        res.flushHeaders();
        const reader = webRes.body.getReader();
        const onClose = () => {
          reader.cancel().catch(() => {});
        };
        res.once("close", onClose);
        try {
          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            if (value) {
              res.write(Buffer.from(value));
            }
          }
        } catch {
          // Client disconnected
        } finally {
          res.off("close", onClose);
          res.end();
        }
      } else {
        const resBuf = Buffer.from(await webRes.arrayBuffer());
        res.end(resBuf);
      }
    } catch (err) {
      res.statusCode = 500;
      res.setHeader("content-type", "application/json");
      res.end(
        JSON.stringify({
          error: err instanceof Error ? err.message : "Internal server error",
        }),
      );
    }
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(requestedPort, host, () => resolve());
  });

  const address = server.address();
  const actualPort = typeof address === "object" && address ? address.port : requestedPort;
  const baseUrl = `http://${host}:${actualPort}`;

  return {
    server,
    app,
    port: actualPort,
    host,
    baseUrl,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}

// Direct CLI entrypoint: `node dist/src/server.js`
const isMain =
  typeof process !== "undefined" &&
  process.argv[1] &&
  fileURLToPath(import.meta.url) === process.argv[1];

if (isMain) {
  const port = Number(process.env["PORT"] ?? 8787);
  const host = process.env["HOST"] ?? "127.0.0.1";
  startVerifierServer({ port, host })
    .then(async (running) => {
      const kp = await running.app.getVerifierKeyPair();
      console.log(`[mandate-verifier-api] listening on ${running.baseUrl}`);
      console.log(`[mandate-verifier-api] verifierPublicKey=${kp.publicKeyBase64Url}`);
    })
    .catch((err) => {
      console.error("Failed to start verifier server:", err);
      process.exit(1);
    });
}
