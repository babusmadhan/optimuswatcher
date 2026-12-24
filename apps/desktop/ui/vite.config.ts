import crypto from "node:crypto";
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import {
  inspectUrlPassively,
  replayAuthorizedRequest,
  validateTargetUrl,
  verifyLocalApiAuth
} from "./liveInspector.mjs";

const devApiToken = crypto.randomBytes(32).toString("hex");
const devScopeRegistry = new Map();

async function readJsonBody(req) {
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  return JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
}

function sendJson(res, statusCode, body) {
  res.statusCode = statusCode;
  res.setHeader("Content-Type", "application/json");
  res.end(JSON.stringify(body));
}

function liveInspectPlugin() {
  return {
    name: "optimus-live-inspect",
    apply: "serve", // Dev server only — never included in production builds
    transformIndexHtml(html) {
      return html.replace(
        "</head>",
        `  <meta name="optimus-api-token" content="${devApiToken}" />\n  </head>`
      );
    },
    configureServer(server) {
      server.middlewares.use("/api/scope", async (req, res) => {
        const auth = verifyLocalApiAuth(req, devApiToken);
        if (!auth.ok) {
          sendJson(res, auth.status, { error: auth.error });
          return;
        }
        if (req.method === "GET") {
          sendJson(res, 200, { scopes: Array.from(devScopeRegistry.values()) });
          return;
        }
        if (req.method === "POST") {
          try {
            const payload = await readJsonBody(req);
            const allowPrivate = Boolean(payload.allowPrivate);
            const validated = validateTargetUrl(payload.origin, allowPrivate);
            if (!validated.ok) {
              sendJson(res, 400, { error: validated.error });
              return;
            }
            const id = crypto.randomUUID();
            const scope = {
              id,
              origin: validated.parsed.origin,
              pathPrefix: typeof payload.pathPrefix === "string" && payload.pathPrefix.trim()
                ? payload.pathPrefix.trim()
                : "/",
              allowPrivate
            };
            devScopeRegistry.set(id, scope);
            sendJson(res, 201, { scope });
          } catch (err) {
            sendJson(res, 400, { error: err instanceof Error ? err.message : "Invalid scope payload" });
          }
          return;
        }
        if (req.method === "DELETE") {
          const reqUrl = new URL(req.url || "/", "http://127.0.0.1");
          const id = reqUrl.searchParams.get("id");
          if (id) devScopeRegistry.delete(id);
          sendJson(res, 200, { removed: Boolean(id) });
          return;
        }
        sendJson(res, 405, { error: "Method not allowed" });
      });

      server.middlewares.use("/api/inspect", async (req, res) => {
        const auth = verifyLocalApiAuth(req, devApiToken);
        if (!auth.ok) {
          sendJson(res, auth.status, { error: auth.error });
          return;
        }
        try {
          const reqUrl = new URL(req.url || "/", "http://127.0.0.1");
          const target = reqUrl.searchParams.get("url");
          const allowPrivate = reqUrl.searchParams.get("allowPrivate") === "true";
          if (!target) {
            sendJson(res, 400, { error: "Missing url query parameter" });
            return;
          }
          const result = await inspectUrlPassively(target, { allowPrivate });
          sendJson(res, result.status || (result.error ? 502 : 200), result);
        } catch (err) {
          sendJson(res, 500, { error: err instanceof Error ? err.message : "Inspect error" });
        }
      });

      server.middlewares.use("/api/replay", async (req, res) => {
        const auth = verifyLocalApiAuth(req, devApiToken);
        if (!auth.ok) {
          sendJson(res, auth.status, { error: auth.error });
          return;
        }
        if (req.method !== "POST") {
          sendJson(res, 405, { error: "Method not allowed" });
          return;
        }
        try {
          const payload = await readJsonBody(req);
          const result = await replayAuthorizedRequest(payload, devScopeRegistry);
          sendJson(res, result.status || 200, result);
        } catch (err) {
          sendJson(res, 400, { error: err instanceof Error ? err.message : "Invalid replay payload" });
        }
      });
    }
  };
}

export default defineConfig({
  base: "./",
  server: {
    host: "127.0.0.1",
    strictPort: false
  },
  build: {
    rollupOptions: {
      output: {
        manualChunks: {
          "react-vendor": ["react", "react-dom"],
          icons: ["lucide-react"]
        }
      }
    }
  },
  plugins: [react(), tailwindcss(), liveInspectPlugin()]
});
