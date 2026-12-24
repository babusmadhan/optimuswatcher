import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  inspectUrlPassively,
  replayAuthorizedRequest,
  validateTargetUrl,
  verifyLocalApiAuth
} from "../desktop/ui/liveInspector.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_DIST_DIR = path.resolve(__dirname, "../desktop/ui/dist");
const MAX_JSON_BYTES = 256 * 1024;

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon"
};

function sendJson(res, statusCode, body) {
  res.statusCode = statusCode;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.end(JSON.stringify(body));
}

async function readJsonBody(req) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > MAX_JSON_BYTES) {
      throw new Error("Request body too large.");
    }
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
}

export function createWebServer(options = {}) {
  const distDir = path.resolve(options.distDir || DEFAULT_DIST_DIR);
  const apiToken = options.apiToken || crypto.randomBytes(32).toString("hex");
  const scopeRegistry = new Map();

  const server = http.createServer(async (req, res) => {
    const reqUrl = new URL(req.url || "/", "http://127.0.0.1");
    const pathname = reqUrl.pathname;

    if (pathname === "/api/scope") {
      const auth = verifyLocalApiAuth(req, apiToken);
      if (!auth.ok) return sendJson(res, auth.status, { error: auth.error });

      if (req.method === "GET") {
        return sendJson(res, 200, { scopes: Array.from(scopeRegistry.values()) });
      }
      if (req.method === "POST") {
        try {
          const payload = await readJsonBody(req);
          const allowPrivate = Boolean(payload.allowPrivate);
          const validated = validateTargetUrl(payload.origin, allowPrivate);
          if (!validated.ok) return sendJson(res, 400, { error: validated.error });
          const id = crypto.randomUUID();
          const scope = {
            id,
            origin: validated.parsed.origin,
            pathPrefix:
              typeof payload.pathPrefix === "string" && payload.pathPrefix.trim()
                ? payload.pathPrefix.trim()
                : "/",
            allowPrivate
          };
          scopeRegistry.set(id, scope);
          return sendJson(res, 201, { scope });
        } catch (err) {
          return sendJson(res, 400, { error: err instanceof Error ? err.message : "Invalid scope payload" });
        }
      }
      if (req.method === "DELETE") {
        const id = reqUrl.searchParams.get("id");
        if (id) scopeRegistry.delete(id);
        return sendJson(res, 200, { removed: Boolean(id) });
      }
      return sendJson(res, 405, { error: "Method not allowed" });
    }

    if (pathname === "/api/inspect") {
      const auth = verifyLocalApiAuth(req, apiToken);
      if (!auth.ok) return sendJson(res, auth.status, { error: auth.error });

      const target = reqUrl.searchParams.get("url");
      const allowPrivate = reqUrl.searchParams.get("allowPrivate") === "true";
      if (!target) return sendJson(res, 400, { error: "Missing url query parameter" });

      try {
        const result = await inspectUrlPassively(target, { allowPrivate });
        return sendJson(res, result.status || (result.error ? 502 : 200), result);
      } catch (err) {
        return sendJson(res, 500, { error: err instanceof Error ? err.message : "Inspect error" });
      }
    }

    if (pathname === "/api/replay") {
      const auth = verifyLocalApiAuth(req, apiToken);
      if (!auth.ok) return sendJson(res, auth.status, { error: auth.error });
      if (req.method !== "POST") return sendJson(res, 405, { error: "Method not allowed" });

      try {
        const payload = await readJsonBody(req);
        const result = await replayAuthorizedRequest(payload, scopeRegistry);
        return sendJson(res, result.status || 200, result);
      } catch (err) {
        return sendJson(res, 400, { error: err instanceof Error ? err.message : "Invalid replay payload" });
      }
    }

    // Serve static files from desktop/ui/dist
    const relPath = pathname === "/" ? "index.html" : pathname.replace(/^\/+/, "");
    const resolved = path.resolve(distDir, relPath);
    if (!resolved.startsWith(distDir + path.sep) && resolved !== path.join(distDir, "index.html")) {
      res.statusCode = 403;
      res.end("Forbidden");
      return;
    }

    const filePath = fs.existsSync(resolved) && fs.statSync(resolved).isFile()
      ? resolved
      : path.join(distDir, "index.html");

    if (!fs.existsSync(filePath)) {
      res.statusCode = 404;
      res.end("UI dist not found. Run `pnpm --filter @optimus-watcher/desktop-ui build` first.");
      return;
    }

    const ext = path.extname(filePath).toLowerCase();
    res.setHeader("Content-Type", MIME_TYPES[ext] || "application/octet-stream");
    res.setHeader("X-Content-Type-Options", "nosniff");

    if (ext === ".html") {
      const html = fs.readFileSync(filePath, "utf8").replace(
        "</head>",
        `  <meta name="optimus-api-token" content="${apiToken}" />\n  </head>`
      );
      res.end(html);
      return;
    }

    fs.createReadStream(filePath).pipe(res);
  });

  return { server, apiToken, scopeRegistry };
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;
if (isMain) {
  const port = Number(process.env.PORT || 4173);
  const { server } = createWebServer();
  server.listen(port, "127.0.0.1", () => {
    console.log(`Optimus Watcher Web Server running at http://127.0.0.1:${port}`);
  });
}

