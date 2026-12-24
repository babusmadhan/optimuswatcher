#!/usr/bin/env node
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const distDir = path.resolve(__dirname, "../apps/desktop/ui/dist");
const port = Number(process.env.PORT || 4173);

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml"
};

// SECURITY: HTTP inspect/replay APIs are disabled in production static builds.
// Use the Electron desktop shell (IPC) for live inspection and scope-gated replay.
const server = http.createServer((req, res) => {
  const reqUrl = new URL(req.url || "/", `http://127.0.0.1:${port}`);

  if (reqUrl.pathname.startsWith("/api/")) {
    res.writeHead(404, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "API disabled in production static server. Use Electron desktop app." }));
    return;
  }

  const reqPath = reqUrl.pathname;
  const safePath = path.normalize(reqPath === "/" ? "/index.html" : reqPath).replace(/^(\.\.[/\\])+/, "");
  const fullPath = path.join(distDir, safePath);

  if (!fullPath.startsWith(distDir) || !fs.existsSync(fullPath)) {
    res.writeHead(404, { "Content-Type": "text/plain" });
    res.end("Not found");
    return;
  }

  const ext = path.extname(fullPath);
  res.writeHead(200, {
    "Content-Type": MIME_TYPES[ext] || "application/octet-stream",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": "default-src 'self'; connect-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'"
  });
  fs.createReadStream(fullPath).pipe(res);
});

server.listen(port, "127.0.0.1", () => {
  console.log(`Optimus Watcher production UI bundle serving at http://127.0.0.1:${port} (HTTP API disabled)`);
});
