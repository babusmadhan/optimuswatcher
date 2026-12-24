import http from "node:http";
import https from "node:https";
import dns from "node:dns";
import net from "node:net";
import crypto from "node:crypto";

const SENSITIVE_HEADERS = new Set([
  "authorization",
  "cookie",
  "set-cookie",
  "proxy-authorization"
]);

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "::1", "[::1]"]);
const ALLOWED_METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]);
const MAX_BODY_BYTES = 128 * 1024;
const MAX_REDIRECTS = 5;

function parseIpv4ToInt(ip) {
  const parts = String(ip).split(".");
  if (parts.length !== 4) return null;
  let num = 0;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    num = ((num << 8) | n) >>> 0;
  }
  return num;
}

function isBlockedIpv4(ip) {
  const n = parseIpv4ToInt(ip);
  if (n === null) return false;
  const b0 = (n >>> 24) & 0xff;
  const b1 = (n >>> 16) & 0xff;

  if (b0 === 0) return true;                          // 0.0.0.0/8 (unspecified)
  if (b0 === 10) return true;                         // 10.0.0.0/8 (RFC1918)
  if (b0 === 100 && b1 >= 64 && b1 <= 127) return true; // 100.64.0.0/10 (CGNAT)
  if (b0 === 127) return true;                        // 127.0.0.0/8 (loopback)
  if (b0 === 169 && b1 === 254) return true;          // 169.254.0.0/16 (link-local / metadata)
  if (b0 === 172 && b1 >= 16 && b1 <= 31) return true;  // 172.16.0.0/12 (RFC1918)
  if (b0 === 192 && b1 === 168) return true;          // 192.168.0.0/16 (RFC1918)
  if (b0 >= 224) return true;                         // multicast & reserved
  return false;
}

function extractMappedIpv4FromIpv6(rawIp) {
  const cleaned = String(rawIp).trim().toLowerCase().replace(/^\[|\]$/g, "");
  // Dotted-quad form: ::ffff:127.0.0.1
  const dotted = cleaned.match(/^(?:0+:){0,5}ffff:(\d{1,3}(?:\.\d{1,3}){3})$/) ||
                 cleaned.match(/^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/);
  if (dotted) return dotted[1];

  // Hex form: ::ffff:7f00:1 or 0:0:0:0:0:ffff:7f00:0001
  const hex = cleaned.match(/^(?:(?:0+:){0,5}|::)ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (hex) {
    const hi = parseInt(hex[1], 16);
    const lo = parseInt(hex[2], 16);
    return `${(hi >>> 8) & 0xff}.${hi & 0xff}.${(lo >>> 8) & 0xff}.${lo & 0xff}`;
  }
  return null;
}

export function isBlockedIpAddress(ip) {
  const cleaned = String(ip || "").trim().toLowerCase().replace(/^\[|\]$/g, "");
  const version = net.isIP(cleaned);
  if (version === 4) {
    return isBlockedIpv4(cleaned);
  }
  if (version === 6) {
    if (cleaned === "::" || cleaned === "::1") return true;
    const mapped = extractMappedIpv4FromIpv6(cleaned);
    if (mapped) return isBlockedIpv4(mapped);
    // Unique local fc00::/7 (fc.. or fd..)
    if (/^f[cd][0-9a-f]{2}:/.test(cleaned)) return true;
    // Link-local fe80::/10 (fe80..febf)
    if (/^fe[89ab][0-9a-f]:/.test(cleaned)) return true;
    return false;
  }
  return false;
}

export function isUrlInScope(targetUrl, scope) {
  if (!targetUrl || !scope || !scope.origin) return false;
  let target;
  let scopeOriginUrl;
  try {
    target = new URL(targetUrl);
    scopeOriginUrl = new URL(scope.origin);
  } catch {
    return false;
  }

  if (target.protocol !== "http:" && target.protocol !== "https:") return false;
  if (scopeOriginUrl.protocol !== "http:" && scopeOriginUrl.protocol !== "https:") return false;
  if (target.username || target.password) return false;
  if (scopeOriginUrl.username || scopeOriginUrl.password) return false;
  if (target.origin !== scopeOriginUrl.origin) return false;

  const rawPrefix = (scope.pathPrefix || "/").trim();
  if (rawPrefix === "/" || rawPrefix === "") return true;

  const normalizedPrefix = rawPrefix.startsWith("/") ? rawPrefix : `/${rawPrefix}`;
  const cleanPrefix = normalizedPrefix.length > 1 && normalizedPrefix.endsWith("/")
    ? normalizedPrefix.slice(0, -1)
    : normalizedPrefix;

  return target.pathname === cleanPrefix || target.pathname.startsWith(`${cleanPrefix}/`);
}

export function createSafeLookup(allowPrivate = false, lookupImpl = dns.lookup) {
  return (hostname, options, callback) => {
    const cb = typeof options === "function" ? options : callback;
    const opts = typeof options === "function" ? { all: false } : options;

    lookupImpl(hostname, opts, (err, address, family) => {
      if (err) {
        cb(err);
        return;
      }
      if (!allowPrivate) {
        if (Array.isArray(address)) {
          for (const entry of address) {
            if (isBlockedIpAddress(entry.address)) {
              const blockedErr = new Error(`Blocked SSRF IP address: ${entry.address}`);
              blockedErr.code = "ERR_SSRF_BLOCKED";
              cb(blockedErr);
              return;
            }
          }
        } else if (isBlockedIpAddress(address)) {
          const blockedErr = new Error(`Blocked SSRF IP address: ${address}`);
          blockedErr.code = "ERR_SSRF_BLOCKED";
          cb(blockedErr);
          return;
        }
      }
      cb(null, address, family);
    });
  };
}

export function validateTargetUrl(rawUrl, allowPrivate = false) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { ok: false, error: "Invalid URL format." };
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { ok: false, error: `Unsupported URL scheme: ${parsed.protocol}` };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, error: "Blocked: URLs with embedded userinfo are not permitted." };
  }
  const bareHost = parsed.hostname.replace(/^\[|\]$/g, "");
  if (!allowPrivate && net.isIP(bareHost) !== 0 && isBlockedIpAddress(bareHost)) {
    return { ok: false, error: `Blocked SSRF IP address: ${bareHost}` };
  }
  if (!allowPrivate && bareHost.toLowerCase() === "metadata.google.internal") {
    return { ok: false, error: "Blocked SSRF metadata hostname." };
  }
  return { ok: true, parsed };
}

export function isLoopbackHostname(hostname) {
  const lower = String(hostname || "").trim().toLowerCase();
  return LOOPBACK_HOSTS.has(lower);
}

export function isValidLoopbackHostHeader(hostHeader) {
  if (!hostHeader || typeof hostHeader !== "string") return false;
  try {
    const parsed = new URL(`http://${hostHeader}`);
    return isLoopbackHostname(parsed.hostname);
  } catch {
    return false;
  }
}

export function isLoopbackOrigin(originHeader) {
  if (!originHeader) return true;
  try {
    const parsed = new URL(originHeader);
    return isLoopbackHostname(parsed.hostname);
  } catch {
    return false;
  }
}

export function verifyLocalApiAuth(req, expectedToken) {
  if (!isValidLoopbackHostHeader(req.headers.host)) {
    return { ok: false, status: 403, error: "Forbidden: invalid Host header." };
  }
  if (req.headers.origin && !isLoopbackOrigin(req.headers.origin)) {
    return { ok: false, status: 403, error: "Forbidden: cross-origin request rejected." };
  }
  const provided = String(req.headers["x-optimus-token"] || "");
  if (!expectedToken || !provided) {
    return { ok: false, status: 403, error: "Forbidden: missing API token." };
  }
  const a = Buffer.from(provided, "utf8");
  const b = Buffer.from(expectedToken, "utf8");
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return { ok: false, status: 403, error: "Forbidden: invalid API token." };
  }
  return { ok: true };
}

function parseSetCookieMasked(rawHeader) {
  const parts = String(rawHeader).split(";").map((p) => p.trim()).filter(Boolean);
  const first = parts[0] || "";
  const eqIdx = first.indexOf("=");
  const name = eqIdx > 0 ? first.slice(0, eqIdx).trim() : first || "unknown";
  const lowerParts = parts.slice(1).map((p) => p.toLowerCase());

  const secure = lowerParts.includes("secure");
  const httpOnly = lowerParts.includes("httponly");
  let sameSite = "Unspecified";
  let domain;
  let path;
  let expires;
  let persistent = false;

  for (const part of parts.slice(1)) {
    const lower = part.toLowerCase();
    if (lower.startsWith("samesite=")) {
      const val = part.slice(9).trim().toLowerCase();
      if (val === "strict") sameSite = "Strict";
      else if (val === "lax") sameSite = "Lax";
      else if (val === "none") sameSite = "None";
    } else if (lower.startsWith("domain=")) {
      domain = part.slice(7).trim();
    } else if (lower.startsWith("path=")) {
      path = part.slice(5).trim();
    } else if (lower.startsWith("expires=")) {
      expires = part.slice(8).trim();
      persistent = true;
    } else if (lower.startsWith("max-age=")) {
      const maxAge = Number(part.slice(8).trim());
      if (Number.isFinite(maxAge) && maxAge > 0) persistent = true;
    }
  }

  return { name, domain, path, secure, httpOnly, sameSite, expires, persistent, hasValue: true };
}

function formatDn(obj) {
  if (!obj || typeof obj !== "object") return undefined;
  if (obj.CN) return `CN=${obj.CN}`;
  return Object.entries(obj)
    .slice(0, 3)
    .map(([k, v]) => `${k}=${v}`)
    .join(", ");
}

function singlePassiveRequest(targetUrl, redirectChain = [], options = {}) {
  const allowPrivate = Boolean(options.allowPrivate);
  const requestLookup = options.lookup || createSafeLookup(allowPrivate);

  return new Promise((resolve) => {
    const validated = validateTargetUrl(targetUrl, allowPrivate);
    if (!validated.ok) {
      resolve({ status: 403, error: validated.error });
      return;
    }

    const parsed = validated.parsed;
    const startedAt = Date.now();
    const isHttps = parsed.protocol === "https:";
    const client = isHttps ? https : http;

    const req = client.request(
      parsed,
      {
        method: "GET",
        timeout: 8000,
        rejectUnauthorized: true,
        lookup: requestLookup,
        headers: {
          "User-Agent": "OptimusWatcher/0.1 (Passive Security Inspector)",
          Accept: "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8"
        }
      },
      (res) => {
        const timingMs = Date.now() - startedAt;
        const statusCode = res.statusCode || 0;
        const location = res.headers.location;

        if ([301, 302, 303, 307, 308].includes(statusCode) && location && redirectChain.length < MAX_REDIRECTS) {
          res.resume();
          let nextUrl;
          try {
            nextUrl = new URL(location, parsed).toString();
          } catch {
            resolve({ status: 400, error: "Invalid redirect target URL." });
            return;
          }
          const nextValidation = validateTargetUrl(nextUrl, allowPrivate);
          if (!nextValidation.ok) {
            resolve({ status: 403, error: `Blocked redirect: ${nextValidation.error}` });
            return;
          }
          resolve(singlePassiveRequest(nextUrl, [...redirectChain, targetUrl], options));
          return;
        }

        let tls = { isHttps, hasCertificateError: false };
        if (isHttps && res.socket && typeof res.socket.getPeerCertificate === "function") {
          const cert = res.socket.getPeerCertificate(false);
          const protocol = typeof res.socket.getProtocol === "function" ? res.socket.getProtocol() : undefined;
          const authorized = Boolean(res.socket.authorized);
          tls = {
            isHttps: true,
            hasCertificateError: !authorized,
            certificateErrorReason: !authorized ? String(res.socket.authorizationError || "Untrusted certificate") : undefined,
            subject: formatDn(cert.subject),
            issuer: formatDn(cert.issuer),
            validFrom: cert.valid_from,
            validTo: cert.valid_to,
            hostnameMatches: authorized,
            trusted: authorized,
            protocolVersion: protocol || undefined
          };
        }

        const headers = [];
        const cookies = [];
        for (const [name, rawValue] of Object.entries(res.headers)) {
          const lower = name.toLowerCase();
          if (lower === "set-cookie") {
            const list = Array.isArray(rawValue) ? rawValue : [rawValue];
            for (const entry of list) {
              if (typeof entry === "string") cookies.push(parseSetCookieMasked(entry));
            }
            continue;
          }
          if (SENSITIVE_HEADERS.has(lower)) continue;
          headers.push({
            name,
            value: Array.isArray(rawValue) ? rawValue.join(", ") : String(rawValue ?? "")
          });
        }

        res.resume();

        resolve({
          status: 200,
          observation: {
            url: parsed.toString(),
            observedAt: new Date().toISOString(),
            tls,
            http: {
              url: parsed.toString(),
              method: "GET",
              statusCode,
              headers,
              redirectChain: redirectChain.length > 0 ? redirectChain : undefined,
              contentType: res.headers["content-type"] ? String(res.headers["content-type"]) : undefined,
              timingMs,
              resourceType: "document"
            },
            cookies
          }
        });
      }
    );

    req.on("timeout", () => req.destroy(new Error("Request timed out after 8000ms.")));
    req.on("error", (err) => {
      const code = err && err.code ? String(err.code) : "";
      if (code === "ERR_SSRF_BLOCKED") {
        resolve({ status: 403, error: err.message });
        return;
      }
      const isCertErr =
        code.includes("CERT") ||
        code.includes("TLS") ||
        code.includes("SSL") ||
        code === "UNABLE_TO_VERIFY_LEAF_SIGNATURE" ||
        code === "ERR_TLS_CERT_ALTNAME_INVALID";

      if (isHttps && isCertErr) {
        resolve({
          status: 200,
          observation: {
            url: parsed.toString(),
            observedAt: new Date().toISOString(),
            tls: {
              isHttps: true,
              hasCertificateError: true,
              certificateErrorReason: code || err.message,
              trusted: false,
              hostnameMatches: code !== "ERR_TLS_CERT_ALTNAME_INVALID"
            }
          }
        });
        return;
      }
      resolve({ status: 502, error: err instanceof Error ? err.message : "Failed to inspect URL." });
    });

    req.end();
  });
}

export async function inspectUrlPassively(targetUrl, options = {}) {
  return singlePassiveRequest(targetUrl, [], options);
}

/**
 * Replays an HTTP request strictly against a pre-registered scope looked up by scopeId.
 * Does NOT accept client-supplied userConfirmedAuthorization flags and does NOT follow redirects.
 */
export async function replayAuthorizedRequest(payload, scopeRegistry, options = {}) {
  const { scopeId, url, method = "GET", headers = {}, body = "" } = payload || {};

  if (!scopeRegistry || !scopeId || !scopeRegistry.has(scopeId)) {
    return { status: 403, error: "Blocked: unknown or unregistered scopeId." };
  }
  const scope = scopeRegistry.get(scopeId);

  const validated = validateTargetUrl(url, Boolean(scope.allowPrivate));
  if (!validated.ok) {
    return { status: 403, error: validated.error };
  }
  if (!isUrlInScope(url, scope)) {
    return { status: 403, error: "Blocked: target URL is outside the registered authorized scope." };
  }

  const upperMethod = String(method).toUpperCase();
  if (!ALLOWED_METHODS.has(upperMethod)) {
    return { status: 400, error: `Unsupported HTTP method: ${upperMethod}` };
  }

  const parsed = validated.parsed;
  const requestLookup = options.lookup || createSafeLookup(Boolean(scope.allowPrivate));

  return new Promise((resolve) => {
    let settled = false;
    const resolveOnce = (result) => {
      if (settled) return;
      settled = true;
      resolve(result);
    };

    const startedAt = Date.now();
    const isHttps = parsed.protocol === "https:";
    const client = isHttps ? https : http;

    const cleanHeaders = {};
    for (const [k, v] of Object.entries(headers || {})) {
      const key = String(k).trim();
      if (!key) continue;
      cleanHeaders[key] = String(v ?? "");
    }

    // NOTE: Node http(s).request does NOT auto-follow redirects; 3xx responses are returned directly.
    const req = client.request(
      parsed,
      {
        method: upperMethod,
        timeout: 10000,
        rejectUnauthorized: true,
        lookup: requestLookup,
        headers: {
          "User-Agent": "OptimusWatcher/0.1 (Authorized HTTP Repeater)",
          ...cleanHeaders
        }
      },
      (res) => {
        const chunks = [];
        let total = 0;
        let truncated = false;

        const buildResponse = () => {
          const timingMs = Date.now() - startedAt;
          const resHeaders = [];
          for (const [name, rawValue] of Object.entries(res.headers)) {
            const lower = name.toLowerCase();
            if (lower === "set-cookie") {
              const list = Array.isArray(rawValue) ? rawValue : [rawValue];
              for (const entry of list) {
                const eqIdx = String(entry).indexOf("=");
                const cname = eqIdx > 0 ? String(entry).slice(0, eqIdx) : "cookie";
                resHeaders.push({ name: "set-cookie", value: `${cname}=[MASKED]` });
              }
              continue;
            }
            if (SENSITIVE_HEADERS.has(lower)) continue;
            resHeaders.push({
              name,
              value: Array.isArray(rawValue) ? rawValue.join(", ") : String(rawValue ?? "")
            });
          }
          return {
            status: 200,
            response: {
              url: parsed.toString(),
              method: upperMethod,
              statusCode: res.statusCode || 0,
              statusMessage: res.statusMessage || "",
              headers: resHeaders,
              body: Buffer.concat(chunks).toString("utf8"),
              sizeBytes: total,
              truncated,
              timingMs
            }
          };
        };

        res.on("data", (chunk) => {
          if (total + chunk.length > MAX_BODY_BYTES) {
            const remaining = MAX_BODY_BYTES - total;
            if (remaining > 0) chunks.push(chunk.subarray(0, remaining));
            total = MAX_BODY_BYTES;
            truncated = true;
            res.destroy();
            return;
          }
          chunks.push(chunk);
          total += chunk.length;
        });

        res.on("end", () => resolveOnce(buildResponse()));
        res.on("close", () => {
          if (truncated) resolveOnce(buildResponse());
        });
      }
    );

    req.on("timeout", () => req.destroy(new Error("Request timed out after 10000ms.")));
    req.on("error", (err) => {
      if (err && err.code === "ERR_SSRF_BLOCKED") {
        resolveOnce({ status: 403, error: err.message });
        return;
      }
      resolveOnce({ status: 502, error: err instanceof Error ? err.message : "Replay failed." });
    });

    if (body && !["GET", "HEAD"].includes(upperMethod)) {
      req.write(String(body));
    }
    req.end();
  });
}
