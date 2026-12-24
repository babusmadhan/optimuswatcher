import type { JwtDecodeResult } from "@optimus-watcher/shared-types";

function decodeBase64Url(segment: string): string {
  const padded = segment.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (segment.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0));
  return new TextDecoder().decode(bytes);
}

/**
 * Decodes a JWT locally for inspection.
 * IMPORTANT: Decoding is NOT cryptographic signature verification.
 */
export function decodeJwtLocally(token: string, nowSeconds = Math.floor(Date.now() / 1000)): JwtDecodeResult {
  const trimmed = token.trim();
  const parts = trimmed.split(".");
  if (parts.length !== 3) {
    return {
      validFormat: false,
      error: "JWT must consist of 3 dot-separated segments (header.payload.signature).",
      signaturePresent: false,
      signatureVerified: false,
      claimsAnalysis: { concerns: [] }
    };
  }

  try {
    const header = JSON.parse(decodeBase64Url(parts[0])) as Record<string, unknown>;
    const payload = JSON.parse(decodeBase64Url(parts[1])) as Record<string, unknown>;
    const signaturePresent = parts[2].length > 0;
    const concerns: string[] = [];

    const alg = typeof header.alg === "string" ? header.alg : undefined;
    if (!alg || alg.toLowerCase() === "none") {
      concerns.push("Algorithm is missing or set to 'none', which disables signature protection if accepted by a server.");
    }

    let expired: boolean | undefined;
    let expiresAt: string | undefined;
    if (typeof payload.exp === "number") {
      expired = payload.exp < nowSeconds;
      expiresAt = new Date(payload.exp * 1000).toISOString();
      if (expired) {
        concerns.push("Token 'exp' claim is in the past (expired).");
      }
    } else {
      concerns.push("No 'exp' (expiration) claim present.");
    }

    const issuedAt = typeof payload.iat === "number" ? new Date(payload.iat * 1000).toISOString() : undefined;
    const notBefore = typeof payload.nbf === "number" ? new Date(payload.nbf * 1000).toISOString() : undefined;

    if (!signaturePresent) {
      concerns.push("Signature segment is empty.");
    }

    return {
      validFormat: true,
      header,
      payload,
      signaturePresent,
      signatureVerified: false,
      claimsAnalysis: {
        expired,
        expiresAt,
        issuedAt,
        notBefore,
        algorithm: alg,
        concerns
      }
    };
  } catch {
    return {
      validFormat: false,
      error: "Failed to Base64URL-decode or parse JWT JSON segments.",
      signaturePresent: false,
      signatureVerified: false,
      claimsAnalysis: { concerns: [] }
    };
  }
}

