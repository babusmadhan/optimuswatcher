const COMMON_SUGGESTED_DOMAINS = [
  "https://example.com",
  "https://google.com",
  "https://github.com",
  "https://youtube.com",
  "https://cloudflare.com",
  "https://mozilla.org",
  "https://wikipedia.org",
  "https://stackoverflow.com"
];

const DEFAULT_TLD_SUGGESTIONS = [".com", ".org", ".net", ".io", ".dev"];

function splitHostAndRest(withoutScheme: string): { hostPort: string; rest: string } {
  const match = withoutScheme.match(/^([^/?#]+)(.*)$/);
  return {
    hostPort: match ? match[1] : withoutScheme,
    rest: match ? match[2] : ""
  };
}

function isLocalOrIpHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  if (lower === "localhost" || lower.startsWith("[")) return true;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(lower)) return true;
  return false;
}

/**
 * Normalizes a user-entered website address:
 * - Prepends https:// if no http:// or https:// scheme is present.
 * - Defaults the domain extension to .com when no dot/extension is present
 *   (excluding localhost and IP addresses).
 */
export function normalizeUrlInput(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return "";

  const hasHttp = /^https?:\/\//i.test(trimmed);
  const scheme = hasHttp ? trimmed.match(/^(https?:\/\/)/i)![1].toLowerCase() : "https://";
  const withoutScheme = hasHttp ? trimmed.slice(scheme.length) : trimmed;

  const { hostPort, rest } = splitHostAndRest(withoutScheme);
  const portIndex = hostPort.lastIndexOf(":");
  const hasPort = portIndex > -1 && /^\d+$/.test(hostPort.slice(portIndex + 1));
  const hostname = hasPort ? hostPort.slice(0, portIndex) : hostPort;
  const port = hasPort ? hostPort.slice(portIndex) : "";

  if (!hostname) return "";

  const normalizedHost =
    !hostname.includes(".") && !isLocalOrIpHost(hostname)
      ? `${hostname}.com`
      : hostname;

  return `${scheme}${normalizedHost}${port}${rest}`;
}

/**
 * Returns a deduplicated list of URL suggestions for the address bar dropdown.
 */
export function buildUrlSuggestions(raw: string, historyUrls: string[] = []): string[] {
  const trimmed = raw.trim();
  const seen = new Set<string>();
  const results: string[] = [];

  const pushUnique = (url: string) => {
    const key = url.toLowerCase();
    if (!url || seen.has(key)) return;
    seen.add(key);
    results.push(url);
  };

  if (!trimmed) {
    for (const h of historyUrls) pushUnique(h);
    for (const d of COMMON_SUGGESTED_DOMAINS) pushUnique(d);
    return results.slice(0, 6);
  }

  const normalized = normalizeUrlInput(trimmed);
  if (normalized) pushUnique(normalized);

  // If the user typed a bare hostname with no extension (e.g. "example"), offer common TLDs
  const withoutScheme = trimmed.replace(/^https?:\/\//i, "");
  const { hostPort, rest } = splitHostAndRest(withoutScheme);
  if (hostPort && !hostPort.includes(".") && !hostPort.includes(":") && !isLocalOrIpHost(hostPort)) {
    const scheme = /^http:\/\//i.test(trimmed) ? "http://" : "https://";
    for (const tld of DEFAULT_TLD_SUGGESTIONS) {
      pushUnique(`${scheme}${hostPort}${tld}${rest}`);
    }
  }

  const query = withoutScheme.toLowerCase();
  for (const candidate of [...historyUrls, ...COMMON_SUGGESTED_DOMAINS]) {
    if (candidate.toLowerCase().includes(query)) {
      pushUnique(candidate);
    }
  }

  return results.slice(0, 6);
}

