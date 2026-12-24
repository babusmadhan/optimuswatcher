export type LabTargetScreen =
  | "overview"
  | "url"
  | "tls"
  | "http"
  | "headers"
  | "cookies"
  | "repeater"
  | "decoder"
  | "jwt";

export interface LabChecklistItem {
  id: string;
  title: string;
  category: string;
  hint: string;
  learningNote: string;
  suggestedScreen: LabTargetScreen;
}

export interface GuidedLab {
  id: "juice-shop" | "dvwa" | "webgoat";
  name: string;
  tagline: string;
  defaultUrl: string;
  defaultPathPrefix: string;
  items: LabChecklistItem[];
}

export interface LabScopeInput {
  origin: string;
  pathPrefix: string;
  allowPrivate: true;
}

export interface LabProgress {
  completed: number;
  total: number;
  percent: number;
  label: string;
}

export const GUIDED_LABS: GuidedLab[] = [
  {
    id: "juice-shop",
    name: "OWASP Juice Shop",
    tagline: "Modern Angular + Express intentionally vulnerable web shop.",
    defaultUrl: "http://127.0.0.1:3000",
    defaultPathPrefix: "/",
    items: [
      {
        id: "js-http",
        title: "Unencrypted HTTP transport",
        category: "Transport",
        hint: "Check the address bar scheme and URL Analysis.",
        learningNote:
          "Local labs run on HTTP for convenience, but production sites should always use HTTPS with valid TLS certificates so attackers cannot read or alter traffic in transit.",
        suggestedScreen: "url"
      },
      {
        id: "js-csp",
        title: "Missing or weak Content-Security-Policy",
        category: "Headers",
        hint: "Open Security Headers and inspect Content-Security-Policy.",
        learningNote:
          "CSP restricts which scripts and resources a browser may execute. Missing CSP, 'unsafe-inline', or wildcard '*' makes Cross-Site Scripting (XSS) much easier to exploit.",
        suggestedScreen: "headers"
      },
      {
        id: "js-xcto",
        title: "Check X-Content-Type-Options: nosniff",
        category: "Headers",
        hint: "Review the HTTP Inspector response headers table.",
        learningNote:
          "Without nosniff, older browsers may try to guess a file's MIME type and accidentally run a text or image upload as executable JavaScript.",
        suggestedScreen: "http"
      },
      {
        id: "js-frame",
        title: "Clickjacking / frame protection",
        category: "Headers",
        hint: "Look for X-Frame-Options or CSP frame-ancestors.",
        learningNote:
          "Frame protection stops malicious sites from embedding your app in an invisible iframe and tricking users into clicking buttons they cannot see.",
        suggestedScreen: "headers"
      },
      {
        id: "js-cors",
        title: "Inspect CORS configuration",
        category: "Headers",
        hint: "Filter HTTP Inspector headers for 'access-control'.",
        learningNote:
          "Permissive CORS headers (especially '*' combined with Allow-Credentials: true) signal risky cross-origin API access rules.",
        suggestedScreen: "http"
      },
      {
        id: "js-cookie",
        title: "Audit session cookie flags",
        category: "Cookies",
        hint: "Open Cookie Analyzer (raw values stay masked).",
        learningNote:
          "Session cookies should carry Secure (HTTPS only), HttpOnly (hidden from JS), and SameSite=Lax or Strict (CSRF defense).",
        suggestedScreen: "cookies"
      },
      {
        id: "js-jwt",
        title: "Decode a fabricated or lab JWT offline",
        category: "Auth",
        hint: "Paste a non-secret lab token into JWT Analyzer.",
        learningNote:
          "Decoding a JWT only reveals Base64URL-encoded JSON — it never verifies the signature. Always check 'alg' (never 'none') and 'exp' expiration.",
        suggestedScreen: "jwt"
      },
      {
        id: "js-repeater",
        title: "Send an authorized read-only replay check",
        category: "API",
        hint: "Use HTTP Repeater with the auto-created Juice Shop scope.",
        learningNote:
          "Always confirm target scope before replaying requests. Observe how status codes and headers change across endpoints without sending destructive payloads.",
        suggestedScreen: "repeater"
      }
    ]
  },
  {
    id: "dvwa",
    name: "DVWA (Damn Vulnerable Web App)",
    tagline: "Classic PHP/MySQL training lab for core web security concepts.",
    defaultUrl: "http://127.0.0.1:8080",
    defaultPathPrefix: "/",
    items: [
      {
        id: "dvwa-http",
        title: "Observe plaintext HTTP session",
        category: "Transport",
        hint: "Check URL Analysis and TLS & Certificates.",
        learningNote:
          "Login forms submitted over HTTP expose usernames, passwords, and session cookies to anyone observing the network path.",
        suggestedScreen: "tls"
      },
      {
        id: "dvwa-cookie",
        title: "Check PHPSESSID cookie attributes",
        category: "Cookies",
        hint: "Inspect PHPSESSID flags in Cookie Analyzer.",
        learningNote:
          "Default PHP session cookies often omit Secure and SameSite flags, increasing the risk of session hijacking or CSRF.",
        suggestedScreen: "cookies"
      },
      {
        id: "dvwa-csp",
        title: "Review missing CSP & security headers",
        category: "Headers",
        hint: "Check Security Headers pass/fail counts.",
        learningNote:
          "Defense-in-depth headers (CSP, X-Content-Type-Options, Referrer-Policy) reduce the blast radius even when an application bug exists.",
        suggestedScreen: "headers"
      },
      {
        id: "dvwa-frame",
        title: "Verify frame protection (X-Frame-Options)",
        category: "Headers",
        hint: "Check for X-Frame-Options or CSP frame-ancestors.",
        learningNote:
          "Sensitive actions like changing passwords or security levels should never be embeddable inside third-party frames.",
        suggestedScreen: "headers"
      },
      {
        id: "dvwa-decoder",
        title: "Practice HTML & URL encoding",
        category: "Encoding",
        hint: "Use Decoder / Encoder to encode <script> and query strings.",
        learningNote:
          "Understanding context-aware output encoding (HTML, attribute, URL, JS) is the primary defense against reflected and stored XSS.",
        suggestedScreen: "decoder"
      },
      {
        id: "dvwa-repeater",
        title: "Compare response headers across methods",
        category: "API",
        hint: "Test GET vs HEAD/OPTIONS on your scoped DVWA URL.",
        learningNote:
          "Testing allowed HTTP methods safely helps verify that servers do not expose unexpected endpoints or verbose headers.",
        suggestedScreen: "repeater"
      }
    ]
  },
  {
    id: "webgoat",
    name: "OWASP WebGoat",
    tagline: "Interactive lesson-based security training platform.",
    defaultUrl: "http://127.0.0.1:8080/WebGoat",
    defaultPathPrefix: "/WebGoat",
    items: [
      {
        id: "wg-scope",
        title: "Verify path-scoped authorization (/WebGoat)",
        category: "Scope",
        hint: "Confirm the scope pathPrefix is /WebGoat (not /).",
        learningNote:
          "Scoping by both origin AND pathPrefix ensures tools only target the authorized lesson app and never accidentally touch sibling paths like /WebGoat2 or /admin.",
        suggestedScreen: "repeater"
      },
      {
        id: "wg-headers",
        title: "Inspect baseline HTML security headers",
        category: "Headers",
        hint: "Scan the WebGoat main HTML document.",
        learningNote:
          "Header hygiene rules focus on main-document HTML responses where browser policies like CSP and frame-ancestors actually apply.",
        suggestedScreen: "headers"
      },
      {
        id: "wg-cookie-prefix",
        title: "Check cookie prefix & JSESSIONID flags",
        category: "Cookies",
        hint: "Review JSESSIONID in Cookie Analyzer.",
        learningNote:
          "Prefixes like __Host- and __Secure- enforce strict HTTPS, no Domain, and Path=/ rules in modern browsers to block subdomain cookie injection.",
        suggestedScreen: "cookies"
      },
      {
        id: "wg-jwt",
        title: "Analyze JWT algorithm & expiry claims",
        category: "Auth",
        hint: "Inspect a fabricated or WebGoat lesson JWT locally.",
        learningNote:
          "Always verify JWT signatures server-side with an explicit algorithm allowlist; never trust unverified claims or 'alg: none'.",
        suggestedScreen: "jwt"
      },
      {
        id: "wg-decoder",
        title: "Decode Base64 & URL lesson values",
        category: "Encoding",
        hint: "Use Decoder / Encoder for offline transformations.",
        learningNote:
          "Encoding is NOT encryption. Base64, Hex, and URL encoding are reversible formats and never protect secrets.",
        suggestedScreen: "decoder"
      },
      {
        id: "wg-info",
        title: "Check server & technology header leakage",
        category: "Headers",
        hint: "Review Server / X-Powered-By in HTTP Inspector.",
        learningNote:
          "Minimizing version details in response headers does not fix vulnerabilities, but reduces easy fingerprinting during reconnaissance.",
        suggestedScreen: "http"
      }
    ]
  }
];

/**
 * Builds a strict local-lab scope with allowPrivate=true ONLY for this lab's exact origin and pathPrefix.
 */
export function buildLabScope(lab: GuidedLab, overrideUrl?: string): LabScopeInput {
  const raw = (overrideUrl || lab.defaultUrl).trim();
  const parsed = new URL(raw);
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("Lab URL must use http:// or https://");
  }
  const pathPrefix =
    parsed.pathname && parsed.pathname !== "/" ? parsed.pathname : lab.defaultPathPrefix || "/";
  return {
    origin: parsed.origin,
    pathPrefix,
    allowPrivate: true
  };
}

export function computeLabProgress(lab: GuidedLab, completedIds: Record<string, boolean>): LabProgress {
  const total = lab.items.length;
  if (total === 0) {
    return { completed: 0, total: 0, percent: 0, label: "0 of 0 issues found" };
  }
  const completed = lab.items.filter((item) => Boolean(completedIds[item.id])).length;
  const percent = Math.min(100, Math.round((completed / total) * 100));
  return {
    completed,
    total,
    percent,
    label: `${completed} of ${total} issues found`
  };
}

