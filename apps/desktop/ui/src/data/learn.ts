export type LearnScreenId =
  | "home"
  | "browser"
  | "overview"
  | "url"
  | "tls"
  | "http"
  | "headers"
  | "cookies"
  | "repeater"
  | "decoder"
  | "jwt"
  | "ai"
  | "labs"
  | "learn"
  | "projects"
  | "findings"
  | "settings";

export interface TourStep {
  id: string;
  title: string;
  screenId: LearnScreenId;
  summary: string;
  tip: string;
}

export interface TabConcept {
  id: LearnScreenId;
  title: string;
  group: string;
  whatItIs: string;
  whyItMatters: string;
  howToUse: string[];
}

export interface Tutorial {
  id: string;
  title: string;
  level: "Beginner" | "Intermediate";
  duration: string;
  goal: string;
  targetScreen: LearnScreenId;
  steps: string[];
}

export const TOUR_STEPS: TourStep[] = [
  {
    id: "tour-home",
    title: "1. Address Bar & Live Passive Scan",
    screenId: "home",
    summary:
      "Enter any authorized website URL and click 'Scan Live' to inspect its TLS state, HTTP headers, and cookie attributes passively — without sending attack payloads.",
    tip: "Start with quick targets like example.com or owasp.org to see live results immediately."
  },
  {
    id: "tour-browser",
    title: "2. Live Browser Viewport",
    screenId: "browser",
    summary:
      "Browse real websites side-by-side with the live Security Rail. In the Electron desktop app, every tab runs in its own isolated Chromium view with zero iframe limits.",
    tip: "Use the + button in the tab bar to keep multiple targets open at once."
  },
  {
    id: "tour-overview",
    title: "3. Security Overview & Hygiene Score",
    screenId: "overview",
    summary:
      "See a quick snapshot of the target's configuration hygiene score (0–100 heuristic, not CVSS), severity breakdown, headers present, TLS trust, and latency.",
    tip: "Click 'Explain' on any top finding to jump straight to its beginner-friendly breakdown."
  },
  {
    id: "tour-headers",
    title: "4. HTTP Inspector & Security Headers",
    screenId: "headers",
    summary:
      "Check critical browser defenses like CSP, HSTS, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, and frame protection — complete with copyable fixes.",
    tip: "Use the Pin button in HTTP Inspector to save any header into your active project."
  },
  {
    id: "tour-cookies-jwt",
    title: "5. Cookie & JWT Analyzers",
    screenId: "cookies",
    summary:
      "Audit Secure, HttpOnly, SameSite, and __Secure- / __Host- cookie prefixes with values always masked. Decode fabricated or test JWTs offline without transmitting them.",
    tip: "Decoding a JWT never verifies its cryptographic signature — always check 'alg' and 'exp'."
  },
  {
    id: "tour-repeater",
    title: "6. HTTP Repeater & Decoder",
    screenId: "repeater",
    summary:
      "Edit and replay authorized HTTP requests against a registered scope (OS confirmation dialog in Electron). Use Decoder / Encoder offline for Base64, URL, HTML, Hex, and SHA-256.",
    tip: "Replay never follows redirects automatically so you can inspect 3xx responses directly."
  },
  {
    id: "tour-labs",
    title: "7. Guided Labs & Learn Hub",
    screenId: "labs",
    summary:
      "Practice safely on local OWASP Juice Shop, DVWA, and WebGoat checklists. Each lab creates a private scope strictly for that lab and links every item to a learning note.",
    tip: "Visit the Learn tab anytime for step-by-step tutorials and a full guide to every tab."
  },
  {
    id: "tour-projects-settings",
    title: "8. Research Projects, Reports & Settings",
    screenId: "projects",
    summary:
      "Manage projects, redacted Pinned Evidence, and notes. Export polished Bug-Bounty or Standard HTML reports, switch Light/Dark mode, and enforce Local-Only Mode in Settings.",
    tip: "All workspace data is encrypted on disk with Electron safeStorage (DPAPI on Windows)."
  }
];

export const TAB_CONCEPTS: TabConcept[] = [
  {
    id: "home",
    title: "Browser Home",
    group: "Browser",
    whatItIs: "Your starting dashboard for entering target URLs and launching quick passive inspections.",
    whyItMatters: "Gives beginners a safe, passive-by-default starting point before diving into raw headers.",
    howToUse: [
      "Type any authorized https:// URL and press Inspect.",
      "Or click one of the Quick Live Targets to explore real headers."
    ]
  },
  {
    id: "browser",
    title: "Live Browser",
    group: "Browser",
    whatItIs: "Embedded real-Chromium browser viewport (Electron WebContentsView) paired with a toggleable Security Rail.",
    whyItMatters: "Lets you interact with real sites while watching live TLS status, headers, and findings update.",
    howToUse: [
      "Navigate normally using the top address bar and tab strip.",
      "Toggle the Security Rail on the right to see live risk and findings."
    ]
  },
  {
    id: "overview",
    title: "Security Overview",
    group: "Inspect",
    whatItIs: "High-level dashboard summarizing the target's Configuration Hygiene Score, TLS state, header count, and top findings.",
    whyItMatters: "Helps you spot the biggest configuration gaps in seconds without reading raw HTTP responses.",
    howToUse: [
      "Read the Hygiene Score (heuristic baseline, not a CVSS score).",
      "Click Export Report or jump to any finding with Explain."
    ]
  },
  {
    id: "url",
    title: "URL Analysis",
    group: "Inspect",
    whatItIs: "Breaks down scheme, hostname, port, and path, checks syntax heuristics, and runs threat-intel lookups.",
    whyItMatters: "Catches plaintext HTTP, IP-literal hosts, Punycode/IDN spoofing cues, and embedded userinfo (@).",
    howToUse: [
      "Inspect each parsed URL component card.",
      "Click Run Threat Intel Check (external feeds require disabling Local-Only Mode)."
    ]
  },
  {
    id: "tls",
    title: "TLS & Certificates",
    group: "Inspect",
    whatItIs: "Shows the observed TLS protocol version, certificate subject/issuer, validity dates, hostname match, and trust status.",
    whyItMatters: "Validates that traffic is actually encrypted with a trusted certificate — never guessed from 'https://'.",
    howToUse: [
      "Verify the connection shows Trusted and hostname match is true.",
      "Certificate errors are never bypassed automatically."
    ]
  },
  {
    id: "http",
    title: "HTTP Inspector",
    group: "Inspect",
    whatItIs: "Searchable table of observed HTTP method, status code, latency, content type, and non-sensitive response headers.",
    whyItMatters: "Response headers reveal server behavior, caching rules, security policies, and potential misconfigurations.",
    howToUse: [
      "Use Filter headers to search quickly (e.g., 'csp' or 'cors').",
      "Click Pin on any header to save a redacted snippet to your project."
    ]
  },
  {
    id: "headers",
    title: "Security Headers",
    group: "Inspect",
    whatItIs: "Pass/fail checklist for 6 key browser security headers plus deep checks for CSP, HSTS, and CORS.",
    whyItMatters: "Strong headers provide defense-in-depth against XSS, clickjacking, MIME sniffing, and protocol downgrades.",
    howToUse: [
      "Check which headers are Present vs Missing.",
      "Copy the example fix snippet for any missing header."
    ]
  },
  {
    id: "cookies",
    title: "Cookie Analyzer",
    group: "Inspect",
    whatItIs: "Inspects cookie attributes (Secure, HttpOnly, SameSite, Persistent) and __Secure- / __Host- prefix rules.",
    whyItMatters: "Weak cookie flags make session theft (via XSS or HTTP downgrade) and CSRF easier.",
    howToUse: [
      "Review red/amber flags — raw cookie values are always masked.",
      "Click Pin to save masked cookie attributes as evidence."
    ]
  },
  {
    id: "repeater",
    title: "HTTP Repeater",
    group: "Tools",
    whatItIs: "Burp-style manual HTTP request editor, replay tool, and session HTTP history log.",
    whyItMatters: "Lets you safely test how an authorized endpoint reacts to different methods, headers, or bodies.",
    howToUse: [
      "Authorize a strict Origin + Path scope first (OS prompt in Electron).",
      "Edit method/headers/body and click Send; redirects are returned directly."
    ]
  },
  {
    id: "decoder",
    title: "Decoder / Encoder",
    group: "Tools",
    whatItIs: "Offline transformation workbench for Base64, URL encoding, HTML entities, Hex, and SHA-256 hashing.",
    whyItMatters: "Helps you inspect encoded values safely without pasting data into random third-party websites.",
    howToUse: [
      "Paste text into Input and click any encode/decode/hash button.",
      "Remember: encoding is reversible and is NOT encryption."
    ]
  },
  {
    id: "jwt",
    title: "JWT Analyzer",
    group: "Tools",
    whatItIs: "Local Base64URL decoder for JSON Web Tokens showing header, payload claims, expiration, and concerns.",
    whyItMatters: "Makes it easy to spot risky 'alg: none' headers, missing 'exp' claims, or expired test tokens.",
    howToUse: [
      "Use the fabricated presets or paste a non-secret test token.",
      "Never treat local decoding as cryptographic signature verification."
    ]
  },
  {
    id: "ai",
    title: "AI Assistant",
    group: "Tools",
    whatItIs: "Hybrid assistant combining offline deterministic explanations with optional consent-gated Cloud AI.",
    whyItMatters: "Explains findings in plain language while preventing cookies, tokens, or raw secrets from leaking.",
    howToUse: [
      "Pick any finding from the dropdown to read its offline explanation.",
      "Inspect the redacted payload preview before approving any cloud call."
    ]
  },
  {
    id: "labs",
    title: "Labs",
    group: "Workspace",
    whatItIs: "Guided security checklists for local OWASP Juice Shop, DVWA, and OWASP WebGoat instances.",
    whyItMatters: "Provides safe, legal, hands-on practice with automatic per-lab scoping and learning notes.",
    howToUse: [
      "Start a local lab container, then click Create Lab Scope & Scan.",
      "Check off items as you learn and track your progress."
    ]
  },
  {
    id: "learn",
    title: "Learn",
    group: "Workspace",
    whatItIs: "Built-in learning hub with starter tutorials and plain-language explanations for every tab.",
    whyItMatters: "Helps students and beginners understand the 'why' behind every security check and tool.",
    howToUse: [
      "Browse Tutorials for guided walkthroughs.",
      "Switch to Tab Guide to search any concept or start the interactive Tour."
    ]
  },
  {
    id: "projects",
    title: "Research Projects",
    group: "Workspace",
    whatItIs: "Workspace storing projects, write-time redacted Pinned Evidence, investigation notes, and report export.",
    whyItMatters: "Keeps your findings organized and reproducible when writing bug-bounty or developer reports.",
    howToUse: [
      "Create a project, review pinned evidence, and add notes.",
      "Choose Bug-Bounty or Standard template and click Export HTML Report."
    ]
  },
  {
    id: "findings",
    title: "Findings",
    group: "Workspace",
    whatItIs: "Filterable list of every rule-engine finding with confidence, limitations, false-positive toggle, and SIEM preview.",
    whyItMatters: "Separates real evidence-backed issues from false positives while keeping full rule provenance.",
    howToUse: [
      "Filter by severity or search by rule ID (e.g., HDR-007).",
      "Pin important findings or preview sanitized SentinelSIEM JSON."
    ]
  },
  {
    id: "settings",
    title: "Settings",
    group: "System",
    whatItIs: "Controls for Light/Dark appearance, Local-Only Mode, clearing all local research data, and launching the Tour.",
    whyItMatters: "Puts privacy, retention, and comfort controls in one transparent place.",
    howToUse: [
      "Toggle Local-Only Mode to block all external lookups.",
      "Click Start Tour anytime to revisit the walkthrough."
    ]
  }
];

export const TUTORIALS: Tutorial[] = [
  {
    id: "tut-first-scan",
    title: "Your First Passive Website Review",
    level: "Beginner",
    duration: "3 min",
    goal: "Learn how to inspect a site safely without sending attack traffic.",
    targetScreen: "home",
    steps: [
      "Open Browser Home and click 'example.com' (or enter any authorized https:// URL).",
      "Click Security Overview to read the Hygiene Score, TLS trust, and severity counts.",
      "Open Findings, pick one item, and click 'AI Explain' to read the offline explanation."
    ]
  },
  {
    id: "tut-csp-hsts",
    title: "Checking CSP & HSTS Hardening",
    level: "Beginner",
    duration: "4 min",
    goal: "Understand how CSP and HSTS protect browsers against XSS and downgrades.",
    targetScreen: "headers",
    steps: [
      "Scan an authorized site and open Security Headers.",
      "Look for missing Content-Security-Policy or warnings like 'unsafe-inline', missing object-src, or missing base-uri.",
      "Verify HSTS is sent only on HTTPS and uses max-age >= 6 months (15768000s)."
    ]
  },
  {
    id: "tut-cookies-jwt",
    title: "Auditing Cookies & Decoding a Test JWT",
    level: "Beginner",
    duration: "4 min",
    goal: "Spot weak cookie flags and inspect JWT claims safely offline.",
    targetScreen: "jwt",
    steps: [
      "Open Cookie Analyzer and confirm Secure, HttpOnly, SameSite, and any __Secure- / __Host- prefix rules.",
      "Click Pin on a cookie to verify the saved snippet stays masked.",
      "Open JWT Analyzer, load the 'Alg: none (Risky)' fabricated preset, and review the warnings."
    ]
  },
  {
    id: "tut-repeater-lab",
    title: "Safe Scope-Gated Replay on a Local Lab",
    level: "Intermediate",
    duration: "5 min",
    goal: "Practice authorizing a strict scope and exporting a bug-bounty style report.",
    targetScreen: "labs",
    steps: [
      "Start a local OWASP Juice Shop container on http://127.0.0.1:3000.",
      "Open Labs and click 'Create Lab Scope & Scan' to approve the private loopback scope.",
      "Jump to HTTP Repeater to send a read-only GET request, pin evidence, and export a Bug-Bounty HTML report."
    ]
  }
];

