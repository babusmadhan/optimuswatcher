import type { BrowserObservation, ResearchProject } from "@optimus-watcher/shared-types";

/**
 * Clearly labelled DEMO observation data for UI preview when running
 * outside the native CEF Windows browser host.
 */
export const DEMO_OBSERVATION: BrowserObservation = {
  url: "https://authorized-lab.example/login",
  observedAt: "2026-12-20T12:00:00Z",
  tls: {
    isHttps: true,
    hasCertificateError: false,
    subject: "CN=authorized-lab.example",
    issuer: "CN=Lab Test CA",
    validFrom: "2026-01-01T00:00:00Z",
    validTo: "2027-01-01T00:00:00Z",
    hostnameMatches: true,
    trusted: true,
    protocolVersion: "TLS 1.3"
  },
  http: {
    url: "https://authorized-lab.example/login",
    method: "GET",
    statusCode: 200,
    contentType: "text/html; charset=utf-8",
    timingMs: 42,
    headers: [
      { name: "Content-Type", value: "text/html; charset=utf-8" },
      { name: "X-Content-Type-Options", value: "nosniff" },
      { name: "Server", value: "nginx" }
    ]
  },
  cookies: [
    {
      name: "lab_session",
      domain: "authorized-lab.example",
      path: "/",
      secure: false,
      httpOnly: true,
      sameSite: "Lax",
      persistent: false,
      hasValue: true
    }
  ],
  scripts: [
    {
      isExternal: false,
      inlineSnippet: "document.getElementById('status').innerHTML = 'Ready';"
    }
  ]
};

export const DEMO_PROJECT: ResearchProject = {
  id: "proj-demo-001",
  name: "Authorized Lab Assessment (Demo)",
  description: "Passive header, cookie, and TLS review of an authorized test target.",
  authorizedScopeNote: "Scope: https://authorized-lab.example/* (User-confirmed lab)",
  createdAt: "2026-12-20T11:50:00Z",
  updatedAt: "2026-12-20T12:00:00Z"
};

// Fabricated non-secret JWT for local educational decoding
export const DEMO_FABRICATED_JWT =
  "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJzdHVkZW50LWRlbW8iLCJyb2xlIjoicmVzZWFyY2hlciIsImlhdCI6MTczNDY3MDAwMCwiZXhwIjoxNzM0NjcwNjAwfQ.demo_signature_not_verified";

