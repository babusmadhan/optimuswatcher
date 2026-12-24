export type Severity = "info" | "low" | "medium" | "high" | "critical";
export type Confidence = "low" | "medium" | "high";
export type EvidenceSource = "browser" | "local_rule" | "threat_provider";

export interface EvidenceItem {
  type: string;
  description: string;
  value?: string;
  source: EvidenceSource;
}

export interface SecurityFinding {
  id: string;
  url: string;
  subject?: string;
  category:
    | "url_analysis"
    | "tls_certificate"
    | "http_metadata"
    | "security_headers"
    | "cookies"
    | "jwt"
    | "js_signals"
    | "threat_intel";
  title: string;
  description: string;
  explanation?: string;
  severity: Severity;
  riskScore: number;
  confidence: Confidence;
  limitations: string;
  evidence: EvidenceItem[];
  recommendation: string;
  ruleId: string;
  ruleVersion: string;
  observedAt: string;
  falsePositive?: boolean;
  projectId?: string;
}

export interface TlsObservation {
  isHttps: boolean;
  hasCertificateError: boolean;
  certificateErrorReason?: string;
  subject?: string;
  issuer?: string;
  validFrom?: string;
  validTo?: string;
  hostnameMatches?: boolean;
  trusted?: boolean;
  protocolVersion?: string;
}

export interface HttpHeader {
  name: string;
  value: string;
}

export interface HttpObservation {
  url: string;
  method: string;
  statusCode: number;
  headers: HttpHeader[];
  redirectChain?: string[];
  contentType?: string;
  timingMs?: number;
  resourceType?: string;
}

export interface CookieObservation {
  name: string;
  domain?: string;
  path?: string;
  secure: boolean;
  httpOnly: boolean;
  sameSite?: "Strict" | "Lax" | "None" | "Unspecified";
  expires?: string;
  persistent: boolean;
  /** Masked or omitted by default; never sent to AI or persisted in findings */
  hasValue?: boolean;
}

export interface ScriptSignalObservation {
  scriptUrl?: string;
  inlineSnippet?: string;
  isExternal: boolean;
}

export interface BrowserObservation {
  url: string;
  observedAt: string;
  tls?: TlsObservation;
  http?: HttpObservation;
  cookies?: CookieObservation[];
  scripts?: ScriptSignalObservation[];
}

export interface RiskSummary {
  overallScore: number;
  /** Recalibrated 0-100 configuration hygiene score (higher = stronger observed hygiene; NOT a CVSS score) */
  hygieneScore: number;
  scoreType: "configuration_hygiene_heuristic";
  band: "Low" | "Moderate" | "High" | "Critical";
  countsBySeverity: Record<Severity, number>;
  findings: SecurityFinding[];
  ruleSetVersion: string;
  evaluatedAt: string;
}

export interface JwtDecodeResult {
  validFormat: boolean;
  error?: string;
  header?: Record<string, unknown>;
  payload?: Record<string, unknown>;
  signaturePresent: boolean;
  signatureVerified: false; // Local decoding never verifies cryptographic signatures
  claimsAnalysis: {
    expired?: boolean;
    expiresAt?: string;
    issuedAt?: string;
    notBefore?: string;
    algorithm?: string;
    concerns: string[];
  };
}

export type ThreatReputation = "malicious" | "suspicious" | "unknown";

export interface ThreatIntelResult {
  url: string;
  normalizedUrl: string;
  reputation: ThreatReputation;
  provider: string;
  checkedAt: string;
  cached: boolean;
  details?: string;
  error?: string;
}

export interface ResearchProject {
  id: string;
  name: string;
  description: string;
  authorizedScopeNote?: string;
  createdAt: string;
  updatedAt: string;
}

export interface PinnedEvidence {
  id: string;
  projectId: string;
  kind: "header" | "cookie" | "finding";
  label: string;
  url: string;
  timestamp: string;
  redactedSnippet: string;
}

export interface AuthorizedScope {
  id: string;
  origin: string;
  pathPrefix: string;
  allowPrivate: boolean;
}

export type IpcAllowedAction =
  | "NAVIGATE"
  | "GO_BACK"
  | "GO_FORWARD"
  | "RELOAD"
  | "NEW_TAB"
  | "CLOSE_TAB"
  | "SWITCH_TAB"
  | "SHOW_BROWSER"
  | "HIDE_BROWSER"
  | "SET_BROWSER_BOUNDS"
  | "EXPORT_PDF";

export interface IpcCommand {
  action: IpcAllowedAction;
  tabId?: string;
  url?: string;
  bounds?: { x: number; y: number; width: number; height: number };
  htmlContent?: string;
  outputPath?: string;
}

export interface IpcBrowserEvent {
  type: "NAVIGATION_CHANGED" | "OBSERVATION_CAPTURED" | "TAB_UPDATED" | "DOWNLOAD_BLOCKED_EXEC" | "ERROR";
  tabId: string;
  payload: unknown;
}

