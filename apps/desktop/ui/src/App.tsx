import React, { Suspense, useEffect, useMemo, useRef, useState } from "react";
import {
  Shield,
  ShieldCheck,
  ShieldAlert,
  Globe,
  Lock,
  Unlock,
  FileText,
  Cookie,
  KeyRound,
  Bot,
  FolderKanban,
  AlertTriangle,
  Settings,
  ArrowLeft,
  ArrowRight,
  RotateCw,
  Plus,
  X,
  Search,
  Copy,
  Check,
  Sparkles,
  Download,
  Trash2,
  Activity,
  Radar,
  Clock,
  ExternalLink,
  Send,
  ArrowRightLeft,
  Pin,
  FlaskConical,
  Sun,
  Moon,
  GraduationCap,
  Compass
} from "lucide-react";
import { decodeJwtLocally, evaluateObservation } from "@optimus-watcher/security-engine";
import {
  buildSanitizedPayloadPreview,
  explainFindingLocally,
  explainFindingWithCloudConsent,
  OpenAiCompatibleProvider,
  type AiExplanationResponse
} from "@optimus-watcher/ai-assistant";
import {
  buildSentinelSiemPreview,
  sendToSentinelSiem,
  validateAuthorizedZapRequest
} from "@optimus-watcher/connectors";
import { generateHtmlReport, type ReportTemplate } from "@optimus-watcher/report-generator";
import { ResearchRepository } from "@optimus-watcher/storage";
import { LocalIndicatorProvider, ThreatIntelService, UrlhausProvider } from "@optimus-watcher/threat-intelligence";
import type {
  BrowserObservation,
  PinnedEvidence,
  ResearchProject,
  Severity,
  ThreatIntelResult
} from "@optimus-watcher/shared-types";
import { DEMO_FABRICATED_JWT, DEMO_OBSERVATION, DEMO_PROJECT } from "./demoData";
import {
  inspectUrlViaBridge,
  isRunningInCef,
  isRunningInElectron,
  sendNativeCommand,
  subscribeToNativeObservations
} from "./ipcBridge";
import { RiskGauge } from "./components/RiskGauge";
import type { HttpHistoryEntry } from "./components/BurpWorkbench";
import { TourModal } from "./components/TourModal";
import { TOUR_STEPS } from "./data/learn";
import {
  capHttpHistory,
  normalizeTheme,
  popScreenHistory,
  pushScreenHistory,
  type AppTheme
} from "./utils/preferences";
import { buildUrlSuggestions, normalizeUrlInput } from "./utils/urlSuggestions";

const HttpRepeaterPanel = React.lazy(() =>
  import("./components/BurpWorkbench").then((m) => ({ default: m.HttpRepeaterPanel }))
);
const DecoderPanel = React.lazy(() =>
  import("./components/BurpWorkbench").then((m) => ({ default: m.DecoderPanel }))
);
const LabsPanel = React.lazy(() =>
  import("./components/LabsPanel").then((m) => ({ default: m.LabsPanel }))
);
const LearnPanel = React.lazy(() =>
  import("./components/LearnPanel").then((m) => ({ default: m.LearnPanel }))
);

type ScreenId =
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

interface BrowserTab {
  id: string;
  title: string;
  url: string;
  history: string[];
  historyIndex: number;
  observation: BrowserObservation;
  isLive: boolean;
}

const NAV_ITEMS: Array<{
  id: ScreenId;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
  group: string;
}> = [
  { id: "home", label: "Browser Home", icon: Globe, group: "Browser" },
  { id: "browser", label: "Live Browser", icon: ExternalLink, group: "Browser" },
  { id: "overview", label: "Security Overview", icon: Shield, group: "Inspect" },
  { id: "url", label: "URL Analysis", icon: Radar, group: "Inspect" },
  { id: "tls", label: "TLS & Certificates", icon: Lock, group: "Inspect" },
  { id: "http", label: "HTTP Inspector", icon: FileText, group: "Inspect" },
  { id: "headers", label: "Security Headers", icon: ShieldCheck, group: "Inspect" },
  { id: "cookies", label: "Cookie Analyzer", icon: Cookie, group: "Inspect" },
  { id: "repeater", label: "HTTP Repeater", icon: Send, group: "Tools" },
  { id: "decoder", label: "Decoder / Encoder", icon: ArrowRightLeft, group: "Tools" },
  { id: "jwt", label: "JWT Analyzer", icon: KeyRound, group: "Tools" },
  { id: "ai", label: "AI Assistant", icon: Bot, group: "Tools" },
  { id: "labs", label: "Labs", icon: FlaskConical, group: "Workspace" },
  { id: "learn", label: "Learn", icon: GraduationCap, group: "Workspace" },
  { id: "projects", label: "Research Projects", icon: FolderKanban, group: "Workspace" },
  { id: "findings", label: "Findings", icon: AlertTriangle, group: "Workspace" },
  { id: "settings", label: "Settings", icon: Settings, group: "System" }
];

const SEVERITY_BADGE: Record<Severity, string> = {
  critical: "bg-rose-500/20 text-rose-300 border-rose-500/40",
  high: "bg-orange-500/20 text-orange-300 border-orange-500/40",
  medium: "bg-amber-500/20 text-amber-300 border-amber-500/40",
  low: "bg-cyan-500/15 text-cyan-300 border-cyan-500/30",
  info: "bg-slate-700/60 text-slate-300 border-slate-600/60"
};

const EXPECTED_HEADERS = [
  {
    key: "content-security-policy",
    label: "Content-Security-Policy",
    impact: "Mitigates XSS and unauthorized script/resource execution.",
    example: "Content-Security-Policy: default-src 'self'; frame-ancestors 'none'"
  },
  {
    key: "strict-transport-security",
    label: "Strict-Transport-Security",
    impact: "Forces HTTPS connections and prevents protocol downgrade.",
    example: "Strict-Transport-Security: max-age=31536000; includeSubDomains"
  },
  {
    key: "x-content-type-options",
    label: "X-Content-Type-Options",
    impact: "Prevents browsers from MIME-sniffing response bodies.",
    example: "X-Content-Type-Options: nosniff"
  },
  {
    key: "referrer-policy",
    label: "Referrer-Policy",
    impact: "Limits sensitive URL path/query leakage in Referer headers.",
    example: "Referrer-Policy: strict-origin-when-cross-origin"
  },
  {
    key: "permissions-policy",
    label: "Permissions-Policy",
    impact: "Restricts camera, microphone, geolocation, and sensor APIs.",
    example: "Permissions-Policy: camera=(), microphone=(), geolocation=()"
  },
  {
    key: "x-frame-options",
    label: "X-Frame-Options / frame-ancestors",
    impact: "Protects users against clickjacking inside third-party frames.",
    example: "X-Frame-Options: DENY"
  }
];

const QUICK_TARGETS = [
  { label: "example.com", url: "https://example.com" },
  { label: "owasp.org", url: "https://owasp.org" },
  { label: "github.com", url: "https://github.com" },
  { label: "mozilla.org", url: "https://www.mozilla.org" }
];

const JWT_PRESETS = [
  { label: "Fabricated Expired", token: DEMO_FABRICATED_JWT },
  {
    label: "Alg: none (Risky)",
    token:
      "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJ0ZXN0LXVzZXIiLCJhZG1pbiI6dHJ1ZSwiaWF0IjoxNzM0NjcwMDAwfQ."
  },
  {
    label: "No Expiry Claim",
    token:
      "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJzdHVkZW50LWxhYiIsInNjb3BlIjoicmVhZCJ9.demo_sig_only"
  }
];

function extractTitle(url: string): string {
  try {
    return new URL(url).hostname;
  } catch {
    return url.slice(0, 24) || "New Tab";
  }
}

export function App() {
  const [screen, setScreen] = useState<ScreenId>("overview");
  const [screenHistory, setScreenHistory] = useState<ScreenId[]>([]);

  const redirectToScreen = (target: ScreenId) => {
    setScreenHistory((prev) => pushScreenHistory(prev, screen, target));
    setScreen(target);
  };

  const navigateSidebar = (target: ScreenId) => {
    setScreenHistory([]);
    setScreen(target);
  };

  const goBackFromRedirect = () => {
    const { previous, remaining } = popScreenHistory(screenHistory);
    if (!previous) return;
    setScreenHistory(remaining);
    setScreen(previous);
  };

  const previousScreenId = screenHistory[screenHistory.length - 1] ?? null;
  const previousScreenLabel = previousScreenId
    ? NAV_ITEMS.find((item) => item.id === previousScreenId)?.label ?? previousScreenId
    : null;
  const [tabs, setTabs] = useState<BrowserTab[]>([
    {
      id: "tab-1",
      title: "authorized-lab.example",
      url: DEMO_OBSERVATION.url,
      history: [DEMO_OBSERVATION.url],
      historyIndex: 0,
      observation: DEMO_OBSERVATION,
      isLive: false
    }
  ]);
  const [activeTabId, setActiveTabId] = useState("tab-1");
  const activeTab = tabs.find((t) => t.id === activeTabId) || tabs[0];

  const [addressInput, setAddressInput] = useState(activeTab.url);
  const [showSuggestions, setShowSuggestions] = useState(false);
  const [activeSuggestionIndex, setActiveSuggestionIndex] = useState(-1);
  const [homeSuggestionsOpen, setHomeSuggestionsOpen] = useState(false);
  const [homeSuggestionIndex, setHomeSuggestionIndex] = useState(-1);
  const urlSuggestions = useMemo(() => {
    const historyUrls = tabs.flatMap((t) => [...t.history].reverse());
    return buildUrlSuggestions(addressInput, historyUrls);
  }, [addressInput, tabs]);
  const [isScanning, setIsScanning] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [lastScanTime, setLastScanTime] = useState<string>("Demo snapshot");

  const [headerSearch, setHeaderSearch] = useState("");
  const [findingSearch, setFindingSearch] = useState("");
  const [showSplitPanel, setShowSplitPanel] = useState(true);
  const [severityFilter, setSeverityFilter] = useState<Severity | "all">("all");
  const [selectedFindingId, setSelectedFindingId] = useState<string>("");
  const [jwtInput, setJwtInput] = useState(DEMO_FABRICATED_JWT);
  const [localOnlyMode, setLocalOnlyMode] = useState(true);
  const [cloudAiApproved, setCloudAiApproved] = useState(false);
  const [cloudEndpoint, setCloudEndpoint] = useState("https://api.openai.com/v1/chat/completions");
  const [cloudModel, setCloudModel] = useState("gpt-4o-mini");
  const [cloudApiKey, setCloudApiKey] = useState("");
  const [cloudAiLoading, setCloudAiLoading] = useState(false);
  const [cloudAiError, setCloudAiError] = useState<string | null>(null);
  const [cloudAiResult, setCloudAiResult] = useState<AiExplanationResponse | null>(null);
  const [falsePositives, setFalsePositives] = useState<Record<string, boolean>>({});
  const [zapAuthorized, setZapAuthorized] = useState(false);
  const [zapScope, setZapScope] = useState("https://authorized-lab.example");
  const [siemEndpoint, setSiemEndpoint] = useState("");
  const [siemApiKey, setSiemApiKey] = useState("");
  const [siemApproved, setSiemApproved] = useState(false);
  const [siemStatus, setSiemStatus] = useState<Record<string, string>>({});
  const [threatResults, setThreatResults] = useState<ThreatIntelResult[]>([]);
  const [httpHistory, setHttpHistory] = useState<HttpHistoryEntry[]>([]);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const [projects, setProjects] = useState<ResearchProject[]>([DEMO_PROJECT]);
  const [newProjectName, setNewProjectName] = useState("");
  const [pinnedEvidence, setPinnedEvidence] = useState<PinnedEvidence[]>([]);
  const [completedLabItems, setCompletedLabItems] = useState<Record<string, boolean>>({});
  const [completedTutorials, setCompletedTutorials] = useState<Record<string, boolean>>({});
  const [theme, setTheme] = useState<AppTheme>("dark");
  const [tourOpen, setTourOpen] = useState(false);
  const [tourStep, setTourStep] = useState(0);
  const [reportTemplate, setReportTemplate] = useState<ReportTemplate>("bug_bounty");
  const hydratedRef = useRef(false);
  const [noteInput, setNoteInput] = useState("");
  const [notes, setNotes] = useState<Array<{ id: string; text: string; at: string }>>([
    {
      id: "n-1",
      text: "Initial passive review initialized. Switch to any live HTTPS URL using 'Scan Live'.",
      at: new Date().toLocaleTimeString()
    }
  ]);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  const cefActive = isRunningInCef();
  const electronActive = isRunningInElectron();
  const browserContainerRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!electronActive) return;
    if (screen !== "browser") {
      sendNativeCommand({ action: "HIDE_BROWSER" });
      return;
    }
    const syncBounds = () => {
      const el = browserContainerRef.current;
      if (!el) return;
      const r = el.getBoundingClientRect();
      sendNativeCommand({
        action: "SHOW_BROWSER",
        tabId: activeTabId,
        bounds: {
          x: Math.round(r.left),
          y: Math.round(r.top),
          width: Math.max(100, Math.round(r.width)),
          height: Math.max(100, Math.round(r.height))
        }
      });
    };
    syncBounds();
    window.addEventListener("resize", syncBounds);
    const observer = new ResizeObserver(syncBounds);
    if (browserContainerRef.current) observer.observe(browserContainerRef.current);
    return () => {
      window.removeEventListener("resize", syncBounds);
      observer.disconnect();
    };
  }, [electronActive, screen, showSplitPanel, activeTabId]);
  const repo = useMemo(() => {
    const r = new ResearchRepository();
    r.createProject(DEMO_PROJECT);
    return r;
  }, []);

  const threatService = useMemo(
    () =>
      new ThreatIntelService([
        new LocalIndicatorProvider(["https://malicious-lab.example/payload"]),
        new UrlhausProvider()
      ]),
    []
  );

  // Sync address bar when switching tabs
  useEffect(() => {
    setAddressInput(activeTab.url);
    setScanError(null);
  }, [activeTabId, activeTab.url]);

  // Apply theme to <html> root element
  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    document.documentElement.classList.toggle("dark", theme === "dark");
  }, [theme]);

  // Hydrate persisted workspace (Electron safeStorage or localStorage fallback)
  useEffect(() => {
    let cancelled = false;
    const load = async () => {
      try {
        const stored = window.optimusCef?.loadStorage
          ? await window.optimusCef.loadStorage()
          : JSON.parse(localStorage.getItem("optimus_watcher_workspace") || "null");
        if (cancelled) return;
        if (stored) {
          if (Array.isArray(stored.projects) && stored.projects.length > 0) setProjects(stored.projects as ResearchProject[]);
          if (Array.isArray(stored.pinnedEvidence)) setPinnedEvidence(stored.pinnedEvidence as PinnedEvidence[]);
          if (stored.completedLabItems && typeof stored.completedLabItems === "object") {
            setCompletedLabItems(stored.completedLabItems as Record<string, boolean>);
          }
          if (stored.completedTutorials && typeof stored.completedTutorials === "object") {
            setCompletedTutorials(stored.completedTutorials as Record<string, boolean>);
          }
          if (Array.isArray(stored.httpHistory)) {
            setHttpHistory(capHttpHistory(stored.httpHistory as HttpHistoryEntry[]));
          }
          if (Array.isArray(stored.notes)) setNotes(stored.notes as Array<{ id: string; text: string; at: string }>);
          if (stored.falsePositives && typeof stored.falsePositives === "object") {
            setFalsePositives(stored.falsePositives as Record<string, boolean>);
          }
          if (stored.theme) {
            setTheme(normalizeTheme(stored.theme));
          }
          if (typeof stored.localOnlyMode === "boolean") {
            setLocalOnlyMode(stored.localOnlyMode);
          }
        }
      } catch {
        /* ignore malformed saved state */
      } finally {
        if (!cancelled) hydratedRef.current = true;
      }
    };
    load();
    return () => {
      cancelled = true;
    };
  }, []);

  // Debounced persist (400 ms) — skips redundant write before initial hydration
  useEffect(() => {
    if (!hydratedRef.current) return;
    const timer = setTimeout(() => {
      const payload = {
        projects,
        notes,
        falsePositives,
        pinnedEvidence,
        completedLabItems,
        completedTutorials,
        httpHistory,
        theme,
        localOnlyMode
      };
      if (window.optimusCef?.saveStorage) {
        window.optimusCef.saveStorage(payload).catch(() => {});
      } else {
        try {
          localStorage.setItem("optimus_watcher_workspace", JSON.stringify(payload));
        } catch {
          /* ignore quota errors */
        }
      }
    }, 400);
    return () => clearTimeout(timer);
  }, [
    projects,
    notes,
    falsePositives,
    pinnedEvidence,
    completedLabItems,
    completedTutorials,
    httpHistory,
    theme,
    localOnlyMode
  ]);

  const handlePinEvidence = (kind: PinnedEvidence["kind"], label: string, snippet: string) => {
    const activeProjectId = projects[0]?.id || DEMO_PROJECT.id;
    const item = repo.pinEvidence({
      id: `pin-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      projectId: activeProjectId,
      kind,
      label,
      url: activeTab.url,
      snippet
    });
    if (item) {
      setPinnedEvidence((prev) => [item, ...prev]);
      setStatusMessage(`Pinned ${kind}: ${item.label}`);
      setTimeout(() => setStatusMessage(null), 2000);
    }
  };

  // Listen for native CEF observations
  useEffect(() => {
    return subscribeToNativeObservations((obs) => {
      setTabs((prev) =>
        prev.map((t) =>
          t.id === activeTabId
            ? { ...t, url: obs.url, title: extractTitle(obs.url), observation: obs, isLive: true }
            : t
        )
      );
      setAddressInput(obs.url);
      setLastScanTime(new Date().toLocaleTimeString());
    });
  }, [activeTabId]);

  const copyText = (key: string, text: string) => {
    navigator.clipboard?.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1500);
  };

  const runLiveScan = async (
    rawUrl?: string,
    pushHistory = true,
    allowPrivate = false,
    skipNativeNavigate = false
  ) => {
    const candidate = (rawUrl ?? addressInput).trim();
    if (!candidate) return;
    const normalized = normalizeUrlInput(candidate);
    if (!normalized) return;

    setShowSuggestions(false);
    setActiveSuggestionIndex(-1);
    setAddressInput(normalized);
    setScanError(null);

    if (electronActive && !skipNativeNavigate) {
      sendNativeCommand({ action: "NAVIGATE", tabId: activeTabId, url: normalized });
    } else if (cefActive && !skipNativeNavigate) {
      sendNativeCommand({ action: "NAVIGATE", tabId: activeTabId, url: normalized });
      return;
    }

    setIsScanning(true);
    try {
      const data = await inspectUrlViaBridge(normalized, { allowPrivate });
      if (data.error || !data.observation) {
        setScanError(data.error || "Inspection failed.");
        return;
      }
      const obs: BrowserObservation = data.observation;
      setTabs((prev) =>
        prev.map((t) => {
          if (t.id !== activeTabId) return t;
          const nextHistory = pushHistory
            ? [...t.history.slice(0, t.historyIndex + 1), obs.url]
            : t.history;
          return {
            ...t,
            url: obs.url,
            title: extractTitle(obs.url),
            history: nextHistory,
            historyIndex: pushHistory ? nextHistory.length - 1 : t.historyIndex,
            observation: obs,
            isLive: true
          };
        })
      );
      setAddressInput(obs.url);
      setLastScanTime(new Date().toLocaleTimeString());
      setThreatResults([]);
      if (obs.http) {
        setHttpHistory((prev) =>
          capHttpHistory([
            {
              id: `scan-${Date.now()}`,
              method: obs.http!.method,
              url: obs.url,
              statusCode: obs.http!.statusCode,
              timingMs: obs.http!.timingMs ?? 0,
              timestamp: new Date().toLocaleTimeString()
            },
            ...prev
          ])
        );
      }
      if (screen === "home") setScreen("overview");
    } catch (err) {
      setScanError(err instanceof Error ? err.message : "Could not reach /api/inspect endpoint.");
    } finally {
      setIsScanning(false);
    }
  };

  const summary = useMemo(
    () => evaluateObservation(activeTab.observation),
    [activeTab.observation]
  );

  const activeFindings = useMemo(
    () => summary.findings.map((f) => ({ ...f, falsePositive: Boolean(falsePositives[f.id]) })),
    [summary.findings, falsePositives]
  );

  const effectiveScore = useMemo(() => {
    const raw = activeFindings.reduce((acc, f) => acc + (f.falsePositive ? 0 : f.riskScore), 0);
    return Math.min(100, raw);
  }, [activeFindings]);

  const effectiveBand = useMemo((): "Low" | "Moderate" | "High" | "Critical" => {
    if (effectiveScore >= 70) return "Critical";
    if (effectiveScore >= 40) return "High";
    if (effectiveScore >= 20) return "Moderate";
    return "Low";
  }, [effectiveScore]);

  const headerMap = useMemo(() => {
    const m = new Map<string, string>();
    for (const h of activeTab.observation.http?.headers ?? []) {
      m.set(h.name.toLowerCase(), h.value);
    }
    return m;
  }, [activeTab.observation.http?.headers]);

  const headersPresentCount = useMemo(() => {
    let count = 0;
    const csp = (headerMap.get("content-security-policy") ?? "").toLowerCase();
    for (const h of EXPECTED_HEADERS) {
      if (h.key === "x-frame-options") {
        if (headerMap.has("x-frame-options") || csp.includes("frame-ancestors")) count++;
      } else if (headerMap.has(h.key)) {
        count++;
      }
    }
    return count;
  }, [headerMap]);

  const filteredHeaders = useMemo(() => {
    const list = activeTab.observation.http?.headers ?? [];
    const q = headerSearch.trim().toLowerCase();
    if (!q) return list;
    return list.filter((h) => h.name.toLowerCase().includes(q) || h.value.toLowerCase().includes(q));
  }, [activeTab.observation.http?.headers, headerSearch]);

  const filteredFindings = useMemo(() => {
    const q = findingSearch.trim().toLowerCase();
    return activeFindings.filter((f) => {
      if (severityFilter !== "all" && f.severity !== severityFilter) return false;
      if (!q) return true;
      return (
        f.title.toLowerCase().includes(q) ||
        f.description.toLowerCase().includes(q) ||
        f.ruleId.toLowerCase().includes(q)
      );
    });
  }, [activeFindings, findingSearch, severityFilter]);

  const selectedFinding =
    activeFindings.find((f) => f.id === selectedFindingId) || activeFindings[0] || null;
  const localExplanation = selectedFinding ? explainFindingLocally(selectedFinding) : null;
  const sanitizedPreview = selectedFinding ? buildSanitizedPayloadPreview(selectedFinding) : null;
  const jwtResult = useMemo(() => decodeJwtLocally(jwtInput), [jwtInput]);

  const parsedUrl = useMemo(() => {
    try {
      return new URL(activeTab.observation.url);
    } catch {
      return null;
    }
  }, [activeTab.observation.url]);

  const triggerDownload = (filename: string, content: string, mimeType: string) => {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  };

  const handleDownloadReport = () => {
    const html = generateHtmlReport(projects[0] || DEMO_PROJECT, activeFindings, {
      template: reportTemplate,
      pinnedEvidence
    });
    const filename = `optimus-watcher-${reportTemplate}-${extractTitle(activeTab.url)}.html`;
    triggerDownload(filename, html, "text/html;charset=utf-8");
    setStatusMessage(`Exported report: ${filename}`);
    setTimeout(() => setStatusMessage(null), 3000);
  };

  const handleExportJson = () => {
    const snapshot = {
      projects,
      notes,
      observation: activeTab.observation,
      findings: activeFindings,
      pinnedEvidence
    };
    const filename = `optimus-watcher-${extractTitle(activeTab.url)}.json`;
    triggerDownload(filename, JSON.stringify(snapshot, null, 2), "application/json");
    setStatusMessage(`Exported JSON: ${filename}`);
    setTimeout(() => setStatusMessage(null), 3000);
  };

  const navGroups = ["Browser", "Inspect", "Tools", "Workspace", "System"];
  const tls = activeTab.observation.tls;
  const tlsHealthy = Boolean(tls?.isHttps && !tls?.hasCertificateError);

  const frameBlockedReason = useMemo(() => {
    const xfo = (headerMap.get("x-frame-options") ?? "").toUpperCase();
    if (xfo.includes("DENY") || xfo.includes("SAMEORIGIN")) {
      return `This site sends X-Frame-Options: ${xfo}, which prevents browser iframe embedding.`;
    }
    const csp = (headerMap.get("content-security-policy") ?? "").toLowerCase();
    const faMatch = csp.match(/frame-ancestors\s+([^;]+)/);
    if (faMatch && !faMatch[1].includes("*")) {
      return `This site sends CSP frame-ancestors ${faMatch[1].trim()}, which restricts iframe embedding.`;
    }
    return null;
  }, [headerMap]);

  return (
    <div className="h-screen flex flex-col text-slate-100 overflow-hidden">
      {/* Top Browser Chrome */}
      <header className="border-b border-slate-800/90 bg-[#090f1d]/95 backdrop-blur px-3 py-2 space-y-2 shrink-0">
        {/* Tabs Row */}
        <div className="flex items-center gap-2 overflow-x-auto">
          <div className="flex items-center gap-2 pr-3 border-r border-slate-800 shrink-0">
            <img src="./logo.svg" alt="Optimus Watcher" className="w-7 h-7 rounded-lg shrink-0" />
            <div>
              <div className="font-bold tracking-wide text-xs text-cyan-300 leading-none">OPTIMUS WATCHER</div>
              <div className="text-[10px] text-slate-500 leading-none mt-0.5">v0.1 Security Browser</div>
            </div>
          </div>

          <div className="flex items-center gap-1.5 min-w-0">
            {tabs.map((tab) => {
              const active = tab.id === activeTabId;
              return (
                <div
                  key={tab.id}
                  onClick={() => {
                    setActiveTabId(tab.id);
                    sendNativeCommand({ action: "SWITCH_TAB", tabId: tab.id });
                  }}
                  className={`group flex items-center gap-2 px-3 py-1.5 rounded-t-md text-xs font-medium cursor-pointer transition border ${
                    active
                      ? "bg-[#0e1729] text-cyan-200 border-cyan-500/40 border-b-transparent shadow-sm"
                      : "bg-slate-900/50 text-slate-400 border-transparent hover:bg-slate-800/70 hover:text-slate-200"
                  }`}
                >
                  <span
                    className={`w-1.5 h-1.5 rounded-full ${
                      tab.isLive ? "bg-emerald-400" : "bg-purple-400"
                    }`}
                  />
                  <span className="truncate max-w-[150px]">{tab.title}</span>
                  {tabs.length > 1 && (
                    <button
                      onClick={(e) => {
                        e.stopPropagation();
                        const next = tabs.filter((t) => t.id !== tab.id);
                        setTabs(next);
                        sendNativeCommand({ action: "CLOSE_TAB", tabId: tab.id });
                        if (activeTabId === tab.id) setActiveTabId(next[0].id);
                      }}
                      className="text-slate-500 hover:text-rose-400"
                      aria-label="Close tab"
                    >
                      <X className="w-3 h-3" />
                    </button>
                  )}
                </div>
              );
            })}
            <button
              onClick={() => {
                const id = `tab-${Date.now()}`;
                setTabs([
                  ...tabs,
                  {
                    id,
                    title: "example.com",
                    url: "https://example.com",
                    history: ["https://example.com"],
                    historyIndex: 0,
                    observation: { ...DEMO_OBSERVATION, url: "https://example.com" },
                    isLive: false
                  }
                ]);
                setActiveTabId(id);
                sendNativeCommand({ action: "NEW_TAB", tabId: id, url: "https://example.com" });
                navigateSidebar("home");
              }}
              aria-label="New Tab"
              className="p-1.5 rounded-md text-slate-400 hover:text-cyan-300 hover:bg-slate-800/80"
            >
              <Plus className="w-4 h-4" />
            </button>
          </div>

          <div className="ml-auto flex items-center gap-2 shrink-0">
            <span
              className={`text-[11px] font-medium px-2.5 py-0.5 rounded-full border flex items-center gap-1.5 ${
                cefActive
                  ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/30"
                  : activeTab.isLive
                  ? "bg-cyan-500/15 text-cyan-300 border-cyan-500/30"
                  : "bg-purple-500/15 text-purple-300 border-purple-500/30"
              }`}
            >
              <span
                className={`w-1.5 h-1.5 rounded-full ${
                  cefActive || activeTab.isLive ? "bg-emerald-400 animate-pulse" : "bg-purple-400"
                }`}
              />
              {cefActive ? "Native CEF Live" : activeTab.isLive ? "Live Passive Scan" : "Demo Snapshot"}
            </span>
          </div>
        </div>

        {/* Navigation & Address Bar */}
        <div className="flex items-center gap-2">
          <button
            disabled={activeTab.historyIndex <= 0}
            onClick={() => {
              const prevUrl = activeTab.history[activeTab.historyIndex - 1];
              if (!prevUrl) return;
              setTabs((prev) =>
                prev.map((t) =>
                  t.id === activeTabId ? { ...t, historyIndex: t.historyIndex - 1 } : t
                )
              );
              if (electronActive) {
                sendNativeCommand({ action: "GO_BACK", tabId: activeTabId });
              }
              runLiveScan(prevUrl, false, false, electronActive);
            }}
            aria-label="Back"
            className="p-1.5 rounded-md hover:bg-slate-800 text-slate-400 disabled:opacity-30"
          >
            <ArrowLeft className="w-4 h-4" />
          </button>
          <button
            disabled={activeTab.historyIndex >= activeTab.history.length - 1}
            onClick={() => {
              const nextUrl = activeTab.history[activeTab.historyIndex + 1];
              if (!nextUrl) return;
              setTabs((prev) =>
                prev.map((t) =>
                  t.id === activeTabId ? { ...t, historyIndex: t.historyIndex + 1 } : t
                )
              );
              if (electronActive) {
                sendNativeCommand({ action: "GO_FORWARD", tabId: activeTabId });
              }
              runLiveScan(nextUrl, false, false, electronActive);
            }}
            aria-label="Forward"
            className="p-1.5 rounded-md hover:bg-slate-800 text-slate-400 disabled:opacity-30"
          >
            <ArrowRight className="w-4 h-4" />
          </button>
          <button
            onClick={() => {
              if (electronActive) {
                sendNativeCommand({ action: "RELOAD", tabId: activeTabId });
              }
              runLiveScan(activeTab.url, false, false, electronActive);
            }}
            aria-label="Reload and re-scan"
            className="p-1.5 rounded-md hover:bg-slate-800 text-slate-400"
          >
            <RotateCw className={`w-4 h-4 ${isScanning ? "animate-spin text-cyan-400" : ""}`} />
          </button>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              const chosen =
                showSuggestions && activeSuggestionIndex >= 0
                  ? urlSuggestions[activeSuggestionIndex]
                  : undefined;
              runLiveScan(chosen);
            }}
            className="relative flex-1 flex items-center gap-2 bg-[#050912] border border-slate-700/90 focus-within:border-cyan-500/60 focus-within:ring-1 focus-within:ring-cyan-500/30 rounded-lg px-3 py-1.5 transition"
          >
            {tlsHealthy ? (
              <Lock className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
            ) : (
              <Unlock className="w-3.5 h-3.5 text-amber-400 shrink-0" />
            )}
            <input
              aria-label="Address bar"
              role="combobox"
              aria-expanded={showSuggestions && urlSuggestions.length > 0}
              aria-autocomplete="list"
              value={addressInput}
              onFocus={() => {
                setShowSuggestions(true);
                setActiveSuggestionIndex(-1);
              }}
              onBlur={() => {
                setShowSuggestions(false);
                setActiveSuggestionIndex(-1);
              }}
              onChange={(e) => {
                setAddressInput(e.target.value);
                setShowSuggestions(true);
                setActiveSuggestionIndex(-1);
              }}
              onKeyDown={(e) => {
                if (!showSuggestions || urlSuggestions.length === 0) return;
                if (e.key === "ArrowDown") {
                  e.preventDefault();
                  setActiveSuggestionIndex((prev) =>
                    prev < urlSuggestions.length - 1 ? prev + 1 : 0
                  );
                } else if (e.key === "ArrowUp") {
                  e.preventDefault();
                  setActiveSuggestionIndex((prev) =>
                    prev > 0 ? prev - 1 : urlSuggestions.length - 1
                  );
                } else if (e.key === "Escape") {
                  setShowSuggestions(false);
                  setActiveSuggestionIndex(-1);
                }
              }}
              className="w-full bg-transparent text-sm text-slate-100 placeholder-slate-500 focus:outline-none font-mono"
              placeholder="Enter any website or https:// URL to scan live..."
            />
            {activeTab.observation.http?.statusCode ? (
              <span className="text-[11px] font-mono px-1.5 py-0.5 rounded bg-slate-800 text-emerald-300 shrink-0">
                {activeTab.observation.http.statusCode}
              </span>
            ) : null}

            {showSuggestions && urlSuggestions.length > 0 && (
              <ul
                role="listbox"
                aria-label="URL suggestions"
                className={`absolute left-0 right-0 top-full mt-1.5 z-50 rounded-lg border shadow-xl overflow-hidden ${
                  theme === "dark"
                    ? "bg-[#0a1222] border-slate-700 text-slate-200"
                    : "bg-white border-slate-300 text-slate-800"
                }`}
              >
                {urlSuggestions.map((suggestion, idx) => (
                  <li
                    key={suggestion}
                    role="option"
                    aria-selected={idx === activeSuggestionIndex}
                    onMouseDown={(e) => {
                      e.preventDefault();
                      setAddressInput(suggestion);
                      runLiveScan(suggestion);
                    }}
                    onMouseEnter={() => setActiveSuggestionIndex(idx)}
                    className={`flex items-center gap-2 px-3 py-2 text-xs font-mono cursor-pointer transition ${
                      idx === activeSuggestionIndex
                        ? theme === "dark"
                          ? "bg-cyan-500/20 text-cyan-200"
                          : "bg-cyan-50 text-cyan-900"
                        : theme === "dark"
                          ? "hover:bg-slate-800/80"
                          : "hover:bg-slate-100"
                    }`}
                  >
                    <Globe className="w-3.5 h-3.5 opacity-60 shrink-0" />
                    <span className="truncate">{suggestion}</span>
                  </li>
                ))}
              </ul>
            )}
          </form>

          <button
            onClick={() => runLiveScan()}
            disabled={isScanning}
            className="flex items-center gap-1.5 px-4 py-1.5 rounded-lg bg-gradient-to-r from-cyan-600 to-blue-600 hover:from-cyan-500 hover:to-blue-500 disabled:opacity-60 text-xs font-semibold text-white shadow-lg shadow-cyan-950/50 transition shrink-0"
          >
            <Radar className={`w-3.5 h-3.5 ${isScanning ? "animate-spin" : ""}`} />
            {isScanning ? "Scanning..." : "Scan Live"}
          </button>

          <button
            onClick={() => setTheme((t) => (t === "dark" ? "light" : "dark"))}
            aria-label="Toggle light or dark mode"
            title={theme === "dark" ? "Switch to Light Mode" : "Switch to Dark Mode"}
            className="p-1.5 rounded-lg bg-slate-800/80 border border-slate-700 text-slate-300 hover:text-cyan-300 transition shrink-0"
          >
            {theme === "dark" ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
          </button>

          <button
            onClick={() => setLocalOnlyMode((v) => !v)}
            className={`text-xs px-2.5 py-1.5 rounded-lg border transition shrink-0 ${
              localOnlyMode
                ? "bg-slate-800/80 border-slate-700 text-slate-300"
                : "bg-purple-500/15 border-purple-500/40 text-purple-300"
            }`}
          >
            {localOnlyMode ? "Local-Only" : "Cloud Opt-In"}
          </button>
        </div>

        {scanError && (
          <div className="text-xs px-3 py-1.5 rounded-md bg-rose-500/15 border border-rose-500/30 text-rose-300 flex items-center justify-between">
            <span>Scan error: {scanError}</span>
            <button onClick={() => setScanError(null)} className="text-rose-400 hover:text-rose-200">
              <X className="w-3.5 h-3.5" />
            </button>
          </div>
        )}
      </header>

      {/* Body */}
      <div className="flex flex-1 min-h-0">
        {/* Sidebar */}
        <aside className="w-60 border-r border-slate-800/90 bg-[#080d1a]/95 p-3 overflow-y-auto shrink-0 space-y-4">
          {navGroups.map((group) => (
            <div key={group} className="space-y-1">
              <div className="px-2.5 text-[10px] font-semibold uppercase tracking-widest text-slate-500">
                {group}
              </div>
              {NAV_ITEMS.filter((i) => i.group === group).map((item) => {
                const Icon = item.icon;
                const active = screen === item.id;
                const badgeCount =
                  item.id === "findings"
                    ? activeFindings.filter((f) => !f.falsePositive).length
                    : item.id === "cookies"
                    ? activeTab.observation.cookies?.length ?? 0
                    : item.id === "projects"
                    ? pinnedEvidence.length
                    : undefined;
                return (
                  <button
                    key={item.id}
                    onClick={() => navigateSidebar(item.id)}
                    className={`w-full flex items-center gap-2.5 px-2.5 py-2 rounded-lg text-sm transition ${
                      active
                        ? "bg-gradient-to-r from-cyan-500/20 to-purple-500/10 text-cyan-200 border border-cyan-500/30 font-medium"
                        : "text-slate-400 hover:bg-slate-800/60 hover:text-slate-200 border border-transparent"
                    }`}
                  >
                    <Icon className={`w-4 h-4 shrink-0 ${active ? "text-cyan-300" : ""}`} />
                    <span className="truncate">{item.label}</span>
                    {badgeCount !== undefined && badgeCount > 0 && (
                      <span className="ml-auto text-[10px] px-1.5 py-0.5 rounded-full bg-slate-800 text-slate-300 font-mono">
                        {badgeCount}
                      </span>
                    )}
                  </button>
                );
              })}
              {group === "System" && (
                <button
                  onClick={() => {
                    setTourStep(0);
                    setTourOpen(true);
                    navigateSidebar(TOUR_STEPS[0].screenId as ScreenId);
                  }}
                  className="w-full flex items-center gap-2.5 px-2.5 py-2 rounded-lg text-sm transition text-cyan-300 hover:bg-cyan-500/15 border border-cyan-500/20"
                >
                  <Compass className="w-4 h-4 shrink-0" />
                  <span className="truncate">Start Tour</span>
                </button>
              )}
            </div>
          ))}
        </aside>

        {/* Main Panel */}
        <main className="flex-1 overflow-y-auto cyber-grid p-6">
          <div className="max-w-6xl mx-auto space-y-6">
            {previousScreenLabel && (
              <div className="flex items-center justify-between gap-2">
                <button
                  onClick={goBackFromRedirect}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#0b1222] hover:bg-slate-800 border border-cyan-500/30 text-xs font-medium text-cyan-300 transition"
                >
                  <ArrowLeft className="w-3.5 h-3.5" /> Back to {previousScreenLabel}
                </button>
              </div>
            )}
            {/* BROWSER HOME */}
            {screen === "home" && (
              <section className="py-10 flex flex-col items-center text-center space-y-6">
                <img
                  src="./logo.svg"
                  alt="Optimus Watcher"
                  className="w-20 h-20 rounded-2xl shadow-xl shadow-cyan-950/50"
                />
                <div className="space-y-2 max-w-2xl">
                  <h1 className="text-3xl font-bold tracking-tight bg-gradient-to-r from-cyan-300 via-slate-100 to-purple-300 bg-clip-text text-transparent">
                    Browse. Investigate. Understand. Secure.
                  </h1>
                  <p className="text-sm text-slate-400">
                    Enter any authorized website URL to run a live passive TLS, HTTP header, cookie attribute, and risk inspection locally.
                  </p>
                </div>
                <form
                  onSubmit={(e) => {
                    e.preventDefault();
                    const chosen =
                      homeSuggestionsOpen && homeSuggestionIndex >= 0
                        ? urlSuggestions[homeSuggestionIndex]
                        : undefined;
                    setHomeSuggestionsOpen(false);
                    setHomeSuggestionIndex(-1);
                    runLiveScan(chosen);
                  }}
                  className="w-full max-w-xl flex gap-2"
                >
                  <div className="relative flex-1">
                    <input
                      aria-label="Home URL search"
                      role="combobox"
                      aria-expanded={homeSuggestionsOpen && urlSuggestions.length > 0}
                      aria-autocomplete="list"
                      value={addressInput}
                      onFocus={() => {
                        setHomeSuggestionsOpen(true);
                        setHomeSuggestionIndex(-1);
                      }}
                      onBlur={() => {
                        setHomeSuggestionsOpen(false);
                        setHomeSuggestionIndex(-1);
                      }}
                      onChange={(e) => {
                        setAddressInput(e.target.value);
                        setHomeSuggestionsOpen(true);
                        setHomeSuggestionIndex(-1);
                      }}
                      onKeyDown={(e) => {
                        if (!homeSuggestionsOpen || urlSuggestions.length === 0) return;
                        if (e.key === "ArrowDown") {
                          e.preventDefault();
                          setHomeSuggestionIndex((prev) =>
                            prev < urlSuggestions.length - 1 ? prev + 1 : 0
                          );
                        } else if (e.key === "ArrowUp") {
                          e.preventDefault();
                          setHomeSuggestionIndex((prev) =>
                            prev > 0 ? prev - 1 : urlSuggestions.length - 1
                          );
                        } else if (e.key === "Escape") {
                          setHomeSuggestionsOpen(false);
                          setHomeSuggestionIndex(-1);
                        }
                      }}
                      placeholder="Enter any website or https://example.com"
                      className="w-full bg-[#0b1222] border border-slate-700 focus:border-cyan-500 rounded-xl px-4 py-3 text-sm font-mono focus:outline-none"
                    />
                    {homeSuggestionsOpen && urlSuggestions.length > 0 && (
                      <ul
                        role="listbox"
                        aria-label="Home URL suggestions"
                        className={`absolute left-0 right-0 top-full mt-1.5 z-50 rounded-xl border shadow-xl overflow-hidden text-left ${
                          theme === "dark"
                            ? "bg-[#0a1222] border-slate-700 text-slate-200"
                            : "bg-white border-slate-300 text-slate-800"
                        }`}
                      >
                        {urlSuggestions.map((suggestion, idx) => (
                          <li
                            key={suggestion}
                            role="option"
                            aria-selected={idx === homeSuggestionIndex}
                            onMouseDown={(e) => {
                              e.preventDefault();
                              setAddressInput(suggestion);
                              setHomeSuggestionsOpen(false);
                              setHomeSuggestionIndex(-1);
                              runLiveScan(suggestion);
                            }}
                            onMouseEnter={() => setHomeSuggestionIndex(idx)}
                            className={`flex items-center gap-2 px-4 py-2.5 text-xs font-mono cursor-pointer transition ${
                              idx === homeSuggestionIndex
                                ? theme === "dark"
                                  ? "bg-cyan-500/20 text-cyan-200"
                                  : "bg-cyan-50 text-cyan-900"
                                : theme === "dark"
                                  ? "hover:bg-slate-800/80"
                                  : "hover:bg-slate-100"
                            }`}
                          >
                            <Globe className="w-3.5 h-3.5 opacity-60 shrink-0" />
                            <span className="truncate">{suggestion}</span>
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                  <button
                    type="submit"
                    disabled={isScanning}
                    className="px-5 py-3 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-sm font-semibold text-white shrink-0"
                  >
                    {isScanning ? "Scanning..." : "Inspect"}
                  </button>
                </form>
                <div className="space-y-2">
                  <div className="text-xs uppercase tracking-widest text-slate-500">Quick Live Targets</div>
                  <div className="flex flex-wrap justify-center gap-2">
                    {QUICK_TARGETS.map((qt) => (
                      <button
                        key={qt.url}
                        onClick={() => runLiveScan(qt.url)}
                        className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#0b1222] border border-slate-800 hover:border-cyan-500/40 text-xs text-slate-300 hover:text-cyan-300 transition"
                      >
                        <ExternalLink className="w-3 h-3" />
                        {qt.label}
                      </button>
                    ))}
                  </div>
                </div>
              </section>
            )}

            {/* LIVE BROWSER VIEWPORT */}
            {screen === "browser" && (
              <section className="space-y-3 h-full">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <h1 className="text-lg font-bold">Live Browser</h1>
                    <span className="text-xs font-mono text-cyan-300 truncate max-w-md">{activeTab.url}</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <button
                      onClick={() => setShowSplitPanel((v) => !v)}
                      className="px-2.5 py-1 rounded-md bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200"
                    >
                      {showSplitPanel ? "Hide Security Rail" : "Show Security Rail"}
                    </button>
                    <a
                      href={activeTab.url}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="flex items-center gap-1 px-2.5 py-1 rounded-md bg-cyan-600 hover:bg-cyan-500 text-xs font-semibold text-white"
                    >
                      <ExternalLink className="w-3.5 h-3.5" /> Open Externally
                    </a>
                  </div>
                </div>

                {frameBlockedReason && (
                  <div className="p-3 rounded-lg bg-amber-500/15 border border-amber-500/30 text-xs text-amber-200 flex flex-wrap items-center justify-between gap-2">
                    <span>
                      {frameBlockedReason} Use <strong>Open Externally</strong> here, or run the native CEF/GeckoView app for unrestricted live browsing.
                    </span>
                    <a
                      href={activeTab.url}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="px-2.5 py-1 rounded bg-amber-500/20 border border-amber-400/40 text-amber-100 hover:bg-amber-500/30"
                    >
                      Open in Browser Tab
                    </a>
                  </div>
                )}

                <div className={`grid gap-3 ${showSplitPanel ? "grid-cols-1 lg:grid-cols-4" : "grid-cols-1"}`}>
                  <div
                    ref={browserContainerRef}
                    className={`${showSplitPanel ? "lg:col-span-3" : ""} rounded-xl overflow-hidden border border-slate-700 bg-[#050912] h-[70vh] min-h-[420px] flex items-center justify-center`}
                  >
                    {electronActive ? (
                      <div className="text-xs text-slate-400">
                        Real Chromium WebContentsView active for {activeTab.url}
                      </div>
                    ) : (
                      <iframe
                        key={activeTab.url}
                        src={activeTab.url}
                        title="Optimus Watcher Live Browser"
                        sandbox="allow-scripts allow-forms allow-same-origin"
                        className="w-full h-full border-0 bg-white"
                      />
                    )}
                  </div>

                  {showSplitPanel && (
                    <aside className="p-4 rounded-xl bg-[#0b1222] border border-slate-800 space-y-4 overflow-y-auto max-h-[70vh]">
                      <div className="flex items-center justify-between">
                        <span className="text-xs font-semibold uppercase tracking-wider text-cyan-300">Live Telemetry</span>
                        <span className="text-[11px] font-mono text-slate-400">
                          {activeTab.observation.http?.statusCode ?? "—"}
                        </span>
                      </div>
                      <div className="grid grid-cols-2 gap-2 text-xs">
                        <div className="p-2.5 rounded-lg bg-[#050912] border border-slate-800">
                          <div className="text-slate-500">Risk</div>
                          <div className="text-lg font-bold text-cyan-300">{effectiveScore}</div>
                        </div>
                        <div className="p-2.5 rounded-lg bg-[#050912] border border-slate-800">
                          <div className="text-slate-500">Headers</div>
                          <div className="text-lg font-bold text-emerald-300">
                            {headersPresentCount}/{EXPECTED_HEADERS.length}
                          </div>
                        </div>
                      </div>
                      <div className="space-y-1.5">
                        <div className="text-[11px] uppercase tracking-wider text-slate-500">
                          Active Findings ({activeFindings.filter((f) => !f.falsePositive).length})
                        </div>
                        {activeFindings.slice(0, 5).map((f) => (
                          <div
                            key={f.id}
                            className="p-2 rounded-lg bg-[#050912] border border-slate-800 space-y-0.5"
                          >
                            <span
                              className={`text-[9px] uppercase font-bold px-1.5 py-0.5 rounded border ${SEVERITY_BADGE[f.severity]}`}
                            >
                              {f.severity}
                            </span>
                            <div className="text-[11px] text-slate-200 leading-snug">{f.title}</div>
                          </div>
                        ))}
                      </div>
                    </aside>
                  )}
                </div>
              </section>
            )}

            {/* SECURITY OVERVIEW */}
            {screen === "overview" && (
              <section className="space-y-5">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <h1 className="text-2xl font-bold tracking-tight">Security Overview</h1>
                    <p className="text-xs text-slate-400 font-mono mt-0.5 flex items-center gap-2">
                      <span>{activeTab.observation.url}</span>
                      <span className="text-slate-600">•</span>
                      <span className="flex items-center gap-1">
                        <Clock className="w-3 h-3" /> {lastScanTime}
                      </span>
                    </p>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="text-xs px-2.5 py-1 rounded-md bg-slate-900 border border-slate-800 text-slate-400 font-mono">
                      Rules v{summary.ruleSetVersion}
                    </span>
                    <button
                      onClick={handleDownloadReport}
                      className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-medium text-slate-200"
                    >
                      <Download className="w-3.5 h-3.5" /> Export Report
                    </button>
                  </div>
                </div>

                {/* Top Grid: Gauge + KPI Cards */}
                <div className="grid grid-cols-1 lg:grid-cols-4 gap-4">
                  <div className="lg:col-span-1 p-5 rounded-xl bg-[#0b1222]/90 border border-slate-800 flex flex-col items-center justify-center gap-2">
                    <RiskGauge score={effectiveScore} band={effectiveBand} />
                    <div className="text-[11px] text-slate-400 text-center">
                      Hygiene Score: <strong className="text-emerald-300">{Math.max(0, 100 - effectiveScore)}/100</strong>
                      <div className="text-[10px] text-slate-500">Heuristic only (not CVSS)</div>
                    </div>
                  </div>

                  <div className="lg:col-span-3 grid grid-cols-2 md:grid-cols-3 gap-4">
                    <div className="p-4 rounded-xl bg-[#0b1222]/90 border border-slate-800">
                      <div className="text-xs text-slate-400">Active Findings</div>
                      <div className="text-2xl font-bold text-purple-300 mt-1">
                        {activeFindings.filter((f) => !f.falsePositive).length}
                      </div>
                      <div className="text-[11px] text-slate-500 mt-1">
                        {activeFindings.filter((f) => f.falsePositive).length} marked false positive
                      </div>
                    </div>
                    <div className="p-4 rounded-xl bg-[#0b1222]/90 border border-slate-800">
                      <div className="text-xs text-slate-400">Security Headers</div>
                      <div className="text-2xl font-bold text-cyan-300 mt-1">
                        {headersPresentCount} / {EXPECTED_HEADERS.length}
                      </div>
                      <div className="w-full h-1.5 bg-slate-800 rounded-full mt-2 overflow-hidden">
                        <div
                          className="h-full bg-gradient-to-r from-cyan-500 to-emerald-400 transition-all"
                          style={{ width: `${(headersPresentCount / EXPECTED_HEADERS.length) * 100}%` }}
                        />
                      </div>
                    </div>
                    <div className="p-4 rounded-xl bg-[#0b1222]/90 border border-slate-800">
                      <div className="text-xs text-slate-400">TLS Connection</div>
                      <div
                        className={`text-lg font-bold mt-1 flex items-center gap-1.5 ${
                          tlsHealthy ? "text-emerald-400" : "text-amber-400"
                        }`}
                      >
                        {tlsHealthy ? <ShieldCheck className="w-5 h-5" /> : <ShieldAlert className="w-5 h-5" />}
                        {tls?.isHttps ? tls.protocolVersion || "HTTPS" : "HTTP"}
                      </div>
                      <div className="text-[11px] text-slate-500 mt-1">
                        {tls?.hasCertificateError
                          ? tls.certificateErrorReason || "Certificate Error"
                          : tls?.trusted
                          ? "Trusted certificate"
                          : tls?.isHttps
                          ? "TLS metadata observed"
                          : "Unencrypted transport"}
                      </div>
                    </div>
                    <div className="p-4 rounded-xl bg-[#0b1222]/90 border border-slate-800">
                      <div className="text-xs text-slate-400">HTTP Status</div>
                      <div className="text-2xl font-bold text-emerald-300 font-mono mt-1">
                        {activeTab.observation.http?.statusCode ?? "—"}
                      </div>
                      <div className="text-[11px] text-slate-500 mt-1">
                        {activeTab.observation.http?.timingMs ?? 0} ms response
                      </div>
                    </div>
                    <div className="p-4 rounded-xl bg-[#0b1222]/90 border border-slate-800">
                      <div className="text-xs text-slate-400">Cookies Observed</div>
                      <div className="text-2xl font-bold text-slate-100 mt-1">
                        {activeTab.observation.cookies?.length ?? 0}
                      </div>
                      <div className="text-[11px] text-slate-500 mt-1">All values masked</div>
                    </div>
                    <div className="p-4 rounded-xl bg-[#0b1222]/90 border border-slate-800">
                      <div className="text-xs text-slate-400">Quick Live Test</div>
                      <div className="flex flex-wrap gap-1.5 mt-2">
                        {QUICK_TARGETS.slice(0, 2).map((qt) => (
                          <button
                            key={qt.url}
                            onClick={() => runLiveScan(qt.url)}
                            className="text-[11px] px-2 py-1 rounded bg-slate-800 hover:bg-cyan-600/30 hover:text-cyan-200 border border-slate-700"
                          >
                            {qt.label}
                          </button>
                        ))}
                      </div>
                    </div>
                  </div>
                </div>

                {/* Severity Distribution & Recent Findings */}
                <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
                  <div className="p-5 rounded-xl bg-[#0b1222]/90 border border-slate-800 space-y-3">
                    <h2 className="text-sm font-semibold flex items-center gap-2">
                      <Activity className="w-4 h-4 text-cyan-400" /> Severity Breakdown
                    </h2>
                    {(["critical", "high", "medium", "low", "info"] as Severity[]).map((sev) => {
                      const count = summary.countsBySeverity[sev];
                      const pct = summary.findings.length ? (count / summary.findings.length) * 100 : 0;
                      const barColor =
                        sev === "critical"
                          ? "bg-rose-500"
                          : sev === "high"
                          ? "bg-orange-500"
                          : sev === "medium"
                          ? "bg-amber-400"
                          : sev === "low"
                          ? "bg-cyan-400"
                          : "bg-slate-500";
                      return (
                        <div key={sev} className="space-y-1">
                          <div className="flex justify-between text-xs">
                            <span className="capitalize text-slate-300">{sev}</span>
                            <span className="font-mono text-slate-400">{count}</span>
                          </div>
                          <div className="w-full h-2 bg-slate-800/80 rounded-full overflow-hidden">
                            <div className={`h-full ${barColor} rounded-full transition-all`} style={{ width: `${pct}%` }} />
                          </div>
                        </div>
                      );
                    })}
                  </div>

                  <div className="lg:col-span-2 p-5 rounded-xl bg-[#0b1222]/90 border border-slate-800 space-y-3">
                    <div className="flex items-center justify-between">
                      <h2 className="text-sm font-semibold">Top Observed Findings</h2>
                      <button
                        onClick={() => redirectToScreen("findings")}
                        className="text-xs text-cyan-400 hover:text-cyan-300"
                      >
                        View all →
                      </button>
                    </div>
                    <div className="space-y-2">
                      {activeFindings.slice(0, 4).map((f) => (
                        <div
                          key={f.id}
                          className="p-3 rounded-lg bg-[#070d1b] border border-slate-800/90 flex items-center justify-between gap-3"
                        >
                          <div className="min-w-0">
                            <div className="flex items-center gap-2">
                              <span
                                className={`text-[10px] font-semibold uppercase px-1.5 py-0.5 rounded border ${SEVERITY_BADGE[f.severity]}`}
                              >
                                {f.severity}
                              </span>
                              <span className="text-sm font-medium text-slate-200 truncate">{f.title}</span>
                            </div>
                            <p className="text-xs text-slate-400 truncate mt-1">{f.description}</p>
                          </div>
                          <button
                            onClick={() => {
                              setSelectedFindingId(f.id);
                              redirectToScreen("ai");
                            }}
                            className="shrink-0 flex items-center gap-1 px-2.5 py-1 rounded-md bg-purple-500/15 hover:bg-purple-500/25 border border-purple-500/30 text-xs text-purple-300"
                          >
                            <Sparkles className="w-3 h-3" /> Explain
                          </button>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              </section>
            )}

            {/* URL ANALYSIS */}
            {screen === "url" && (
              <section className="space-y-4">
                <div className="flex items-center justify-between">
                  <h1 className="text-2xl font-bold">URL &amp; Domain Analysis</h1>
                  <button
                    onClick={async () => {
                      const res = await threatService.checkUrl(activeTab.observation.url, {
                        allowExternalSubmission: !localOnlyMode
                      });
                      setThreatResults(res);
                    }}
                    className="px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-xs font-semibold text-white"
                  >
                    Run Threat Intel Check
                  </button>
                </div>

                {parsedUrl && (
                  <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                    {[
                      { label: "Scheme", value: parsedUrl.protocol },
                      { label: "Hostname", value: parsedUrl.hostname },
                      { label: "Port", value: parsedUrl.port || (parsedUrl.protocol === "https:" ? "443" : "80") },
                      { label: "Path", value: parsedUrl.pathname || "/" }
                    ].map((part) => (
                      <div key={part.label} className="p-3.5 rounded-xl bg-[#0b1222] border border-slate-800">
                        <div className="text-[10px] uppercase tracking-wider text-slate-500">{part.label}</div>
                        <div className="text-sm font-mono text-cyan-300 truncate mt-1">{part.value}</div>
                      </div>
                    ))}
                  </div>
                )}

                {threatResults.length > 0 && (
                  <div className="space-y-2">
                    <h2 className="text-sm font-semibold text-purple-300">Threat Intelligence Results</h2>
                    {threatResults.map((tr) => (
                      <div key={tr.provider} className="p-4 rounded-xl bg-[#0b1222] border border-purple-500/30 text-sm">
                        <div className="flex items-center justify-between">
                          <span className="font-mono text-purple-300">{tr.provider}</span>
                          <span className="text-xs uppercase font-bold px-2 py-0.5 rounded bg-slate-800 text-slate-200">
                            {tr.reputation}
                          </span>
                        </div>
                        <p className="text-xs text-slate-400 mt-1">{tr.details}</p>
                      </div>
                    ))}
                  </div>
                )}

                <div className="space-y-2">
                  <h2 className="text-sm font-semibold">URL Heuristics</h2>
                  {activeFindings.filter((f) => f.category === "url_analysis").length === 0 ? (
                    <div className="p-4 rounded-xl bg-[#0b1222] border border-emerald-500/30 text-sm text-emerald-300">
                      No URL syntax or heuristic anomalies detected (unknown reputation is not proof of safety).
                    </div>
                  ) : (
                    activeFindings
                      .filter((f) => f.category === "url_analysis")
                      .map((f) => (
                        <div key={f.id} className="p-4 rounded-xl bg-[#0b1222] border border-slate-800">
                          <div className="font-medium text-cyan-300">{f.title}</div>
                          <div className="text-xs text-slate-400 mt-1">{f.description}</div>
                        </div>
                      ))
                  )}
                </div>
              </section>
            )}

            {/* TLS & CERTIFICATES */}
            {screen === "tls" && (
              <section className="space-y-4">
                <h1 className="text-2xl font-bold">TLS &amp; Certificate Inspector</h1>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div className="p-5 rounded-xl bg-[#0b1222] border border-slate-800 space-y-3">
                    <div className="flex items-center gap-2">
                      {tlsHealthy ? (
                        <ShieldCheck className="w-6 h-6 text-emerald-400" />
                      ) : (
                        <ShieldAlert className="w-6 h-6 text-amber-400" />
                      )}
                      <div>
                        <div className="font-semibold">
                          {tlsHealthy ? "Valid & Trusted TLS Connection" : "TLS Warning / Non-HTTPS"}
                        </div>
                        <div className="text-xs text-slate-400">
                          {tls?.certificateErrorReason || "Certificate validation is strictly enforced."}
                        </div>
                      </div>
                    </div>
                    <dl className="grid grid-cols-2 gap-3 text-xs pt-2 border-t border-slate-800">
                      <div>
                        <dt className="text-slate-500">Protocol</dt>
                        <dd className="font-mono text-slate-200 mt-0.5">{tls?.protocolVersion || "—"}</dd>
                      </div>
                      <div>
                        <dt className="text-slate-500">Hostname Match</dt>
                        <dd className="font-mono text-slate-200 mt-0.5">{String(tls?.hostnameMatches ?? "—")}</dd>
                      </div>
                      <div>
                        <dt className="text-slate-500">Subject</dt>
                        <dd className="font-mono text-cyan-300 mt-0.5 truncate">{tls?.subject || "—"}</dd>
                      </div>
                      <div>
                        <dt className="text-slate-500">Issuer</dt>
                        <dd className="font-mono text-slate-200 mt-0.5 truncate">{tls?.issuer || "—"}</dd>
                      </div>
                      <div>
                        <dt className="text-slate-500">Valid From</dt>
                        <dd className="font-mono text-slate-300 mt-0.5">{tls?.validFrom || "—"}</dd>
                      </div>
                      <div>
                        <dt className="text-slate-500">Valid To</dt>
                        <dd className="font-mono text-slate-300 mt-0.5">{tls?.validTo || "—"}</dd>
                      </div>
                    </dl>
                  </div>
                </div>
              </section>
            )}

            {/* HTTP INSPECTOR */}
            {screen === "http" && (
              <section className="space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <h1 className="text-2xl font-bold">HTTP Inspector</h1>
                  <div className="flex items-center gap-2">
                    <div className="relative">
                      <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-2" />
                      <input
                        value={headerSearch}
                        onChange={(e) => setHeaderSearch(e.target.value)}
                        placeholder="Filter headers..."
                        className="pl-8 pr-3 py-1.5 rounded-lg bg-[#0b1222] border border-slate-700 text-xs focus:outline-none focus:border-cyan-500"
                      />
                    </div>
                    <button
                      onClick={() =>
                        copyText("http-json", JSON.stringify(activeTab.observation.http, null, 2))
                      }
                      className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs"
                    >
                      {copiedKey === "http-json" ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                      Copy JSON
                    </button>
                  </div>
                </div>

                <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs">
                  <div className="p-3 rounded-xl bg-[#0b1222] border border-slate-800">
                    <div className="text-slate-500">Method</div>
                    <div className="font-mono text-cyan-300 font-bold mt-1">
                      {activeTab.observation.http?.method || "GET"}
                    </div>
                  </div>
                  <div className="p-3 rounded-xl bg-[#0b1222] border border-slate-800">
                    <div className="text-slate-500">Status Code</div>
                    <div className="font-mono text-emerald-300 font-bold mt-1">
                      {activeTab.observation.http?.statusCode || "—"}
                    </div>
                  </div>
                  <div className="p-3 rounded-xl bg-[#0b1222] border border-slate-800">
                    <div className="text-slate-500">Latency</div>
                    <div className="font-mono text-slate-200 font-bold mt-1">
                      {activeTab.observation.http?.timingMs ?? 0} ms
                    </div>
                  </div>
                  <div className="p-3 rounded-xl bg-[#0b1222] border border-slate-800">
                    <div className="text-slate-500">Content-Type</div>
                    <div className="font-mono text-slate-200 truncate mt-1">
                      {activeTab.observation.http?.contentType || "—"}
                    </div>
                  </div>
                </div>

                <div className="rounded-xl border border-slate-800 bg-[#0b1222] overflow-hidden">
                  <table className="w-full text-xs">
                    <thead className="bg-slate-900/90 text-slate-400 uppercase tracking-wider text-[10px]">
                      <tr>
                        <th className="text-left px-4 py-2.5 w-1/3">Header</th>
                        <th className="text-left px-4 py-2.5">Observed Value</th>
                        <th className="text-right px-4 py-2.5 w-24">Action</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70 font-mono">
                      {filteredHeaders.map((h) => (
                        <tr key={h.name} className="hover:bg-slate-800/40">
                          <td className="px-4 py-2.5 text-cyan-300 font-medium">{h.name}</td>
                          <td className="px-4 py-2.5 text-slate-300 break-all">{h.value}</td>
                          <td className="px-4 py-2.5 text-right">
                            <button
                              onClick={() => handlePinEvidence("header", h.name, `${h.name}: ${h.value}`)}
                              className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-slate-800 hover:bg-purple-500/20 text-purple-300 border border-slate-700 font-sans text-[11px]"
                            >
                              <Pin className="w-3 h-3" /> Pin
                            </button>
                          </td>
                        </tr>
                      ))}
                      {filteredHeaders.length === 0 && (
                        <tr>
                          <td colSpan={3} className="px-4 py-6 text-center text-slate-500">
                            No matching headers observed.
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </section>
            )}

            {/* SECURITY HEADERS */}
            {screen === "headers" && (
              <section className="space-y-4">
                <h1 className="text-2xl font-bold">Security Headers Checklist</h1>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  {EXPECTED_HEADERS.map((item) => {
                    const csp = (headerMap.get("content-security-policy") ?? "").toLowerCase();
                    const present =
                      item.key === "x-frame-options"
                        ? headerMap.has("x-frame-options") || csp.includes("frame-ancestors")
                        : headerMap.has(item.key);
                    const val =
                      item.key === "x-frame-options"
                        ? headerMap.get("x-frame-options") || (csp.includes("frame-ancestors") ? "CSP frame-ancestors" : "")
                        : headerMap.get(item.key) || "";
                    return (
                      <div
                        key={item.key}
                        className={`p-4 rounded-xl bg-[#0b1222] border space-y-2 ${
                          present ? "border-emerald-500/30" : "border-amber-500/30"
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-semibold text-sm">{item.label}</span>
                          <span
                            className={`text-[10px] font-bold uppercase px-2 py-0.5 rounded-full border ${
                              present
                                ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/30"
                                : "bg-amber-500/15 text-amber-300 border-amber-500/30"
                            }`}
                          >
                            {present ? "Present" : "Missing"}
                          </span>
                        </div>
                        <p className="text-xs text-slate-400">{item.impact}</p>
                        {present ? (
                          <div className="text-[11px] font-mono p-2 rounded bg-[#050912] text-emerald-300 break-all">
                            {val}
                          </div>
                        ) : (
                          <div className="flex items-center justify-between gap-2 p-2 rounded bg-[#050912] text-[11px] font-mono text-slate-300">
                            <span className="truncate">{item.example}</span>
                            <button
                              onClick={() => copyText(item.key, item.example)}
                              className="shrink-0 text-cyan-400 hover:text-cyan-300"
                            >
                              {copiedKey === item.key ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                            </button>
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              </section>
            )}

            {/* COOKIE ANALYZER */}
            {screen === "cookies" && (
              <section className="space-y-4">
                <div>
                  <h1 className="text-2xl font-bold">Cookie Analyzer</h1>
                  <p className="text-xs text-slate-400 mt-0.5">
                    Raw cookie values are masked by default and never sent to AI or persisted in findings.
                  </p>
                </div>
                <div className="rounded-xl border border-slate-800 bg-[#0b1222] overflow-hidden">
                  <table className="w-full text-xs">
                    <thead className="bg-slate-900/90 text-slate-400 uppercase tracking-wider text-[10px]">
                      <tr>
                        <th className="text-left px-4 py-2.5">Name</th>
                        <th className="text-left px-4 py-2.5">Value</th>
                        <th className="text-left px-4 py-2.5">Secure</th>
                        <th className="text-left px-4 py-2.5">HttpOnly</th>
                        <th className="text-left px-4 py-2.5">SameSite</th>
                        <th className="text-left px-4 py-2.5">Persistent</th>
                        <th className="text-right px-4 py-2.5">Action</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70 font-mono">
                      {(activeTab.observation.cookies ?? []).map((c) => (
                        <tr key={c.name} className="hover:bg-slate-800/40">
                          <td className="px-4 py-2.5 text-cyan-300 font-medium">{c.name}</td>
                          <td className="px-4 py-2.5 text-slate-500">[MASKED]</td>
                          <td className={`px-4 py-2.5 ${c.secure ? "text-emerald-400" : "text-rose-400"}`}>
                            {String(c.secure)}
                          </td>
                          <td className={`px-4 py-2.5 ${c.httpOnly ? "text-emerald-400" : "text-amber-400"}`}>
                            {String(c.httpOnly)}
                          </td>
                          <td className="px-4 py-2.5 text-slate-200">{c.sameSite || "Unspecified"}</td>
                          <td className="px-4 py-2.5 text-slate-300">{String(c.persistent)}</td>
                          <td className="px-4 py-2.5 text-right">
                            <button
                              onClick={() =>
                                handlePinEvidence(
                                  "cookie",
                                  c.name,
                                  `${c.name}=[MASKED]; Secure=${c.secure}; HttpOnly=${c.httpOnly}; SameSite=${c.sameSite || "Unspecified"}; Persistent=${c.persistent}`
                                )
                              }
                              className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-slate-800 hover:bg-purple-500/20 text-purple-300 border border-slate-700 font-sans text-[11px]"
                            >
                              <Pin className="w-3 h-3" /> Pin
                            </button>
                          </td>
                        </tr>
                      ))}
                      {(activeTab.observation.cookies ?? []).length === 0 && (
                        <tr>
                          <td colSpan={7} className="px-4 py-8 text-center text-slate-500">
                            No Set-Cookie headers observed on this response.
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </section>
            )}

            {/* HTTP REPEATER & DECODER (Burp-style authorized workbench) */}
            {screen === "repeater" && (
              <Suspense fallback={<div className="p-6 text-xs text-slate-400">Loading HTTP Repeater...</div>}>
                <HttpRepeaterPanel
                  defaultUrl={activeTab.url}
                  history={httpHistory}
                  onRecordHistory={(entry) => setHttpHistory((prev) => capHttpHistory([entry, ...prev]))}
                />
              </Suspense>
            )}

            {screen === "decoder" && (
              <Suspense fallback={<div className="p-6 text-xs text-slate-400">Loading Decoder...</div>}>
                <DecoderPanel />
              </Suspense>
            )}

            {/* JWT ANALYZER */}
            {screen === "jwt" && (
              <section className="space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <h1 className="text-2xl font-bold">Local JWT Analyzer</h1>
                    <p className="text-xs text-amber-300 mt-0.5">
                      Offline decoding only — NOT cryptographic signature verification. Use fabricated/test tokens.
                    </p>
                  </div>
                  <div className="flex gap-1.5">
                    {JWT_PRESETS.map((p) => (
                      <button
                        key={p.label}
                        onClick={() => setJwtInput(p.token)}
                        className="px-2.5 py-1 rounded-md bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-300"
                      >
                        {p.label}
                      </button>
                    ))}
                  </div>
                </div>
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                  <div className="p-4 rounded-xl bg-[#0b1222] border border-slate-800 space-y-2">
                    <div className="text-xs uppercase tracking-wider text-slate-400">Encoded Token</div>
                    <textarea
                      value={jwtInput}
                      onChange={(e) => setJwtInput(e.target.value)}
                      rows={10}
                      className="w-full p-3 rounded-lg bg-[#050912] border border-slate-700 text-xs font-mono text-cyan-200 focus:outline-none focus:border-cyan-500"
                    />
                  </div>
                  <div className="space-y-3">
                    {!jwtResult.validFormat ? (
                      <div className="p-4 rounded-xl bg-rose-500/10 border border-rose-500/30 text-sm text-rose-300">
                        {jwtResult.error}
                      </div>
                    ) : (
                      <>
                        <div className="p-4 rounded-xl bg-[#0b1222] border border-slate-800 space-y-1">
                          <div className="text-[10px] uppercase tracking-wider text-purple-300">Header</div>
                          <pre className="text-xs font-mono text-slate-200 overflow-x-auto">
                            {JSON.stringify(jwtResult.header, null, 2)}
                          </pre>
                        </div>
                        <div className="p-4 rounded-xl bg-[#0b1222] border border-slate-800 space-y-1">
                          <div className="text-[10px] uppercase tracking-wider text-cyan-300">Payload Claims</div>
                          <pre className="text-xs font-mono text-slate-200 overflow-x-auto">
                            {JSON.stringify(jwtResult.payload, null, 2)}
                          </pre>
                        </div>
                        {jwtResult.claimsAnalysis.concerns.length > 0 && (
                          <div className="p-4 rounded-xl bg-amber-500/10 border border-amber-500/30 space-y-1">
                            <div className="text-xs font-semibold text-amber-300">Concerns Observed</div>
                            <ul className="list-disc list-inside text-xs text-amber-200/90 space-y-1">
                              {jwtResult.claimsAnalysis.concerns.map((c, i) => (
                                <li key={i}>{c}</li>
                              ))}
                            </ul>
                          </div>
                        )}
                      </>
                    )}
                  </div>
                </div>
              </section>
            )}

            {/* AI ASSISTANT */}
            {screen === "ai" && (
              <section className="space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <h1 className="text-2xl font-bold">AI Security Assistant</h1>
                  <select
                    value={selectedFinding?.id || ""}
                    onChange={(e) => {
                      setSelectedFindingId(e.target.value);
                      setCloudAiResult(null);
                      setCloudAiError(null);
                    }}
                    className="bg-[#0b1222] border border-slate-700 rounded-lg px-3 py-1.5 text-xs text-slate-200"
                  >
                    {activeFindings.map((f) => (
                      <option key={f.id} value={f.id}>
                        [{f.ruleId}] {f.title}
                      </option>
                    ))}
                  </select>
                </div>

                {localExplanation && (
                  <div className="p-5 rounded-xl bg-[#0b1222] border border-cyan-500/30 space-y-3">
                    <div className="flex items-center gap-2 text-xs font-semibold text-cyan-300 uppercase tracking-wider">
                      <ShieldCheck className="w-4 h-4" /> Offline Deterministic Analysis
                    </div>
                    <p className="text-sm text-slate-200 leading-relaxed">{localExplanation.summary}</p>
                    <div className="p-3 rounded-lg bg-[#050912] border border-slate-800 text-xs text-emerald-300">
                      <strong>Recommended Remediation:</strong> {localExplanation.remediationSteps[0]}
                    </div>
                    <p className="text-xs text-slate-500">Limitations: {localExplanation.limitationsNote}</p>
                  </div>
                )}

                {sanitizedPreview && (
                  <div className="p-5 rounded-xl bg-[#0b1222] border border-purple-500/30 space-y-3">
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-semibold text-purple-300 uppercase tracking-wider">
                        Outgoing Cloud Payload Preview (Redacted)
                      </span>
                      <button
                        onClick={() => copyText("ai-payload", JSON.stringify(sanitizedPreview, null, 2))}
                        className="flex items-center gap-1 text-xs text-cyan-400 hover:text-cyan-300"
                      >
                        {copiedKey === "ai-payload" ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                        Copy JSON
                      </button>
                    </div>
                    <pre className="p-3 rounded-lg bg-[#050912] text-xs font-mono text-slate-300 overflow-x-auto">
                      {JSON.stringify(sanitizedPreview, null, 2)}
                    </pre>
                    <label className="flex items-center gap-2 text-xs text-slate-300 pt-1">
                      <input
                        type="checkbox"
                        checked={cloudAiApproved}
                        onChange={(e) => setCloudAiApproved(e.target.checked)}
                      />
                      I explicitly approve sending this sanitized evidence to the configured cloud AI provider.
                    </label>

                    <div className="pt-3 border-t border-slate-800 space-y-3">
                      {localOnlyMode ? (
                        <div className="text-xs text-amber-300">
                          Local-Only Mode is active. Switch to <strong>Cloud Opt-In</strong> in the top bar or Settings to send sanitized evidence to a cloud AI provider.
                        </div>
                      ) : (
                        <>
                          <div className="grid grid-cols-1 md:grid-cols-3 gap-2 text-xs">
                            <input
                              aria-label="Cloud AI Endpoint URL"
                              value={cloudEndpoint}
                              onChange={(e) => setCloudEndpoint(e.target.value)}
                              placeholder="https://api.openai.com/v1/chat/completions"
                              className="bg-[#050912] border border-slate-700 rounded-lg px-3 py-1.5 font-mono text-slate-200"
                            />
                            <input
                              aria-label="Cloud AI Model"
                              value={cloudModel}
                              onChange={(e) => setCloudModel(e.target.value)}
                              placeholder="gpt-4o-mini"
                              className="bg-[#050912] border border-slate-700 rounded-lg px-3 py-1.5 font-mono text-slate-200"
                            />
                            <input
                              aria-label="Cloud AI API Key (session only)"
                              type="password"
                              value={cloudApiKey}
                              onChange={(e) => setCloudApiKey(e.target.value)}
                              placeholder="Session API Key (never persisted)"
                              className="bg-[#050912] border border-slate-700 rounded-lg px-3 py-1.5 font-mono text-slate-200"
                            />
                          </div>
                          <div className="flex items-center gap-3">
                            <button
                              type="button"
                              disabled={!cloudAiApproved || !cloudApiKey.trim() || !selectedFinding || cloudAiLoading}
                              onClick={async () => {
                                if (!selectedFinding) return;
                                setCloudAiError(null);
                                setCloudAiLoading(true);
                                try {
                                  const provider = new OpenAiCompatibleProvider({
                                    endpointUrl: cloudEndpoint.trim(),
                                    apiKey: cloudApiKey.trim(),
                                    model: cloudModel.trim() || "gpt-4o-mini"
                                  });
                                  const res = await explainFindingWithCloudConsent(selectedFinding, {
                                    userApproved: cloudAiApproved,
                                    provider
                                  });
                                  setCloudAiResult(res);
                                } catch (err) {
                                  setCloudAiError(err instanceof Error ? err.message : "Cloud AI request failed.");
                                } finally {
                                  setCloudAiLoading(false);
                                }
                              }}
                              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-purple-600 hover:bg-purple-500 disabled:opacity-50 text-xs font-semibold text-white"
                            >
                              <Sparkles className="w-3.5 h-3.5" />
                              {cloudAiLoading ? "Analyzing..." : "Ask Cloud AI (Sanitized)"}
                            </button>
                            <span className="text-[11px] text-slate-500">
                              API key stays in memory for this session only.
                            </span>
                          </div>
                          {cloudAiError && (
                            <div className="p-2.5 rounded-lg bg-rose-500/15 border border-rose-500/30 text-xs text-rose-300">
                              {cloudAiError}
                            </div>
                          )}
                          {cloudAiResult && (
                            <div className="p-4 rounded-lg bg-[#050912] border border-purple-500/30 space-y-2">
                              <div className="flex items-center gap-2 text-xs font-semibold text-purple-300">
                                <Sparkles className="w-3.5 h-3.5" />
                                {cloudAiResult.aiGeneratedLabel ? "AI-Generated Analysis (Sanitized Evidence)" : "Local Fallback"}
                              </div>
                              <p className="text-xs text-slate-200 whitespace-pre-wrap leading-relaxed">
                                {cloudAiResult.summary}
                              </p>
                              <p className="text-[11px] text-slate-500">{cloudAiResult.limitationsNote}</p>
                            </div>
                          )}
                        </>
                      )}
                    </div>
                  </div>
                )}
              </section>
            )}

            {/* GUIDED LABS */}
            {screen === "labs" && (
              <Suspense fallback={<div className="p-6 text-xs text-slate-400">Loading Labs...</div>}>
                <LabsPanel
                  completedItems={completedLabItems}
                  onToggleItem={(itemId) =>
                    setCompletedLabItems((prev) => ({ ...prev, [itemId]: !prev[itemId] }))
                  }
                  onStartLab={(labUrl, allowPrivate) => {
                    runLiveScan(labUrl, true, allowPrivate);
                  }}
                  onOpenScreen={(target) => redirectToScreen(target)}
                />
              </Suspense>
            )}

            {/* LEARN HUB */}
            {screen === "learn" && (
              <Suspense fallback={<div className="p-6 text-xs text-slate-400">Loading Learn hub...</div>}>
                <LearnPanel
                  completedTutorials={completedTutorials}
                  onToggleTutorial={(id) =>
                    setCompletedTutorials((prev) => ({ ...prev, [id]: !prev[id] }))
                  }
                  onOpenScreen={(target) => redirectToScreen(target as ScreenId)}
                  onStartTour={() => {
                    setTourStep(0);
                    setTourOpen(true);
                    navigateSidebar(TOUR_STEPS[0].screenId as ScreenId);
                  }}
                />
              </Suspense>
            )}

            {/* RESEARCH PROJECTS */}
            {screen === "projects" && (
              <section className="space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h1 className="text-2xl font-bold">Research Projects</h1>
                  <div className="flex flex-wrap items-center gap-2">
                    <select
                      aria-label="Report template"
                      value={reportTemplate}
                      onChange={(e) => setReportTemplate(e.target.value as ReportTemplate)}
                      className="bg-[#0b1222] border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-200"
                    >
                      <option value="bug_bounty">Bug-Bounty Template</option>
                      <option value="standard">Standard Template</option>
                    </select>
                    <button
                      onClick={handleExportJson}
                      className="px-3 py-1.5 rounded-lg border border-slate-700 hover:bg-slate-800 text-xs font-medium"
                    >
                      Export JSON
                    </button>
                    <button
                      onClick={handleDownloadReport}
                      className="px-3 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-xs font-semibold text-white"
                    >
                      Export HTML Report
                    </button>
                    {electronActive && (
                      <button
                        onClick={() => {
                          sendNativeCommand({ action: "EXPORT_PDF" });
                          setStatusMessage("Exporting PDF report to Downloads...");
                          setTimeout(() => setStatusMessage(null), 3000);
                        }}
                        className="px-3 py-1.5 rounded-lg border border-purple-500/40 bg-purple-500/15 hover:bg-purple-500/25 text-xs font-semibold text-purple-200"
                      >
                        Export PDF
                      </button>
                    )}
                  </div>
                </div>

                <div className="flex gap-2">
                  <input
                    value={newProjectName}
                    onChange={(e) => setNewProjectName(e.target.value)}
                    placeholder="New research project name..."
                    className="flex-1 bg-[#0b1222] border border-slate-700 rounded-lg px-3 py-2 text-sm focus:outline-none focus:border-cyan-500"
                  />
                  <button
                    onClick={() => {
                      if (!newProjectName.trim()) return;
                      const p: ResearchProject = {
                        id: `proj-${Date.now()}`,
                        name: newProjectName.trim(),
                        description: `Created for ${activeTab.url}`,
                        authorizedScopeNote: `Scope: ${activeTab.url}`,
                        createdAt: new Date().toISOString(),
                        updatedAt: new Date().toISOString()
                      };
                      repo.createProject(p);
                      setProjects((prev) => [p, ...prev]);
                      setNewProjectName("");
                    }}
                    className="px-4 py-2 rounded-lg bg-purple-600 hover:bg-purple-500 text-xs font-semibold text-white"
                  >
                    Create Project
                  </button>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  {projects.map((p) => (
                    <div key={p.id} className="p-4 rounded-xl bg-[#0b1222] border border-slate-800 space-y-1">
                      <div className="font-semibold text-cyan-300">{p.name}</div>
                      <div className="text-xs text-slate-400">{p.description}</div>
                      <div className="text-[11px] font-mono text-slate-500">{p.authorizedScopeNote}</div>
                    </div>
                  ))}
                </div>

                <div className="p-4 rounded-xl bg-[#0b1222] border border-slate-800 space-y-3">
                  <div className="text-sm font-semibold flex items-center gap-2">
                    <Pin className="w-4 h-4 text-purple-300" /> Pinned Evidence ({pinnedEvidence.length})
                  </div>
                  <div className="space-y-2">
                    {pinnedEvidence.map((item) => (
                      <div
                        key={item.id}
                        className="flex items-start justify-between gap-2 text-xs bg-[#050912] border border-slate-800 rounded-lg p-3"
                      >
                        <div className="min-w-0 space-y-1">
                          <div className="flex items-center gap-2">
                            <span className="uppercase text-[10px] px-1.5 py-0.5 rounded bg-purple-500/20 text-purple-300 border border-purple-500/30 font-semibold">
                              {item.kind}
                            </span>
                            <span className="font-mono text-cyan-300 truncate">{item.label}</span>
                          </div>
                          <div className="text-[11px] font-mono text-slate-300 break-all">{item.redactedSnippet}</div>
                          <div className="text-[10px] text-slate-500 font-mono truncate">
                            {item.url} &bull; {item.timestamp}
                          </div>
                        </div>
                        <button
                          onClick={() => {
                            repo.removePinnedEvidence(item.id);
                            setPinnedEvidence((prev) => prev.filter((p) => p.id !== item.id));
                          }}
                          className="text-slate-500 hover:text-rose-400 shrink-0"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    ))}
                    {pinnedEvidence.length === 0 && (
                      <div className="text-xs text-slate-500">
                        Use the Pin button on any header, cookie, or finding to save redacted evidence here.
                      </div>
                    )}
                  </div>
                </div>

                <div className="p-4 rounded-xl bg-[#0b1222] border border-slate-800 space-y-3">
                  <div className="text-sm font-semibold">Investigation Notes</div>
                  <div className="flex gap-2">
                    <input
                      value={noteInput}
                      onChange={(e) => setNoteInput(e.target.value)}
                      placeholder="Document an observation or remediation step..."
                      className="flex-1 bg-[#050912] border border-slate-700 rounded-lg px-3 py-2 text-sm"
                    />
                    <button
                      onClick={() => {
                        if (!noteInput.trim()) return;
                        const entry = {
                          id: `note-${Date.now()}`,
                          text: noteInput.trim(),
                          at: new Date().toLocaleTimeString()
                        };
                        repo.addNote({
                          id: entry.id,
                          projectId: projects[0]?.id || DEMO_PROJECT.id,
                          content: entry.text,
                          createdAt: new Date().toISOString(),
                          updatedAt: new Date().toISOString()
                        });
                        setNotes((prev) => [entry, ...prev]);
                        setNoteInput("");
                      }}
                      className="px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-xs font-semibold text-white"
                    >
                      Save Note
                    </button>
                  </div>
                  <div className="space-y-2">
                    {notes.map((n) => (
                      <div
                        key={n.id}
                        className="flex items-start justify-between gap-2 text-xs text-slate-300 bg-[#050912] border border-slate-800 rounded-lg p-3"
                      >
                        <div>
                          <div>{n.text}</div>
                          <div className="text-[10px] text-slate-500 mt-1">{n.at}</div>
                        </div>
                        <button
                          onClick={() => setNotes((prev) => prev.filter((item) => item.id !== n.id))}
                          className="text-slate-500 hover:text-rose-400"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    ))}
                  </div>
                </div>
              </section>
            )}

            {/* FINDINGS */}
            {screen === "findings" && (
              <section className="space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <h1 className="text-2xl font-bold">Findings ({filteredFindings.length})</h1>
                  <div className="flex flex-wrap items-center gap-2">
                    <div className="relative">
                      <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-2" />
                      <input
                        value={findingSearch}
                        onChange={(e) => setFindingSearch(e.target.value)}
                        placeholder="Search findings..."
                        className="pl-8 pr-3 py-1.5 rounded-lg bg-[#0b1222] border border-slate-700 text-xs"
                      />
                    </div>
                    {(["all", "critical", "high", "medium", "low", "info"] as const).map((sev) => (
                      <button
                        key={sev}
                        onClick={() => setSeverityFilter(sev)}
                        className={`px-2.5 py-1 rounded-md text-xs capitalize border transition ${
                          severityFilter === sev
                            ? "bg-cyan-500/20 border-cyan-500/40 text-cyan-200"
                            : "bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200"
                        }`}
                      >
                        {sev}
                      </button>
                    ))}
                  </div>
                </div>

                {/* OWASP ZAP Scope Gate */}
                <div className="p-3.5 rounded-xl bg-[#0b1222] border border-slate-800 flex flex-wrap items-center justify-between gap-3 text-xs">
                  <div className="flex items-center gap-3 flex-wrap">
                    <span className="font-semibold text-purple-300">OWASP ZAP Scope Gate</span>
                    <input
                      value={zapScope}
                      onChange={(e) => setZapScope(e.target.value)}
                      className="bg-[#050912] border border-slate-700 rounded px-2.5 py-1 font-mono text-slate-200"
                    />
                    <label className="flex items-center gap-1.5 text-slate-300">
                      <input
                        type="checkbox"
                        checked={zapAuthorized}
                        onChange={(e) => setZapAuthorized(e.target.checked)}
                      />
                      Confirm explicit authorization
                    </label>
                  </div>
                  <span
                    className={`px-2.5 py-1 rounded-full font-semibold border ${
                      zapAuthorized &&
                      validateAuthorizedZapRequest({
                        targetUrl: activeTab.url,
                        scope: {
                          id: "ui-preview",
                          origin: (() => {
                            try {
                              return new URL(zapScope).origin;
                            } catch {
                              return zapScope;
                            }
                          })(),
                          pathPrefix: "/",
                          allowPrivate: false
                        }
                      }).accepted
                        ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/30"
                        : "bg-slate-800 text-slate-400 border-slate-700"
                    }`}
                  >
                    {zapAuthorized &&
                    validateAuthorizedZapRequest({
                      targetUrl: activeTab.url,
                      scope: {
                        id: "ui-preview",
                        origin: (() => {
                          try {
                            return new URL(zapScope).origin;
                          } catch {
                            return zapScope;
                          }
                        })(),
                        pathPrefix: "/",
                        allowPrivate: false
                      }
                    }).accepted
                      ? "Scope Verified"
                      : "Passive Only"}
                  </span>
                </div>

                <div className="space-y-3">
                  {filteredFindings.map((f) => (
                    <div
                      key={f.id}
                      className={`p-4 rounded-xl bg-[#0b1222] border space-y-2 transition ${
                        f.falsePositive ? "border-slate-800 opacity-60" : "border-slate-800 hover:border-slate-700"
                      }`}
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <span
                            className={`text-[10px] font-bold uppercase px-2 py-0.5 rounded border ${SEVERITY_BADGE[f.severity]}`}
                          >
                            {f.severity}
                          </span>
                          <span className={`font-semibold text-sm ${f.falsePositive ? "line-through text-slate-500" : "text-slate-100"}`}>
                            {f.title}
                          </span>
                          <span className="text-[11px] font-mono text-slate-500">{f.ruleId}</span>
                        </div>
                        <div className="flex items-center gap-2">
                          <button
                            onClick={() =>
                              handlePinEvidence(
                                "finding",
                                `${f.ruleId}: ${f.title}`,
                                `${f.description} | Evidence: ${f.evidence.map((e) => `${e.type}=${e.value ?? e.description}`).join("; ")}`
                              )
                            }
                            className="inline-flex items-center gap-1 text-xs px-2.5 py-1 rounded-md bg-slate-800 text-purple-300 border border-slate-700 hover:bg-purple-500/20"
                          >
                            <Pin className="w-3 h-3" /> Pin
                          </button>
                          <button
                            onClick={() => {
                              setSelectedFindingId(f.id);
                              redirectToScreen("ai");
                            }}
                            className="text-xs px-2.5 py-1 rounded-md bg-purple-500/15 text-purple-300 border border-purple-500/30 hover:bg-purple-500/25"
                          >
                            AI Explain
                          </button>
                          <button
                            onClick={() =>
                              setFalsePositives((prev) => ({ ...prev, [f.id]: !prev[f.id] }))
                            }
                            className="text-xs px-2.5 py-1 rounded-md border border-slate-700 text-slate-300 hover:bg-slate-800"
                          >
                            {f.falsePositive ? "Restore" : "False Positive"}
                          </button>
                        </div>
                      </div>
                      <p className="text-xs text-slate-300">{f.description}</p>
                      <p className="text-[11px] text-slate-500">
                        Confidence: <strong className="text-slate-400">{f.confidence}</strong> • Limitations: {f.limitations}
                      </p>
                      <details className="text-xs text-purple-300 pt-1">
                        <summary className="cursor-pointer hover:text-purple-200">
                          SentinelSIEM Sanitized Event Preview
                        </summary>
                        <pre className="mt-2 p-3 rounded-lg bg-[#050912] border border-slate-800 text-slate-300 overflow-x-auto">
                          {JSON.stringify(buildSentinelSiemPreview(f), null, 2)}
                        </pre>
                        <div className="mt-2 p-3 rounded-lg bg-[#050912] border border-slate-800 space-y-2">
                          {localOnlyMode ? (
                            <div className="text-amber-300">
                              Local-Only Mode is active. Switch to <strong>Cloud Opt-In</strong> to send sanitized events to SentinelSIEM.
                            </div>
                          ) : (
                            <>
                              <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                                <input
                                  aria-label="SentinelSIEM Endpoint URL"
                                  value={siemEndpoint}
                                  onChange={(e) => setSiemEndpoint(e.target.value)}
                                  placeholder="https://siem.example/api/events"
                                  className="bg-[#0b1222] border border-slate-700 rounded px-2.5 py-1 font-mono text-slate-200"
                                />
                                <input
                                  aria-label="SentinelSIEM API Key (session only)"
                                  type="password"
                                  value={siemApiKey}
                                  onChange={(e) => setSiemApiKey(e.target.value)}
                                  placeholder="Optional Bearer Key (session only)"
                                  className="bg-[#0b1222] border border-slate-700 rounded px-2.5 py-1 font-mono text-slate-200"
                                />
                              </div>
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <label className="flex items-center gap-1.5 text-slate-300">
                                  <input
                                    type="checkbox"
                                    checked={siemApproved}
                                    onChange={(e) => setSiemApproved(e.target.checked)}
                                  />
                                  Approve sanitized event transfer
                                </label>
                                <button
                                  type="button"
                                  disabled={!siemApproved || !siemEndpoint.trim()}
                                  onClick={async () => {
                                    const res = await sendToSentinelSiem(f, {
                                      endpointUrl: siemEndpoint.trim(),
                                      userApprovedTransfer: siemApproved,
                                      apiKey: siemApiKey.trim() || undefined
                                    });
                                    setSiemStatus((prev) => ({ ...prev, [f.id]: res.reason }));
                                  }}
                                  className="px-3 py-1 rounded bg-purple-600 hover:bg-purple-500 disabled:opacity-50 text-white font-semibold"
                                >
                                  Send to SentinelSIEM
                                </button>
                              </div>
                              {siemStatus[f.id] && (
                                <div className="text-[11px] text-cyan-300">{siemStatus[f.id]}</div>
                              )}
                            </>
                          )}
                        </div>
                      </details>
                    </div>
                  ))}
                </div>
              </section>
            )}

            {/* SETTINGS */}
            {screen === "settings" && (
              <section className="space-y-4">
                <h1 className="text-2xl font-bold">Privacy &amp; Settings</h1>
                <div className="p-5 rounded-xl bg-[#0b1222] border border-slate-800 space-y-4">
                  <div className="flex items-center justify-between gap-4 pb-4 border-b border-slate-800">
                    <div>
                      <div className="text-sm font-medium">Guided Product Tour</div>
                      <div className="text-xs text-slate-400">
                        Step-by-step walkthrough explaining every key section of Optimus Watcher.
                      </div>
                    </div>
                    <button
                      onClick={() => {
                        setTourStep(0);
                        setTourOpen(true);
                        navigateSidebar(TOUR_STEPS[0].screenId as ScreenId);
                      }}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-xs font-semibold text-white"
                    >
                      <Compass className="w-3.5 h-3.5" /> Start Tour
                    </button>
                  </div>
                  <div className="flex items-center justify-between gap-4 pb-4 border-b border-slate-800">
                    <div>
                      <div className="text-sm font-medium">Appearance</div>
                      <div className="text-xs text-slate-400">
                        Switch between Light and Dark themes (saved automatically).
                      </div>
                    </div>
                    <div className="flex gap-1.5">
                      {(["dark", "light"] as const).map((t) => (
                        <button
                          key={t}
                          onClick={() => setTheme(t)}
                          className={`px-3 py-1.5 rounded-lg text-xs font-medium capitalize border transition ${
                            theme === t
                              ? "bg-cyan-500/20 border-cyan-500/40 text-cyan-300"
                              : "bg-slate-800 border-slate-700 text-slate-300"
                          }`}
                        >
                          {t}
                        </button>
                      ))}
                    </div>
                  </div>
                  <label className="flex items-center justify-between gap-4 cursor-pointer">
                    <div>
                      <div className="text-sm font-medium">Enforce Local-Only Mode</div>
                      <div className="text-xs text-slate-400">
                        Blocks all external Threat Intelligence and Cloud AI API requests.
                      </div>
                    </div>
                    <input
                      type="checkbox"
                      checked={localOnlyMode}
                      onChange={(e) => setLocalOnlyMode(e.target.checked)}
                      className="w-4 h-4 accent-cyan-500"
                    />
                  </label>
                  <div className="border-t border-slate-800 pt-4 flex items-center justify-between">
                    <div>
                      <div className="text-sm font-medium">Clear All Local Research Data</div>
                      <div className="text-xs text-slate-400">
                        Removes stored projects, notes, and false-positive marks.
                      </div>
                    </div>
                    <button
                      onClick={() => {
                        repo.clearAllResearchData();
                        setNotes([]);
                        setPinnedEvidence([]);
                        setCompletedLabItems({});
                        setCompletedTutorials({});
                        setHttpHistory([]);
                        setFalsePositives({});
                        setProjects([DEMO_PROJECT]);
                        if (window.optimusCef?.clearStorage) {
                          window.optimusCef.clearStorage().catch(() => {});
                        } else {
                          try { localStorage.removeItem("optimus_watcher_workspace"); } catch { /* ignore */ }
                        }
                        setStatusMessage("Local research data cleared.");
                      }}
                      className="px-3.5 py-1.5 rounded-lg bg-rose-700 hover:bg-rose-600 text-xs font-semibold text-white"
                    >
                      Clear Data
                    </button>
                  </div>
                  {statusMessage && <p className="text-xs text-emerald-400">{statusMessage}</p>}
                </div>
              </section>
            )}
          </div>
        </main>
      </div>

      {/* Global Toast Notification */}
      {statusMessage && !tourOpen && (
        <div
          role="status"
          aria-live="polite"
          className="fixed bottom-5 right-5 z-50 flex items-center gap-2 px-4 py-2.5 rounded-lg bg-[#0e1729] border border-cyan-500/40 text-cyan-200 text-xs font-medium shadow-xl shadow-black/50"
        >
          <Check className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>{statusMessage}</span>
        </div>
      )}

      {/* Guided Interactive Tour */}
      {tourOpen && (
        <TourModal
          stepIndex={tourStep}
          onStepChange={(nextIndex) => {
            setTourStep(nextIndex);
            const nextStep = TOUR_STEPS[nextIndex];
            if (nextStep) setScreen(nextStep.screenId as ScreenId);
          }}
          onClose={() => setTourOpen(false)}
        />
      )}
    </div>
  );
}
export default App;
