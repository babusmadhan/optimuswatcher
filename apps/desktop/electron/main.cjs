const { app, BrowserWindow, WebContentsView, dialog, ipcMain, safeStorage, session } = require("electron");
const crypto = require("node:crypto");
const path = require("node:path");
const fs = require("node:fs");
const tls = require("node:tls");
const { pathToFileURL } = require("node:url");

const SENSITIVE_HEADERS = new Set([
  "authorization",
  "cookie",
  "set-cookie",
  "proxy-authorization"
]);

let mainWindow = null;
let browserPartition = null;
let browserVisible = false;
let currentBounds = { x: 240, y: 150, width: 900, height: 550 };
let liveInspectorModule = null;

// Per-tab WebContentsView pool (each tab gets its own real Chromium view)
const tabViews = new Map();
let activeTabId = "tab-1";

// Scopes are ONLY registered in the main process via explicit OS user confirmation.
const scopeRegistry = new Map();

async function getInspector() {
  if (!liveInspectorModule) {
    const packagedPath = path.join(process.resourcesPath, "ui", "liveInspector.mjs");
    const devPath = path.resolve(__dirname, "../ui/liveInspector.mjs");
    const inspectorPath = app.isPackaged && fs.existsSync(packagedPath) ? packagedPath : devPath;
    liveInspectorModule = await import(pathToFileURL(inspectorPath).href);
  }
  return liveInspectorModule;
}

function getStorageFilePath() {
  return path.join(app.getPath("userData"), "optimus-watcher-workspace.enc");
}

function writeEncryptedWorkspace(data) {
  const filePath = getStorageFilePath();
  const dir = path.dirname(filePath);
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
  const json = JSON.stringify(data);
  const tmpPath = `${filePath}.tmp`;
  if (safeStorage.isEncryptionAvailable()) {
    const encrypted = safeStorage.encryptString(json);
    fs.writeFileSync(tmpPath, encrypted);
  } else {
    fs.writeFileSync(tmpPath, json, "utf8");
  }
  fs.renameSync(tmpPath, filePath);
}

function readEncryptedWorkspace() {
  const filePath = getStorageFilePath();
  if (!fs.existsSync(filePath)) return null;
  const raw = fs.readFileSync(filePath);
  if (safeStorage.isEncryptionAvailable()) {
    try {
      return JSON.parse(safeStorage.decryptString(raw));
    } catch {
      // Fallback if file was previously written unencrypted
      return JSON.parse(raw.toString("utf8"));
    }
  }
  return JSON.parse(raw.toString("utf8"));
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
  let persistent = false;
  for (const part of lowerParts) {
    if (part === "samesite=strict") sameSite = "Strict";
    else if (part === "samesite=lax") sameSite = "Lax";
    else if (part === "samesite=none") sameSite = "None";
    else if (part.startsWith("max-age=") || part.startsWith("expires=")) persistent = true;
  }
  return { name, secure, httpOnly, sameSite, persistent, hasValue: true };
}

function formatDn(obj) {
  if (!obj || typeof obj !== "object") return undefined;
  if (obj.CN) return `CN=${obj.CN}`;
  return Object.entries(obj).slice(0, 3).map(([k, v]) => `${k}=${v}`).join(", ");
}

function fetchTlsMetadata(targetUrl) {
  return new Promise((resolve) => {
    let parsed;
    try {
      parsed = new URL(targetUrl);
    } catch {
      resolve(null);
      return;
    }
    if (parsed.protocol !== "https:") {
      resolve(null);
      return;
    }
    const port = parsed.port ? Number(parsed.port) : 443;
    const host = parsed.hostname.replace(/^\[|\]$/g, "");
    const socket = tls.connect(
      { host, port, servername: host, rejectUnauthorized: true, timeout: 3000 },
      () => {
        const cert = socket.getPeerCertificate(false);
        const protocolVersion = socket.getProtocol() || undefined;
        const trusted = Boolean(socket.authorized);
        socket.end();
        resolve({
          isHttps: true,
          hasCertificateError: !trusted,
          certificateErrorReason: !trusted ? String(socket.authorizationError || "Untrusted certificate") : undefined,
          subject: formatDn(cert.subject),
          issuer: formatDn(cert.issuer),
          validFrom: cert.valid_from,
          validTo: cert.valid_to,
          hostnameMatches: trusted,
          trusted,
          protocolVersion
        });
      }
    );
    socket.on("timeout", () => {
      socket.destroy();
      resolve(null);
    });
    socket.on("error", () => resolve(null));
  });
}

function sendObservation(obs) {
  if (mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.webContents.send("optimus:observation", obs);
  }
}

function isSafeScheme(url) {
  return typeof url === "string" && (url.startsWith("https://") || url.startsWith("http://"));
}

function isAnyContentViewWebContents(sender) {
  for (const view of tabViews.values()) {
    if (sender === view.webContents) return true;
  }
  return false;
}

/**
 * Verifies BOTH event.sender (webContents) AND event.senderFrame (mainFrame)
 * belong exclusively to the trusted shell UI window — never any content view or subframe.
 */
function isTrustedIpcSender(event) {
  if (!mainWindow || mainWindow.isDestroyed()) return false;
  if (isAnyContentViewWebContents(event.sender)) return false;
  return (
    event.sender === mainWindow.webContents &&
    event.senderFrame === mainWindow.webContents.mainFrame
  );
}

function getOrCreateTabView(tabId, initialUrl) {
  const key = String(tabId || "tab-1");
  if (tabViews.has(key)) return tabViews.get(key);

  // SECURITY: Content WebContentsView NEVER loads the preload script.
  const view = new WebContentsView({
    webPreferences: {
      session: browserPartition,
      preload: undefined,
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true
    }
  });

  mainWindow.contentView.addChildView(view);
  view.setVisible(false);
  tabViews.set(key, view);

  if (initialUrl && isSafeScheme(initialUrl)) {
    view.webContents.loadURL(initialUrl);
  }
  return view;
}

function syncActiveTabVisibility() {
  for (const [id, view] of tabViews.entries()) {
    const show = browserVisible && id === activeTabId;
    view.setVisible(show);
    if (show) {
      view.setBounds(currentBounds);
    }
  }
}

function destroyTabView(tabId) {
  const key = String(tabId || "");
  const view = tabViews.get(key);
  if (!view) return;
  if (mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.contentView.removeChildView(view);
  }
  view.webContents.close();
  tabViews.delete(key);
}

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1400,
    height: 860,
    minWidth: 1024,
    minHeight: 680,
    backgroundColor: "#050912",
    icon: path.join(__dirname, "build", "icon.ico"),
    title: "Optimus Watcher — Cybersecurity Browser",
    webPreferences: {
      preload: path.join(__dirname, "preload.cjs"),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true
    }
  });

  browserPartition = session.fromPartition("persist:optimus-browser");

  // SECURITY: Never auto-execute downloaded files
  browserPartition.on("will-download", (_event, item) => {
    item.setSaveDialogOptions({ title: "Save Download Safely (Will Not Auto-Execute)" });
  });

  // Capture live HTTP response headers & masked cookies on main-frame navigations
  browserPartition.webRequest.onHeadersReceived({ urls: ["http://*/*", "https://*/*"] }, (details, callback) => {
    if (details.resourceType === "mainFrame" && details.responseHeaders) {
      const headers = [];
      const cookies = [];
      for (const [name, rawValues] of Object.entries(details.responseHeaders)) {
        const lower = name.toLowerCase();
        const values = Array.isArray(rawValues) ? rawValues : [rawValues];
        if (lower === "set-cookie") {
          for (const val of values) cookies.push(parseSetCookieMasked(val));
          continue;
        }
        if (SENSITIVE_HEADERS.has(lower)) continue;
        headers.push({ name, value: values.join(", ") });
      }
      const baseObs = {
        url: details.url,
        observedAt: new Date().toISOString(),
        tls: {
          isHttps: details.url.startsWith("https://"),
          hasCertificateError: false,
          trusted: details.url.startsWith("https://")
        },
        http: {
          url: details.url,
          method: details.method || "GET",
          statusCode: details.statusCode || 0,
          headers,
          resourceType: "document"
        },
        cookies
      };
      sendObservation(baseObs);
      if (details.url.startsWith("https://")) {
        fetchTlsMetadata(details.url).then((enrichedTls) => {
          if (enrichedTls) {
            sendObservation({ ...baseObs, tls: enrichedTls });
          }
        });
      }
    }
    callback({ cancel: false });
  });

  // SECURITY: Never bypass certificate validation errors
  app.on("certificate-error", (event, webContents, url, error, _cert, callback) => {
    event.preventDefault();
    callback(false);
    if (isAnyContentViewWebContents(webContents)) {
      sendObservation({
        url,
        observedAt: new Date().toISOString(),
        tls: {
          isHttps: true,
          hasCertificateError: true,
          certificateErrorReason: error,
          trusted: false
        }
      });
    }
  });

  getOrCreateTabView("tab-1", "https://example.com");

  const devUrl = process.env.OPTIMUS_DEV_URL;
  const packagedIndex = path.join(__dirname, "ui", "dist", "index.html");
  const devDistIndex = path.resolve(__dirname, "../ui/dist/index.html");
  if (devUrl) {
    mainWindow.loadURL(devUrl);
  } else if (fs.existsSync(packagedIndex)) {
    mainWindow.loadFile(packagedIndex);
  } else if (fs.existsSync(devDistIndex)) {
    mainWindow.loadFile(devDistIndex);
  } else {
    mainWindow.loadURL("http://127.0.0.1:5173");
  }

  mainWindow.webContents.setWindowOpenHandler(() => ({ action: "deny" }));
  mainWindow.webContents.on("will-navigate", (event, targetUrl) => {
    const allowed =
      targetUrl.startsWith("file://") ||
      targetUrl.startsWith("http://localhost:5173") ||
      targetUrl.startsWith("http://127.0.0.1:");
    if (!allowed) {
      event.preventDefault();
    }
  });

  mainWindow.on("closed", () => {
    tabViews.clear();
    mainWindow = null;
  });
}

// Scope management: requires native OS confirmation dialog in main process
ipcMain.handle("optimus:scope:create", async (event, input) => {
  if (!isTrustedIpcSender(event)) return { error: "Forbidden: untrusted IPC sender." };
  const mod = await getInspector();
  const allowPrivate = Boolean(input && input.allowPrivate);
  const validated = mod.validateTargetUrl(String((input && input.origin) || ""), allowPrivate);
  if (!validated.ok) return { error: validated.error };

  const origin = validated.parsed.origin;
  const pathPrefix =
    input && typeof input.pathPrefix === "string" && input.pathPrefix.trim()
      ? input.pathPrefix.trim()
      : "/";

  const result = await dialog.showMessageBox(mainWindow, {
    type: "question",
    buttons: ["Cancel", "Authorize Scope"],
    defaultId: 0,
    cancelId: 0,
    title: "Authorize Testing Scope",
    message: "Confirm you own or have explicit authorization to test this target:",
    detail: `Origin: ${origin}\nPath Prefix: ${pathPrefix}\nAllow Private/Loopback IPs: ${allowPrivate ? "YES" : "NO"}`
  });

  if (result.response !== 1) {
    return { error: "Scope authorization cancelled by user." };
  }

  const scope = { id: crypto.randomUUID(), origin, pathPrefix, allowPrivate };
  scopeRegistry.set(scope.id, scope);
  return { scope };
});

ipcMain.handle("optimus:scope:list", async (event) => {
  if (!isTrustedIpcSender(event)) return { scopes: [] };
  return { scopes: Array.from(scopeRegistry.values()) };
});

ipcMain.handle("optimus:scope:remove", async (event, scopeId) => {
  if (!isTrustedIpcSender(event)) return { removed: false };
  return { removed: scopeRegistry.delete(String(scopeId || "")) };
});

// Standalone IPC handlers so packaged app works without Vite dev server
ipcMain.handle("optimus:inspect", async (event, url, options) => {
  if (!isTrustedIpcSender(event)) return { status: 403, error: "Forbidden: untrusted IPC sender." };
  const mod = await getInspector();
  const allowPrivate = Boolean(options && options.allowPrivate);
  return mod.inspectUrlPassively(String(url || ""), { allowPrivate });
});

ipcMain.handle("optimus:replay", async (event, payload) => {
  if (!isTrustedIpcSender(event)) return { status: 403, error: "Forbidden: untrusted IPC sender." };
  const mod = await getInspector();
  return mod.replayAuthorizedRequest(payload || {}, scopeRegistry);
});

// Persistent OS-encrypted storage (Electron safeStorage / DPAPI on Windows)
ipcMain.handle("optimus:storage:load", async (event) => {
  if (!isTrustedIpcSender(event)) return null;
  try {
    return readEncryptedWorkspace();
  } catch {
    return null;
  }
});

ipcMain.handle("optimus:storage:save", async (event, data) => {
  if (!isTrustedIpcSender(event)) return { saved: false };
  writeEncryptedWorkspace(data);
  return { saved: true, encrypted: safeStorage.isEncryptionAvailable() };
});

ipcMain.handle("optimus:storage:clear", async (event) => {
  if (!isTrustedIpcSender(event)) return { cleared: false };
  const filePath = getStorageFilePath();
  if (fs.existsSync(filePath)) fs.unlinkSync(filePath);
  return { cleared: true };
});

ipcMain.on("optimus:command", (event, cmd) => {
  if (!isTrustedIpcSender(event) || !mainWindow) return;
  const targetTab = cmd.tabId || activeTabId;
  const view = getOrCreateTabView(targetTab);

  switch (cmd.action) {
    case "NEW_TAB":
      activeTabId = targetTab;
      if (isSafeScheme(cmd.url)) view.webContents.loadURL(cmd.url);
      syncActiveTabVisibility();
      break;
    case "SWITCH_TAB":
      activeTabId = targetTab;
      syncActiveTabVisibility();
      break;
    case "CLOSE_TAB":
      destroyTabView(targetTab);
      if (activeTabId === targetTab) {
        activeTabId = tabViews.keys().next().value || "tab-1";
      }
      syncActiveTabVisibility();
      break;
    case "NAVIGATE":
      activeTabId = targetTab;
      if (isSafeScheme(cmd.url)) {
        view.webContents.loadURL(cmd.url);
      }
      syncActiveTabVisibility();
      break;
    case "GO_BACK":
      if (view.webContents.canGoBack()) view.webContents.goBack();
      break;
    case "GO_FORWARD":
      if (view.webContents.canGoForward()) view.webContents.goForward();
      break;
    case "RELOAD":
      view.webContents.reload();
      break;
    case "SHOW_BROWSER":
      browserVisible = true;
      if (cmd.tabId) activeTabId = cmd.tabId;
      if (cmd.bounds) currentBounds = cmd.bounds;
      syncActiveTabVisibility();
      break;
    case "HIDE_BROWSER":
      browserVisible = false;
      syncActiveTabVisibility();
      break;
    case "SET_BROWSER_BOUNDS":
      if (cmd.bounds) {
        currentBounds = cmd.bounds;
        syncActiveTabVisibility();
      }
      break;
    case "EXPORT_PDF": {
      const outPath = path.join(app.getPath("downloads"), `optimus-report-${Date.now()}.pdf`);
      mainWindow.webContents
        .printToPDF({})
        .then((buf) => fs.writeFileSync(outPath, buf))
        .catch(() => {});
      break;
    }
  }
});

app.whenReady().then(createWindow);
app.on("window-all-closed", () => {
  if (process.platform !== "darwin") app.quit();
});
