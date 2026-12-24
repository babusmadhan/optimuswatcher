const { contextBridge, ipcRenderer } = require("electron");

const ALLOWED_ACTIONS = new Set([
  "NAVIGATE",
  "GO_BACK",
  "GO_FORWARD",
  "RELOAD",
  "NEW_TAB",
  "CLOSE_TAB",
  "SWITCH_TAB",
  "SET_BROWSER_BOUNDS",
  "SHOW_BROWSER",
  "HIDE_BROWSER",
  "EXPORT_PDF"
]);

contextBridge.exposeInMainWorld("optimusCef", {
  isElectron: true,
  postCommand: (cmdJson) => {
    try {
      const cmd = typeof cmdJson === "string" ? JSON.parse(cmdJson) : cmdJson;
      if (!cmd || !ALLOWED_ACTIONS.has(cmd.action)) return false;
      ipcRenderer.send("optimus:command", cmd);
      return true;
    } catch {
      return false;
    }
  },
  inspectUrl: (url, options) => ipcRenderer.invoke("optimus:inspect", url, options),
  replayRequest: (payload) => ipcRenderer.invoke("optimus:replay", payload),
  createScope: (scopeInput) => ipcRenderer.invoke("optimus:scope:create", scopeInput),
  listScopes: () => ipcRenderer.invoke("optimus:scope:list"),
  removeScope: (scopeId) => ipcRenderer.invoke("optimus:scope:remove", scopeId),
  loadStorage: () => ipcRenderer.invoke("optimus:storage:load"),
  saveStorage: (data) => ipcRenderer.invoke("optimus:storage:save", data),
  clearStorage: () => ipcRenderer.invoke("optimus:storage:clear")
});

ipcRenderer.on("optimus:observation", (_event, obs) => {
  window.dispatchEvent(new CustomEvent("optimus:observation", { detail: obs }));
});
