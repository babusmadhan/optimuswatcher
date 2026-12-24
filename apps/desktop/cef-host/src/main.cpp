#include <windows.h>
#include "include/cef_app.h"
#include "include/cef_browser.h"
#include "include/cef_sandbox_win.h"
#include "browser_client.cpp"

int APIENTRY wWinMain(HINSTANCE hInstance,
                      HINSTANCE hPrevInstance,
                      LPTSTR lpCmdLine,
                      int nCmdShow) {
  UNREFERENCED_PARAMETER(hPrevInstance);
  UNREFERENCED_PARAMETER(lpCmdLine);
  UNREFERENCED_PARAMETER(nCmdShow);

  void* sandbox_info = nullptr;
#if defined(CEF_USE_SANDBOX)
  CefScopedSandboxInfo scoped_sandbox;
  sandbox_info = scoped_sandbox.sandbox_info();
#endif

  CefMainArgs main_args(hInstance);
  int exit_code = CefExecuteProcess(main_args, nullptr, sandbox_info);
  if (exit_code >= 0) {
    return exit_code;
  }

  CefSettings settings;
#if !defined(CEF_USE_SANDBOX)
  settings.no_sandbox = true;
#endif

  if (!CefInitialize(main_args, settings, nullptr, sandbox_info)) {
    return 1;
  }

  CefWindowInfo window_info;
  window_info.SetAsPopup(nullptr, "Optimus Watcher");

  CefBrowserSettings browser_settings;
  CefRefPtr<OptimusBrowserClient> client(new OptimusBrowserClient());

  // Load the local Vite/built Desktop UI or initial lab URL
  CefBrowserHost::CreateBrowser(
      window_info,
      client,
      "http://localhost:5173",
      browser_settings,
      nullptr,
      nullptr);

  CefRunMessageLoop();
  CefShutdown();
  return 0;
}

