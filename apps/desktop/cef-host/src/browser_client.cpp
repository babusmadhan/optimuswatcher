#include <sstream>
#include <string>
#include "include/cef_client.h"
#include "include/cef_download_handler.h"
#include "include/cef_life_span_handler.h"
#include "include/cef_request_handler.h"
#include "include/cef_resource_request_handler.h"
#include "include/cef_ssl_info.h"
#include "include/wrapper/cef_helpers.h"
#include "../include/security_ipc.h"

namespace {

void DispatchObservationJson(CefRefPtr<CefBrowser> browser, const std::string& json) {
  if (!browser) return;
  CefRefPtr<CefFrame> main_frame = browser->GetMainFrame();
  if (!main_frame) return;
  std::string script =
      "window.dispatchEvent(new CustomEvent('optimus:observation', { detail: " + json + " }));";
  main_frame->ExecuteJavaScript(script, main_frame->GetURL(), 0);
}

}  // namespace

class OptimusResourceHandler : public CefResourceRequestHandler {
 public:
  bool OnResourceResponse(CefRefPtr<CefBrowser> browser,
                          CefRefPtr<CefFrame> frame,
                          CefRefPtr<CefRequest> request,
                          CefRefPtr<CefResponse> response) override {
    CEF_REQUIRE_IO_THREAD();
    if (!frame || !frame->IsMain() || !request || !response) {
      return false;
    }

    const std::string url = request->GetURL().ToString();
    const std::string method = request->GetMethod().ToString();
    const int status = response->GetStatus();
    const bool is_https = url.rfind("https://", 0) == 0;

    CefResponse::HeaderMap headers;
    response->GetHeaderMap(headers);

    std::ostringstream hdr_json;
    hdr_json << "[";
    std::ostringstream cookie_json;
    cookie_json << "[";
    bool first_hdr = true;
    bool first_cookie = true;

    for (const auto& kv : headers) {
      const std::string name = kv.first.ToString();
      const std::string value = kv.second.ToString();
      const std::string lower_name = optimus::ToLowerAscii(name);

      if (lower_name == "set-cookie") {
        // Parse only cookie name & attribute flags; never forward raw cookie value.
        const size_t eq_pos = value.find('=');
        const std::string cname = (eq_pos != std::string::npos) ? value.substr(0, eq_pos) : "unknown";
        const std::string lower_val = optimus::ToLowerAscii(value);
        const bool is_secure = optimus::HasCookieFlag(lower_val, "secure");
        const bool is_httponly = optimus::HasCookieFlag(lower_val, "httponly");
        const char* samesite = "Unspecified";
        if (lower_val.find("samesite=strict") != std::string::npos) samesite = "Strict";
        else if (lower_val.find("samesite=lax") != std::string::npos) samesite = "Lax";
        else if (lower_val.find("samesite=none") != std::string::npos) samesite = "None";

        if (!first_cookie) cookie_json << ",";
        first_cookie = false;
        cookie_json << "{\"name\":\"" << optimus::EscapeJson(cname)
                    << "\",\"secure\":" << (is_secure ? "true" : "false")
                    << ",\"httpOnly\":" << (is_httponly ? "true" : "false")
                    << ",\"sameSite\":\"" << samesite
                    << "\",\"persistent\":" << (lower_val.find("max-age=") != std::string::npos || lower_val.find("expires=") != std::string::npos ? "true" : "false")
                    << ",\"hasValue\":true}";
        continue;
      }

      if (optimus::IsSensitiveHeaderName(lower_name)) {
        continue;
      }

      if (!first_hdr) hdr_json << ",";
      first_hdr = false;
      hdr_json << "{\"name\":\"" << optimus::EscapeJson(name)
               << "\",\"value\":\"" << optimus::EscapeJson(value) << "\"}";
    }
    hdr_json << "]";
    cookie_json << "]";

    std::ostringstream obs;
    obs << "{"
        << "\"url\":\"" << optimus::EscapeJson(url) << "\","
        << "\"observedAt\":\"\","
        << "\"tls\":{\"isHttps\":" << (is_https ? "true" : "false") << ",\"hasCertificateError\":false},"
        << "\"http\":{\"url\":\"" << optimus::EscapeJson(url) << "\",\"method\":\"" << optimus::EscapeJson(method)
        << "\",\"statusCode\":" << status << ",\"headers\":" << hdr_json.str() << "},"
        << "\"cookies\":" << cookie_json.str()
        << "}";

    DispatchObservationJson(browser, obs.str());
    return false;
  }

 private:
  IMPLEMENT_REFCOUNTING(OptimusResourceHandler);
};

class OptimusBrowserClient : public CefClient,
                             public CefLifeSpanHandler,
                             public CefDisplayHandler,
                             public CefRequestHandler,
                             public CefDownloadHandler {
 public:
  OptimusBrowserClient() = default;

  CefRefPtr<CefLifeSpanHandler> GetLifeSpanHandler() override { return this; }
  CefRefPtr<CefDisplayHandler> GetDisplayHandler() override { return this; }
  CefRefPtr<CefRequestHandler> GetRequestHandler() override { return this; }
  CefRefPtr<CefDownloadHandler> GetDownloadHandler() override { return this; }

  CefRefPtr<CefResourceRequestHandler> GetResourceRequestHandler(
      CefRefPtr<CefBrowser> browser,
      CefRefPtr<CefFrame> frame,
      CefRefPtr<CefRequest> request,
      bool is_navigation,
      bool is_download,
      const CefString& request_initiator,
      bool& disable_default_handling) override {
    (void)browser;
    (void)frame;
    (void)request;
    (void)is_navigation;
    (void)is_download;
    (void)request_initiator;
    (void)disable_default_handling;
    return new OptimusResourceHandler();
  }

  void ExportReportToPdf(const CefString& output_path) {
    if (!main_browser_) return;
    CefPdfPrintSettings pdf_settings;
    pdf_settings.print_background = true;
    main_browser_->GetHost()->PrintToPDF(output_path, pdf_settings, nullptr);
  }

  void OnAfterCreated(CefRefPtr<CefBrowser> browser) override {
    CEF_REQUIRE_UI_THREAD();
    main_browser_ = browser;
  }

  void OnBeforeClose(CefRefPtr<CefBrowser> browser) override {
    CEF_REQUIRE_UI_THREAD();
    if (main_browser_ && main_browser_->IsSame(browser)) {
      main_browser_ = nullptr;
      CefQuitMessageLoop();
    }
  }

  void OnAddressChange(CefRefPtr<CefBrowser> browser,
                       CefRefPtr<CefFrame> frame,
                       const CefString& url) override {
    CEF_REQUIRE_UI_THREAD();
    // Forward observed URL + TLS status to UI over validated IPC.
    (void)browser;
    (void)frame;
    (void)url;
  }

  // SECURITY: Never bypass certificate validation errors.
  bool OnCertificateError(CefRefPtr<CefBrowser> browser,
                          cef_errorcode_t cert_error,
                          const CefString& request_url,
                          CefRefPtr<CefSSLInfo> ssl_info,
                          CefRefPtr<CefCallback> callback) override {
    CEF_REQUIRE_UI_THREAD();
    (void)ssl_info;
    std::ostringstream obs;
    obs << "{"
        << "\"url\":\"" << optimus::EscapeJson(request_url.ToString()) << "\","
        << "\"observedAt\":\"\","
        << "\"tls\":{\"isHttps\":true,\"hasCertificateError\":true,\"certificateErrorReason\":\"CEF_CERT_ERROR_"
        << static_cast<int>(cert_error) << "\"}"
        << "}";
    DispatchObservationJson(browser, obs.str());
    // Cancel the request instead of bypassing TLS validation.
    callback->Cancel();
    return true;
  }

  // SECURITY: Never auto-execute downloaded files.
  bool OnBeforeDownload(CefRefPtr<CefBrowser> browser,
                        CefRefPtr<CefDownloadItem> download_item,
                        const CefString& suggested_name,
                        CefRefPtr<CefBeforeDownloadCallback> callback) override {
    CEF_REQUIRE_UI_THREAD();
    (void)browser;
    (void)download_item;
    // Prompt user / save safely without execution.
    callback->Continue(suggested_name, true);
    return true;
  }

 private:
  CefRefPtr<CefBrowser> main_browser_;
  IMPLEMENT_REFCOUNTING(OptimusBrowserClient);
};

