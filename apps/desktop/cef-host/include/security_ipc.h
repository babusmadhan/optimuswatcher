#pragma once

#include <algorithm>
#include <cctype>
#include <string>
#include <unordered_set>

namespace optimus {

// Strict allowlist of IPC actions accepted from the trusted UI frame.
inline bool IsAllowedIpcAction(const std::string& action) {
  static const std::unordered_set<std::string> kAllowed = {
      "NAVIGATE",
      "GO_BACK",
      "GO_FORWARD",
      "RELOAD",
      "NEW_TAB",
      "CLOSE_TAB",
      "SWITCH_TAB",
      "EXPORT_PDF"
  };
  return kAllowed.find(action) != kAllowed.end();
}

// Validate that navigation targets use safe schemes only.
inline bool IsSafeNavigationScheme(const std::string& url) {
  return url.rfind("https://", 0) == 0 ||
         url.rfind("http://", 0) == 0 ||
         url.rfind("about:blank", 0) == 0;
}

inline std::string ToLowerAscii(std::string s) {
  std::transform(s.begin(), s.end(), s.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return s;
}

inline std::string EscapeJson(const std::string& input) {
  std::string out;
  out.reserve(input.size() + 8);
  for (size_t i = 0; i < input.size(); ++i) {
    const unsigned char c = static_cast<unsigned char>(input[i]);
    switch (c) {
      case '"': out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\b': out += "\\b"; break;
      case '\f': out += "\\f"; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      case '<': out += "\\u003c"; break;
      case '>': out += "\\u003e"; break;
      default:
        if (c < 0x20) {
          out += ' ';
        } else {
          out += static_cast<char>(c);
        }
    }
  }
  return out;
}

inline bool HasCookieFlag(const std::string& lower_set_cookie, const std::string& flag) {
  size_t pos = lower_set_cookie.find(';');
  while (pos != std::string::npos) {
    size_t start = pos + 1;
    while (start < lower_set_cookie.size() && (lower_set_cookie[start] == ' ' || lower_set_cookie[start] == '\t')) {
      ++start;
    }
    size_t end = lower_set_cookie.find(';', start);
    std::string token = (end == std::string::npos)
                            ? lower_set_cookie.substr(start)
                            : lower_set_cookie.substr(start, end - start);
    while (!token.empty() && (token.back() == ' ' || token.back() == '\t')) token.pop_back();
    if (token == flag) return true;
    pos = end;
  }
  return false;
}

// Never expose raw Set-Cookie values to UI or persistence.
inline bool IsSensitiveHeaderName(const std::string& lower_name) {
  return lower_name == "authorization" ||
         lower_name == "cookie" ||
         lower_name == "set-cookie" ||
         lower_name == "proxy-authorization";
}

}  // namespace optimus

