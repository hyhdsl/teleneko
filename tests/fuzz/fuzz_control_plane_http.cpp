#include <cstddef>
#include <cstdint>
#include <string_view>

#include "teleneko/server/api/control_plane_http_parser.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size > 65536U) {
    return 0;
  }
  const std::string_view input(reinterpret_cast<const char*>(data), size);
  const auto parsed = teleneko::server::api::parse_control_plane_http_head(input);

  // Invariant: sanitized X-Request-Id must never contain CR/LF/whitespace/control chars.
  for (char ch : parsed.request_id_header) {
    const auto c = static_cast<unsigned char>(ch);
    if (c == '\r' || c == '\n' || c < 0x21U || c > 0x7EU) {
      __builtin_trap();
    }
  }
  return 0;
}
